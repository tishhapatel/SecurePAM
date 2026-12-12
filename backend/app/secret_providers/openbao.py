"""
OpenBao (Vault-API-compatible) KV v2 provider with AppRole & token lifecycle support.

Hardening choices:
- The token goes only in the X-Vault-Token header, held as a SecretStr
  until the moment the request is built; it is never part of a URL,
  exception, log line or health result.
- Supports AppRole authentication (role_id + secret_id) with short-lived tokens,
  automatic renewal before expiry, and single-retry re-authentication on 403/expiration.
- trust_env=False, follow_redirects=False, strict connect & request timeouts.
- Every transport/auth failure fails closed with value-free messages.
"""

import asyncio
import hashlib
import time
from typing import Optional
from urllib.parse import quote

import httpx
from pydantic import SecretStr

from app.secret_providers.base import (
    MalformedSecretError,
    ProviderHealth,
    SecretAccessDeniedError,
    SecretNotFoundError,
    SecretProvider,
    SecretProviderError,
    SecretProviderUnavailableError,
    SecretRecord,
)
from app.secret_providers.paths import validate_secret_path


class _OpenBaoTokenManager:
    """Manages static or AppRole-issued short-lived OpenBao tokens with renewal & re-auth."""

    def __init__(
        self,
        *,
        static_token: SecretStr,
        role_id: str = "",
        secret_id: SecretStr = SecretStr(""),
        approle_mount: str = "approle",
    ):
        self._static_token = static_token
        self._role_id = role_id.strip()
        self._secret_id = secret_id
        self._approle_mount = approle_mount.strip("/") or "approle"
        self._active_token: SecretStr = static_token
        self._expires_at: float = 0.0
        self._renewable: bool = False
        self._lock = asyncio.Lock()

    @property
    def uses_approle(self) -> bool:
        return bool(self._role_id and self._secret_id.get_secret_value().strip())

    def current_fingerprint(self) -> str:
        raw = self._active_token.get_secret_value()
        if not raw:
            return "unauth"
        return hashlib.sha256(raw.encode()).hexdigest()[:8]

    async def get_token(self, client: httpx.AsyncClient, *, force_reauth: bool = False) -> str:
        if not self.uses_approle:
            return self._static_token.get_secret_value()

        async with self._lock:
            now = time.monotonic()
            cur = self._active_token.get_secret_value()
            if cur and not force_reauth and now < (self._expires_at - 60):
                return cur

            # Try renewing before falling back to full AppRole login
            if cur and not force_reauth and self._renewable and now < self._expires_at:
                try:
                    renew = await client.post(
                        "/v1/auth/token/renew-self",
                        headers={"X-Vault-Token": cur, "X-Vault-Request": "true"},
                    )
                    if renew.status_code == 200:
                        auth = (renew.json() or {}).get("auth") or {}
                        ttl = int(auth.get("lease_duration") or 0)
                        if ttl > 0:
                            self._expires_at = time.monotonic() + ttl
                            self._renewable = bool(auth.get("renewable", False))
                            return cur
                except (httpx.HTTPError, ValueError):
                    pass

            # Full AppRole login
            try:
                resp = await client.post(
                    f"/v1/auth/{quote(self._approle_mount)}/login",
                    json={
                        "role_id": self._role_id,
                        "secret_id": self._secret_id.get_secret_value(),
                    },
                    headers={"X-Vault-Request": "true"},
                )
            except httpx.TimeoutException:
                raise SecretProviderUnavailableError("OpenBao AppRole authentication timed out") from None
            except httpx.HTTPError:
                raise SecretProviderUnavailableError("OpenBao AppRole authentication unreachable") from None

            if resp.status_code in (400, 401, 403):
                raise SecretAccessDeniedError(f"OpenBao AppRole login denied (HTTP {resp.status_code})")
            if resp.status_code >= 500:
                raise SecretProviderUnavailableError(f"OpenBao unavailable during AppRole login (HTTP {resp.status_code})")
            if resp.status_code != 200:
                raise SecretProviderError(f"Unexpected OpenBao AppRole response (HTTP {resp.status_code})")

            try:
                auth = (resp.json() or {}).get("auth") or {}
                client_token = auth.get("client_token")
                ttl = int(auth.get("lease_duration") or 3600)
            except (ValueError, TypeError):
                client_token = None
                ttl = 0

            if not isinstance(client_token, str) or not client_token.strip():
                raise SecretProviderError("OpenBao AppRole login returned no client token")

            self._active_token = SecretStr(client_token)
            self._expires_at = time.monotonic() + max(ttl, 60)
            self._renewable = bool(auth.get("renewable", False))
            return client_token


class OpenBaoSecretProvider(SecretProvider):
    name = "openbao"

    def __init__(
        self,
        *,
        addr: str,
        token: SecretStr,
        mount_point: str,
        path_prefix: str,
        connect_timeout: float,
        request_timeout: float,
        ca_cert: Optional[str] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        role_id: str = "",
        secret_id: SecretStr = SecretStr(""),
        approle_mount: str = "approle",
    ):
        self._addr = addr.rstrip("/")
        self._token = token
        self._mount = mount_point
        self._prefix = path_prefix
        self._timeout = httpx.Timeout(request_timeout, connect=connect_timeout)
        self._verify = ca_cert or True
        self._transport = transport
        self._token_mgr = _OpenBaoTokenManager(
            static_token=token,
            role_id=role_id,
            secret_id=secret_id,
            approle_mount=approle_mount,
        )

    def __repr__(self) -> str:
        return f"<OpenBaoSecretProvider addr={self._addr} mount={self._mount}>"

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._addr,
            timeout=self._timeout,
            verify=self._verify,
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
        )

    async def read_secret(self, path: str, *, version: Optional[int] = None) -> SecretRecord:
        validate_secret_path(path, self._prefix)
        url = f"/v1/{quote(self._mount)}/data/{quote(path)}"
        params = {"version": str(version)} if version is not None else None

        async with self._client() as client:
            for attempt in (0, 1):
                tok = await self._token_mgr.get_token(client, force_reauth=(attempt == 1))
                headers = {"X-Vault-Token": tok, "X-Vault-Request": "true"}
                try:
                    response = await client.get(url, params=params, headers=headers)
                except httpx.TimeoutException:
                    raise SecretProviderUnavailableError("OpenBao request timed out") from None
                except httpx.HTTPError:
                    raise SecretProviderUnavailableError("OpenBao is unreachable") from None
                finally:
                    del headers

                if response.status_code in (401, 403) and attempt == 0 and self._token_mgr.uses_approle:
                    continue
                break

        status = response.status_code
        if status == 200:
            return self._parse_kv2(response, path)
        if status == 404:
            raise SecretNotFoundError(f"No secret at reference {path}")
        if status in (401, 403):
            raise SecretAccessDeniedError(f"OpenBao denied read of reference {path} (HTTP {status})")
        if status == 429 or status >= 500:
            raise SecretProviderUnavailableError(f"OpenBao unavailable (HTTP {status})")
        raise SecretProviderError(f"Unexpected OpenBao response (HTTP {status})")

    @staticmethod
    def _parse_kv2(response: httpx.Response, path: str) -> SecretRecord:
        try:
            body = response.json()
        except ValueError:
            raise MalformedSecretError("OpenBao returned a non-JSON response") from None

        envelope = body.get("data") if isinstance(body, dict) else None
        if not isinstance(envelope, dict):
            raise MalformedSecretError("OpenBao response has no KV v2 data envelope")
        data = envelope.get("data")
        metadata = envelope.get("metadata") or {}
        if not isinstance(metadata, dict):
            raise MalformedSecretError("OpenBao response metadata is malformed")

        if metadata.get("destroyed") or metadata.get("deletion_time") or data is None:
            raise SecretNotFoundError(f"Secret at reference {path} is deleted or destroyed")
        if not isinstance(data, dict):
            raise MalformedSecretError("OpenBao KV v2 data is not an object")

        version = metadata.get("version")
        return SecretRecord(data=data, version=version if isinstance(version, int) else None)

    def _token_fingerprint(self) -> str:
        return self._token_mgr.current_fingerprint()

    async def health(self) -> ProviderHealth:
        start = time.monotonic()
        try:
            async with self._client() as client:
                response = await client.get("/v1/sys/health")
        except httpx.HTTPError:
            return ProviderHealth(self.name, False, "OpenBao unreachable")
        latency = round((time.monotonic() - start) * 1000, 2)

        auth_mode = "AppRole" if self._token_mgr.uses_approle else "scoped-token"
        if response.status_code == 200:
            return ProviderHealth(
                self.name,
                True,
                f"OpenBao reachable, unsealed, active ({auth_mode}, fingerprint {self._token_fingerprint()})",
                latency,
            )
        detail = {
            429: "OpenBao node is a standby",
            501: "OpenBao is not initialized",
            503: "OpenBao is sealed",
        }.get(response.status_code, f"OpenBao health returned HTTP {response.status_code}")
        return ProviderHealth(self.name, False, detail, latency)
