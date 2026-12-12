"""
Credential WRITER for the integrated asset-credential workflow and genuine rotation (admin-only).

Uses a separate OpenBao identity (AppRole `securepam-writer` or `OPENBAO_WRITER_TOKEN`, policy
`securepam-writer`: create+update on registered paths, no read) so the backend's runtime reader
never gains write access. Supports KV v2 CAS (`cas`) for version-safe concurrent rotation.
"""

from typing import Optional
from urllib.parse import quote

import httpx
from pydantic import SecretStr

from app.core.config import settings
from app.secret_providers.base import (
    SecretAccessDeniedError,
    SecretProviderError,
    SecretProviderUnavailableError,
)
from app.secret_providers.openbao import _OpenBaoTokenManager
from app.secret_providers.paths import validate_secret_path


class CredentialWriterNotConfigured(SecretProviderError):
    """Provisioning is disabled in this deployment (no writer identity / not OpenBao)."""


class OpenBaoCredentialWriter:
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
        self._addr, self._token, self._mount, self._prefix = (
            addr.rstrip("/"),
            token,
            mount_point,
            path_prefix,
        )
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
        return f"<OpenBaoCredentialWriter addr={self._addr} mount={self._mount}>"

    async def write(self, path: str, data: dict, *, cas: Optional[int] = None) -> int:
        """Create/update one KV v2 secret; returns the new version. Never echoes the data."""
        validate_secret_path(path, self._prefix)
        payload: dict = {"data": data}
        if cas is not None:
            payload["options"] = {"cas": cas}

        async with httpx.AsyncClient(
            base_url=self._addr,
            timeout=self._timeout,
            verify=self._verify,
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            for attempt in (0, 1):
                tok = await self._token_mgr.get_token(client, force_reauth=(attempt == 1))
                headers = {"X-Vault-Token": tok, "X-Vault-Request": "true"}
                try:
                    response = await client.post(
                        f"/v1/{quote(self._mount)}/data/{quote(path)}",
                        json=payload,
                        headers=headers,
                    )
                except httpx.TimeoutException:
                    raise SecretProviderUnavailableError("OpenBao request timed out") from None
                except httpx.HTTPError:
                    raise SecretProviderUnavailableError(
                        "OpenBao is unreachable (or its certificate is not trusted)"
                    ) from None
                finally:
                    del headers

                if response.status_code in (401, 403) and attempt == 0 and self._token_mgr.uses_approle:
                    continue
                break

        del payload, data
        if response.status_code in (401, 403):
            raise SecretAccessDeniedError(f"OpenBao denied the write to {path} (HTTP {response.status_code})")
        if response.status_code == 429 or response.status_code >= 500:
            raise SecretProviderUnavailableError(f"OpenBao unavailable (HTTP {response.status_code})")
        if response.status_code not in (200, 204):
            raise SecretProviderError(f"Unexpected OpenBao response (HTTP {response.status_code})")
        try:
            version = ((response.json() or {}).get("data") or {}).get("version")
        except ValueError:
            version = None
        if not isinstance(version, int):
            raise SecretProviderError("OpenBao did not report the written version")
        return version


def writer_status() -> tuple[bool, str]:
    if settings.SECRET_PROVIDER != "openbao":
        return (
            False,
            "Credential provisioning needs the OpenBao secret provider; this deployment uses the "
            "development stand-in, which must never hold real credentials.",
        )
    has_approle = bool(
        settings.OPENBAO_WRITER_ROLE_ID.strip()
        and settings.OPENBAO_WRITER_SECRET_ID.get_secret_value().strip()
    )
    if not settings.OPENBAO_WRITER_TOKEN.get_secret_value() and not has_approle:
        return (
            False,
            "No credential-writer identity is configured (OPENBAO_WRITER_TOKEN or OPENBAO_WRITER_ROLE_ID/SECRET_ID).",
        )
    return True, "OpenBao credential writer configured."


def get_credential_writer() -> OpenBaoCredentialWriter:
    ok, reason = writer_status()
    if not ok:
        raise CredentialWriterNotConfigured(reason)
    return OpenBaoCredentialWriter(
        addr=settings.OPENBAO_ADDR,
        token=settings.OPENBAO_WRITER_TOKEN,
        mount_point=settings.OPENBAO_MOUNT_POINT,
        path_prefix=settings.OPENBAO_SECRET_PATH_PREFIX,
        connect_timeout=settings.OPENBAO_CONNECT_TIMEOUT_SECONDS,
        request_timeout=settings.OPENBAO_REQUEST_TIMEOUT_SECONDS,
        ca_cert=settings.OPENBAO_CA_CERT or None,
        role_id=settings.OPENBAO_WRITER_ROLE_ID,
        secret_id=settings.OPENBAO_WRITER_SECRET_ID,
        approle_mount=settings.OPENBAO_APPROLE_MOUNT,
    )
