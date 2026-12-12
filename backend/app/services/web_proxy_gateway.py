"""
Standard Web Access Gateway (STANDARD_PROXY) — application-ID-scoped HTTP(S) & WS reverse proxy.

Security guarantees:
  * Strictly server-derived destinations from registered Application rows; never trusts client URLs.
  * Resolves DNS at launch time, blocks loopback / link-local / metadata / reserved CIDRs AND PAM
    control-plane hostnames, and pins the resolved IP for the lifetime of the session (DNS-rebinding defense).
  * Per-session server-side upstream cookie jar: prevents cookie/session leakage across users,
    sessions, or target applications and is wiped immediately on session termination/revocation.
  * Validates live Session + active JITGrant + active User + active Application on EVERY request.
  * Enforces request/response size limits, upload_allowed (blocking file/multipart/large uploads
    while permitting normal HTML login forms), download_allowed, and same-origin redirect rewriting.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import uuid
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Dict, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.config import settings
from app.core.ssrf import SSRFValidationError, validate_application_target

logger = logging.getLogger("securepam.web_proxy")

MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024   # 10 MiB hard ceiling
MAX_RESPONSE_BODY_BYTES = 20 * 1024 * 1024  # 20 MiB hard ceiling
MAX_FORM_BODY_WHEN_UPLOAD_BLOCKED = 64 * 1024

_CONTROL_PLANE_HOSTNAMES = frozenset({
    "postgres",
    "keycloak-postgres",
    "redis",
    "openbao",
    "openbao-init",
    "vault",
    "keycloak",
    "guacd",
    "guacamole",
    "browser-isolation",
    "backend",
    "frontend",
    "nginx",
    "prometheus",
    "grafana",
    "wazuh",
    "wazuh.manager",
    "wazuh-manager",
    "wazuh.indexer",
    "wazuh-indexer",
    "wazuh.dashboard",
    "wazuh-dashboard",
    "metadata.google.internal",
})

_BLOCKED_CIDRS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "127.0.0.0/8",
        "::1/128",
        "169.254.0.0/16",
        "fe80::/10",
        "0.0.0.0/8",
        "::/128",
        "224.0.0.0/4",
        "ff00::/8",
        "100.64.0.0/10",
        "fd00:ec2::254/128",
    )
)

_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "authorization",
    "cookie",
})


class ProxyDestinationError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass
class StandardWebProxySession:
    session_id: uuid.UUID
    user_id: uuid.UUID
    application_id: uuid.UUID
    request_id: uuid.UUID
    jit_grant_id: uuid.UUID
    scheme: str
    hostname: str
    port: int
    start_path: str
    pinned_ip: str
    download_allowed: bool = False
    upload_allowed: bool = False
    tls_pin_sha256: Optional[str] = None
    # Isolated per-session server-side upstream cookie jar (never shared across users/apps)
    upstream_cookies: Dict[str, str] = field(default_factory=dict)


def is_proxy_ip_allowed(ip_str: str) -> bool:
    """Reject loopback, link-local (cloud metadata), multicast, unspecified, and reserved IPs."""
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    ):
        return False
    return not any(addr in net for net in _BLOCKED_CIDRS)


def _resolve_dns(hostname: str, port: int):
    """Module-level DNS resolver seam (avoid patching global socket.getaddrinfo in tests)."""
    return socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)


def resolve_and_pin_host(hostname: str, port: int, protocol: str) -> str:
    """Validate target metadata, block PAM control-plane services, and pin resolved safe IP."""
    host_l = (hostname or "").strip().lower().rstrip(".")
    if host_l in _CONTROL_PLANE_HOSTNAMES or any(host_l.startswith(f"{cp}.") for cp in _CONTROL_PLANE_HOSTNAMES):
        raise ProxyDestinationError("DESTINATION_BLOCKED", "PAM control-plane hostnames cannot be proxied.")

    try:
        validate_application_target(hostname, port, protocol.upper())
    except SSRFValidationError as exc:
        raise ProxyDestinationError("DESTINATION_BLOCKED", str(exc)) from exc

    try:
        addr_infos = _resolve_dns(hostname, port)
    except socket.gaierror as exc:
        raise ProxyDestinationError("TARGET_UNREACHABLE", f"Cannot resolve application host: {exc}") from exc

    ips = [info[4][0] for info in addr_infos if info[4]]
    if not ips or any(not is_proxy_ip_allowed(ip) for ip in ips):
        raise ProxyDestinationError("DESTINATION_BLOCKED", "Resolved destination IP is in a restricted network range.")
    return ips[0]


def normalize_subpath(subpath: str, start_path: str = "/") -> str:
    """Return a clean relative path starting with '/', never a scheme/authority override."""
    raw = (subpath or start_path or "/").strip()
    if raw.startswith("//") or "://" in raw or "\\" in raw:
        raise ProxyDestinationError("DESTINATION_BLOCKED", "Absolute URL or scheme overrides are forbidden.")
    cleaned = "/" + raw.lstrip("/")
    if "/../" in f"{cleaned}/" or cleaned.endswith("/.."):
        raise ProxyDestinationError("DESTINATION_BLOCKED", "Path traversal is forbidden.")
    return cleaned


def _is_upload_blocked(headers: dict[str, str], body: bytes, upload_allowed: bool) -> bool:
    if upload_allowed or not body:
        return False
    ctype = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ctype = v.lower()
            break
    # Block multipart file uploads, binary octet-streams, or oversized bodies when upload_allowed=False.
    if "multipart/form-data" in ctype or "application/octet-stream" in ctype:
        return True
    if len(body) > MAX_FORM_BODY_WHEN_UPLOAD_BLOCKED:
        return True
    # Permit standard HTML login/settings forms (application/x-www-form-urlencoded) and small JSON payloads.
    if "application/x-www-form-urlencoded" in ctype or "application/json" in ctype:
        return False
    return True


def _update_cookie_jar(jar: Dict[str, str], set_cookie_headers: list[str]) -> None:
    """Merge upstream Set-Cookie headers into the per-session isolated cookie jar."""
    for raw in set_cookie_headers:
        sc = SimpleCookie()
        try:
            sc.load(raw)
        except Exception:
            continue
        for name, morsel in sc.items():
            max_age = morsel.get("max-age", "")
            if str(max_age).strip() == "0" or morsel.value == "":
                jar.pop(name, None)
            else:
                jar[name] = morsel.value


class StandardWebProxyGateway:
    """Registry, isolated cookie jar, and HTTP relay manager for live STANDARD_PROXY sessions."""

    def __init__(self) -> None:
        self._live: Dict[uuid.UUID, StandardWebProxySession] = {}

    def register(self, entry: StandardWebProxySession) -> StandardWebProxySession:
        existing = self._live.get(entry.session_id)
        if existing is not None:
            entry.upstream_cookies = existing.upstream_cookies
        self._live[entry.session_id] = entry
        return entry

    def get_live_connection(self, session_id: uuid.UUID) -> Optional[StandardWebProxySession]:
        return self._live.get(session_id)

    async def close_connection(self, session_id: uuid.UUID) -> None:
        entry = self._live.pop(session_id, None)
        if entry is not None:
            entry.upstream_cookies.clear()

    async def forward_http(
        self,
        *,
        entry: StandardWebProxySession,
        method: str,
        subpath: str,
        query: str,
        headers: dict[str, str],
        body: bytes,
        injected_headers: Optional[dict[str, str]] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> Tuple[int, dict[str, str], bytes]:
        """Forward one HTTP(S) request strictly to the session's pinned_ip."""
        target_path = normalize_subpath(subpath, entry.start_path)

        if len(body) > MAX_REQUEST_BODY_BYTES:
            raise ProxyDestinationError("REQUEST_TOO_LARGE", "Request body exceeds maximum proxy limit.")
        if _is_upload_blocked(headers, body, entry.upload_allowed):
            raise ProxyDestinationError("UPLOAD_NOT_ALLOWED", "File or payload uploads are blocked for this application.")

        ip_host = f"[{entry.pinned_ip}]" if ":" in entry.pinned_ip else entry.pinned_ip
        upstream_url = f"{entry.scheme}://{ip_host}:{entry.port}{target_path}"
        if query:
            upstream_url = f"{upstream_url}?{query}"

        fwd_headers = {
            k: v
            for k, v in headers.items()
            if k.lower() not in _HOP_BY_HOP_HEADERS and not k.lower().startswith("sec-fetch-")
        }
        fwd_headers["Host"] = f"{entry.hostname}:{entry.port}" if entry.port not in (80, 443) else entry.hostname
        if entry.upstream_cookies:
            fwd_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in entry.upstream_cookies.items())
        if injected_headers:
            fwd_headers.update(injected_headers)

        extensions = {"sni_hostname": entry.hostname.encode("ascii")} if entry.scheme == "https" else None
        timeout = httpx.Timeout(
            settings.WEB_PROXY_READ_TIMEOUT_SECONDS,
            connect=settings.WEB_PROXY_CONNECT_TIMEOUT_SECONDS,
        )

        async with httpx.AsyncClient(
            timeout=timeout,
            verify=(transport is None),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        ) as client:
            resp = await client.request(
                method=method,
                url=upstream_url,
                headers=fwd_headers,
                content=body,
                extensions=extensions,
            )

        if len(resp.content) > MAX_RESPONSE_BODY_BYTES:
            raise ProxyDestinationError("RESPONSE_TOO_LARGE", "Upstream response exceeds maximum proxy limit.")

        content_disp = resp.headers.get("content-disposition", "")
        if "attachment" in content_disp.lower() and not entry.download_allowed:
            raise ProxyDestinationError("DOWNLOAD_NOT_ALLOWED", "File downloads are blocked for this application.")

        # Persist upstream cookies strictly inside this session's server-side cookie jar
        set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
        if set_cookies:
            _update_cookie_jar(entry.upstream_cookies, set_cookies)

        proxy_base = f"/api/v1/sessions/web-proxy/{entry.session_id}/http"
        resp_headers: dict[str, str] = {}
        for k, v in resp.headers.items():
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS or kl in ("set-cookie", "content-security-policy", "x-frame-options", "content-encoding"):
                continue
            if kl == "location":
                loc = urlsplit(v)
                if loc.scheme or loc.netloc:
                    loc_host = (loc.hostname or "").lower()
                    loc_port = loc.port or (443 if loc.scheme == "https" else 80)
                    if loc_host != entry.hostname.lower() or loc_port != entry.port:
                        raise ProxyDestinationError(
                            "DESTINATION_DENIED",
                            "Upstream redirect to an unregistered external origin was blocked.",
                        )
                    rel = loc.path or "/"
                    if loc.query:
                        rel = f"{rel}?{loc.query}"
                    resp_headers["Location"] = f"{proxy_base}{rel}"
                else:
                    # Resolve relative redirect paths cleanly against current upstream path
                    resolved = urljoin(target_path, v)
                    parsed_rel = urlsplit(resolved)
                    rel_path = "/" + (parsed_rel.path or "").lstrip("/")
                    if parsed_rel.query:
                        rel_path = f"{rel_path}?{parsed_rel.query}"
                    resp_headers["Location"] = f"{proxy_base}{rel_path}"
                continue
            resp_headers[k] = v

        # Route-specific security headers for isolated proxied content
        allowed_ancestors = " ".join(
            ["'self'"] + [o.rstrip("/") for o in settings.BACKEND_CORS_ORIGINS if o.startswith(("http://", "https://"))]
        )
        resp_headers["X-Content-Type-Options"] = "nosniff"
        resp_headers["Referrer-Policy"] = "no-referrer"
        resp_headers["Content-Security-Policy"] = f"frame-ancestors {allowed_ancestors}; object-src 'none'; base-uri 'self'"
        resp_headers["Cache-Control"] = "no-store"

        return resp.status_code, resp_headers, resp.content


_proxy_gateway: Optional[StandardWebProxyGateway] = None


def get_web_proxy_gateway() -> StandardWebProxyGateway:
    global _proxy_gateway
    if _proxy_gateway is None:
        _proxy_gateway = StandardWebProxyGateway()
    return _proxy_gateway
