"""
Standard Web Access Gateway (STANDARD_PROXY) — application-ID-scoped HTTP(S) & WS reverse proxy.

Unlike ISOLATED_BROWSER (remote Xvfb/Chromium over noVNC), STANDARD_PROXY proxies registered
internal web applications directly through FastAPI using strictly server-derived destinations:
  * never reads or trusts a destination URL from query params, headers, or JSON body;
  * resolves DNS at launch time, blocks loopback / link-local / metadata / reserved CIDRs, and
    pins the resolved IP for the lifetime of the session (DNS-rebinding defense);
  * validates live Session + active JITGrant + active User + active Application on EVERY request;
  * enforces upload_allowed / download_allowed policy flags and rewrites same-origin redirects.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import uuid
from dataclasses import dataclass, field
import http.cookies
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.core.ssrf import SSRFValidationError, validate_application_target

logger = logging.getLogger("securepam.web_proxy")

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
    upstream_cookies: dict[str, str] = field(default_factory=dict)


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
    """Validate target metadata and pin resolved safe IP against DNS rebinding."""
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


class StandardWebProxyGateway:
    """Registry and HTTP relay manager for live STANDARD_PROXY sessions."""

    def __init__(self) -> None:
        self._live: Dict[uuid.UUID, StandardWebProxySession] = {}

    def register(self, entry: StandardWebProxySession) -> StandardWebProxySession:
        self._live[entry.session_id] = entry
        return entry

    def get_live_connection(self, session_id: uuid.UUID) -> Optional[StandardWebProxySession]:
        return self._live.get(session_id)

    async def close_connection(self, session_id: uuid.UUID) -> None:
        self._live.pop(session_id, None)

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
        if body and not entry.upload_allowed:
            raise ProxyDestinationError("UPLOAD_NOT_ALLOWED", "File or payload uploads are blocked for this application.")

        ip_host = f"[{entry.pinned_ip}]" if ":" in entry.pinned_ip else entry.pinned_ip
        upstream_url = f"{entry.scheme}://{ip_host}:{entry.port}{target_path}"
        if query:
            upstream_url = f"{upstream_url}?{query}"

        fwd_headers = {
            k: v for k, v in headers.items() if k.lower() not in _HOP_BY_HOP_HEADERS and k.lower() != "cookie"
        }
        fwd_headers["Host"] = f"{entry.hostname}:{entry.port}" if entry.port not in (80, 443) else entry.hostname
        if entry.upstream_cookies:
            fwd_headers["Cookie"] = "; ".join(f"{ck}={cv}" for ck, cv in entry.upstream_cookies.items())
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

        content_disp = resp.headers.get("content-disposition", "")
        if "attachment" in content_disp.lower() and not entry.download_allowed:
            raise ProxyDestinationError("DOWNLOAD_NOT_ALLOWED", "File downloads are blocked for this application.")

        for raw_sc in resp.headers.get_list("set-cookie"):
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(raw_sc)
            except http.cookies.CookieError:
                continue
            for ck, morsel in jar.items():
                max_age = str(morsel.get("max-age") or "").strip()
                if max_age == "0" or morsel.value == "":
                    entry.upstream_cookies.pop(ck, None)
                else:
                    entry.upstream_cookies[ck] = morsel.value

        resp_headers: dict[str, str] = {}
        for k, v in resp.headers.items():
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS or kl in ("set-cookie", "content-security-policy", "x-frame-options"):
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
                    resp_headers["Location"] = f"/api/v1/sessions/web-proxy/{entry.session_id}/http{rel}"
                else:
                    rel = "/" + v.lstrip("/")
                    resp_headers["Location"] = f"/api/v1/sessions/web-proxy/{entry.session_id}/http{rel}"
                continue
            resp_headers[k] = v

        # Strict security headers on proxied responses
        resp_headers["X-Content-Type-Options"] = "nosniff"
        resp_headers["Referrer-Policy"] = "no-referrer"
        resp_headers["X-Frame-Options"] = "SAMEORIGIN"
        resp_headers["Cache-Control"] = "no-store"

        return resp.status_code, resp_headers, resp.content


_proxy_gateway: Optional[StandardWebProxyGateway] = None


def get_web_proxy_gateway() -> StandardWebProxyGateway:
    global _proxy_gateway
    if _proxy_gateway is None:
        _proxy_gateway = StandardWebProxyGateway()
    return _proxy_gateway
