"""
Standard Web Access Gateway (STANDARD_PROXY) endpoints.

    POST /sessions/web-proxy/launch                 -> validate JIT & pin target IP -> ACTIVE session + tickets
    POST /sessions/web-proxy/{id}/bootstrap         -> redeem single-use bootstrap ticket -> HttpOnly session cookie
    ANY  /sessions/web-proxy/{id}/http              -> proxy root HTTP(S) request (cookie or Bearer auth)
    ANY  /sessions/web-proxy/{id}/http/{subpath}    -> proxy subpath HTTP(S) request (cookie or Bearer auth)
    WS   /sessions/web-proxy/{id}/http/{subpath}    -> upstream WebSocket relay to pinned IP (cookie auth)
    WS   /sessions/web-proxy/{id}/ws                -> first-frame ticket -> control/keepalive stream
"""

import asyncio
import json
import secrets
import uuid
from datetime import datetime, timezone
from typing import Dict, Optional
from urllib.parse import urlsplit

import httpx
import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import client_ip, write_audit_log
from app.core.config import settings
from app.core.deps import (
    PermissionChecker,
    bearer_scheme,
    check_step_up_mfa,
    get_current_user,
    get_db,
)
from app.core.security import generate_session_number
from app.database.session import async_session_factory
from app.models.access_request import AccessRequest
from app.models.application import Application
from app.models.jit_grant import JITGrant
from app.models.session import Session, SessionEvent
from app.models.user import User
from app.services.jit_service import JITService
from app.services.session_policy import acquire_slot
from app.services.ssh_ticket import SSHTicketInvalidError, SSHTicketService, SSHTicketStorageError, get_ssh_ticket_service
from app.services.web_proxy_gateway import (
    ProxyDestinationError,
    StandardWebProxyGateway,
    StandardWebProxySession,
    get_web_proxy_gateway,
    normalize_subpath,
    resolve_and_pin_host,
)

router = APIRouter(prefix="/sessions", tags=["Standard web proxy sessions"])
_jit = JITService()

# In-memory fallback store for proxy session cookies when Redis is unavailable in unit tests
_LOCAL_PROXY_COOKIES: Dict[str, dict] = {}


def _proxy_cookie_name(session_id: uuid.UUID) -> str:
    return f"sp_proxy_{session_id.hex[:12]}"


async def _store_proxy_cookie(cookie_id: str, payload: dict, ttl_seconds: int) -> None:
    ttl = max(1, ttl_seconds)
    _LOCAL_PROXY_COOKIES[cookie_id] = {**payload, "exp": datetime.now(timezone.utc).timestamp() + ttl}
    try:
        r = aioredis.from_url(settings.REDIS_URL, decode_responses=True, socket_connect_timeout=1, socket_timeout=1)
        try:
            await r.set(f"sp_proxy_cookie:{cookie_id}", json.dumps(payload), ex=ttl)
        finally:
            await r.aclose()
    except Exception:
        pass


async def _load_proxy_cookie(cookie_id: str) -> Optional[dict]:
    try:
        r = aioredis.from_url(settings.REDIS_URL, decode_responses=True, socket_connect_timeout=1, socket_timeout=1)
        try:
            raw = await r.get(f"sp_proxy_cookie:{cookie_id}")
        finally:
            await r.aclose()
        if raw:
            return json.loads(raw)
    except Exception:
        pass
    rec = _LOCAL_PROXY_COOKIES.get(cookie_id)
    if rec and rec.get("exp", 0) > datetime.now(timezone.utc).timestamp():
        return rec
    _LOCAL_PROXY_COOKIES.pop(cookie_id, None)
    return None


async def _revoke_proxy_cookie(cookie_id: Optional[str]) -> None:
    if not cookie_id:
        return
    _LOCAL_PROXY_COOKIES.pop(cookie_id, None)
    try:
        r = aioredis.from_url(settings.REDIS_URL, decode_responses=True, socket_connect_timeout=1, socket_timeout=1)
        try:
            await r.delete(f"sp_proxy_cookie:{cookie_id}")
        finally:
            await r.aclose()
    except Exception:
        pass


class WebProxyLaunch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: uuid.UUID
    application_id: uuid.UUID


async def _audit(
    db: AsyncSession,
    actor: Optional[User],
    action: str,
    *,
    session_id=None,
    request_id=None,
    application_id=None,
    source_ip=None,
    result="SUCCESS",
    severity="INFO",
    **metadata,
):
    await write_audit_log(
        db,
        actor=actor,
        action=action,
        target_type="application",
        target_id=str(application_id) if application_id else None,
        request_id=request_id,
        session_id=session_id,
        source_ip=source_ip,
        result=result,
        severity=severity,
        metadata=metadata,
    )


@router.post("/web-proxy/launch", status_code=status.HTTP_201_CREATED)
async def launch_web_proxy_session(
    payload: WebProxyLaunch,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(PermissionChecker("sessions", "create")),
    gateway: StandardWebProxyGateway = Depends(get_web_proxy_gateway),
    ticket_service: SSHTicketService = Depends(get_ssh_ticket_service),
):
    if not settings.WEB_PROXY_ENABLED:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Standard web proxy gateway is disabled.")

    source_ip = client_ip(request)
    app_row = await db.get(Application, payload.application_id)
    if app_row is None or app_row.is_deleted:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Application not found")
    access_request = await db.get(AccessRequest, payload.request_id)
    if access_request is None or access_request.user_id != current_user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Access request not found")
    if access_request.application_id != app_row.id:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Access request is for a different target")
    if app_row.protocol not in ("HTTP", "HTTPS") or access_request.protocol != app_row.protocol:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Target and request must both be HTTP/HTTPS")

    async def deny(reason: str, detail: str, code: int = status.HTTP_403_FORBIDDEN):
        await _audit(
            db, current_user, "SESSION_LAUNCH_DENIED",
            request_id=access_request.id, application_id=app_row.id, source_ip=source_ip,
            result="DENIED", severity="MEDIUM", reason=reason, protocol=app_row.protocol, mode="STANDARD_PROXY",
        )
        await db.commit()
        raise HTTPException(code, detail)

    if app_row.access_mode != "STANDARD_PROXY":
        await deny("ACCESS_MODE_NOT_STANDARD_PROXY", "This application is not configured for standard web proxying.")
    if not app_row.enabled or app_row.status != "ACTIVE":
        await deny("APPLICATION_DISABLED", "This application is not available.")
    if access_request.status != "ACTIVE":
        await deny("ACCESS_REQUEST_NOT_ACTIVE", "This access request is not active.")
    if not check_step_up_mfa(request, required=bool(access_request.mfa_required)):
        await deny("STEP_UP_MFA_REQUIRED", "Fresh MFA verification is required before launching this session.")

    grant = await _jit.grant_for_request(
        db, request_id=access_request.id, user_id=current_user.id, target_id=app_row.id, protocol=app_row.protocol
    )
    if grant is None:
        await deny("NO_VALID_JIT_GRANT", "No valid just-in-time grant for this request.")

    try:
        pinned_ip = resolve_and_pin_host(app_row.hostname, app_row.port, app_row.protocol)
    except ProxyDestinationError as exc:
        await deny(exc.code, exc.detail)

    await acquire_slot(
        db, current_user, protocol=app_row.protocol, source_ip=source_ip, request_id=access_request.id, asset_id=None
    )

    now = datetime.now(timezone.utc)
    session = Session(
        session_number=generate_session_number(),
        user_id=current_user.id,
        application_id=app_row.id,
        request_id=access_request.id,
        jit_grant_id=grant.id,
        protocol=app_row.protocol,
        status="ACTIVE",
        start_time=now,
        source_ip=source_ip,
        risk_score=access_request.risk_score,
        metadata_={"access_mode": "STANDARD_PROXY", "pinned_ip": pinned_ip},
    )
    db.add(session)
    await db.flush()
    db.add(SessionEvent(
        session_id=session.id,
        event_type="SESSION_STARTED",
        timestamp=now,
        details={"protocol": app_row.protocol, "mode": "STANDARD_PROXY", "pinned_ip": pinned_ip},
    ))

    proxy_entry = gateway.register(StandardWebProxySession(
        session_id=session.id,
        user_id=current_user.id,
        application_id=app_row.id,
        request_id=access_request.id,
        jit_grant_id=grant.id,
        scheme=app_row.protocol.lower(),
        hostname=app_row.hostname,
        port=app_row.port,
        start_path=app_row.start_path or "/",
        pinned_ip=pinned_ip,
        download_allowed=bool(app_row.download_allowed),
        upload_allowed=bool(app_row.upload_allowed),
        tls_pin_sha256=app_row.tls_pin_sha256,
    ))

    ws_ticket = await ticket_service.issue_ticket(
        session_id=session.id, user_id=current_user.id, asset_id=app_row.id,
        access_request_id=access_request.id, jit_grant_id=grant.id, ttl_seconds=60,
    )
    bootstrap_ticket = await ticket_service.issue_ticket(
        session_id=session.id, user_id=current_user.id, asset_id=app_row.id,
        access_request_id=access_request.id, jit_grant_id=grant.id, ttl_seconds=60,
    )
    await _audit(
        db, current_user, "SESSION_STARTED",
        session_id=session.id, request_id=access_request.id, application_id=app_row.id,
        source_ip=source_ip, protocol=app_row.protocol, mode="STANDARD_PROXY",
        session_number=session.session_number, pinned_ip=pinned_ip,
    )
    await db.commit()

    start_path = proxy_entry.start_path or "/"
    proxy_origin = settings.WEB_PROXY_PUBLIC_ORIGIN.rstrip("/")
    proxy_path = f"/api/v1/sessions/web-proxy/{session.id}/http{start_path}"
    bootstrap_path = f"/api/v1/sessions/web-proxy/{session.id}/bootstrap"
    return {
        "session_id": str(session.id),
        "session_number": session.session_number,
        "status": "ACTIVE",
        "mode": "STANDARD_PROXY",
        "ticket": ws_ticket,
        "bootstrap_ticket": bootstrap_ticket,
        "bootstrap_url": f"{proxy_origin}{bootstrap_path}" if proxy_origin else bootstrap_path,
        "proxy_url": f"{proxy_origin}{proxy_path}" if proxy_origin else proxy_path,
        "proxy_origin": proxy_origin or None,
        "ws_url": f"/api/v1/sessions/web-proxy/{session.id}/ws",
        "connection": {
            "protocol": app_row.protocol.lower(),
            "target_application": app_row.name,
            "mode": "STANDARD_PROXY",
            "is_connected": True,
        },
        "message": "Standard web proxy session is active.",
    }


@router.post("/web-proxy/{session_id}/bootstrap")
async def bootstrap_web_proxy_cookie(
    session_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    ticket_service: SSHTicketService = Depends(get_ssh_ticket_service),
):
    """Redeem a single-use bootstrap ticket (from POST body, never URL) and mint a host-only,
    path-scoped HttpOnly cookie bound to this session and its remaining JIT grant lifetime."""
    ticket_value: Optional[str] = None
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/json" in ctype:
        try:
            body = await request.json()
            if isinstance(body, dict) and isinstance(body.get("ticket"), str):
                ticket_value = body["ticket"]
        except ValueError:
            pass
    else:
        try:
            form = await request.form()
            raw_t = form.get("ticket")
            if isinstance(raw_t, str):
                ticket_value = raw_t
        except Exception:
            pass

    if not ticket_value:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Missing single-use bootstrap ticket")

    session = await db.get(Session, session_id)
    if session is None or session.status != "ACTIVE" or not session.application_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Web proxy session is not active")

    app_row = await db.get(Application, session.application_id)
    if app_row is None or app_row.is_deleted or not app_row.enabled or app_row.access_mode != "STANDARD_PROXY":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Application is unavailable")

    grant = await db.get(JITGrant, session.jit_grant_id) if session.jit_grant_id else None
    live_grant = await _jit.live_grant(
        db, grant, user_id=session.user_id, target_id=app_row.id, protocol=app_row.protocol
    )
    if live_grant is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "JIT grant has expired or been revoked")

    try:
        await ticket_service.consume_ticket(
            ticket=ticket_value,
            expected_session_id=session.id,
            expected_user_id=session.user_id,
            expected_asset_id=app_row.id,
        )
    except (SSHTicketInvalidError, SSHTicketStorageError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid, expired, or replayed bootstrap ticket")

    remaining = max(1, int((live_grant.expires_at - datetime.now(timezone.utc)).total_seconds()))
    cookie_id = secrets.token_urlsafe(32)
    await _store_proxy_cookie(
        cookie_id,
        {
            "session_id": str(session.id),
            "user_id": str(session.user_id),
            "application_id": str(app_row.id),
            "jit_grant_id": str(live_grant.id),
        },
        ttl_seconds=remaining,
    )

    start_path = normalize_subpath(app_row.start_path or "/", "/")
    target_url = f"/api/v1/sessions/web-proxy/{session.id}/http{start_path}"
    resp = RedirectResponse(url=target_url, status_code=status.HTTP_303_SEE_OTHER)
    is_secure = bool(
        settings.WEB_PROXY_COOKIE_SECURE
        or request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto") == "https"
    )
    resp.set_cookie(
        key=_proxy_cookie_name(session.id),
        value=cookie_id,
        max_age=remaining,
        path=f"/api/v1/sessions/web-proxy/{session.id}/",
        httponly=True,
        secure=is_secure,
        samesite="lax",
    )
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


async def _resolve_proxy_user(
    session_id: uuid.UUID,
    request: Request,
    db: AsyncSession,
    credentials: Optional[HTTPAuthorizationCredentials],
) -> tuple[User, bool, Optional[str]]:
    """Authenticate a proxied browser request via its HttpOnly session cookie OR Bearer JWT.
    Returns (user, used_cookie_auth, cookie_id)."""
    cookie_id = request.cookies.get(_proxy_cookie_name(session_id))
    if cookie_id:
        record = await _load_proxy_cookie(cookie_id)
        if record is None or record.get("session_id") != str(session_id):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Proxy session cookie is invalid or expired")
        # CSRF defense for cookie-authenticated state-changing requests
        if request.method.upper() not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin") or request.headers.get("referer") or ""
            if origin:
                req_host = (request.headers.get("host") or "").lower()
                orig_netloc = urlsplit(origin).netloc.lower()
                if orig_netloc and req_host and orig_netloc != req_host:
                    raise HTTPException(status.HTTP_403_FORBIDDEN, "Cross-origin state-changing proxy request blocked")
        user = await db.get(User, uuid.UUID(record["user_id"]))
        if user is None or not user.is_active or user.is_deleted:
            await _revoke_proxy_cookie(cookie_id)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User account is inactive")
        return user, True, cookie_id

    if credentials is not None:
        user = await get_current_user(request=request, credentials=credentials, db=db)
        return user, False, None

    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentication required for web proxy session")


async def _authorize_proxy_request(
    db: AsyncSession,
    session_id: uuid.UUID,
    current_user: User,
    gateway: StandardWebProxyGateway,
    cookie_id: Optional[str] = None,
) -> tuple[Session, Application, StandardWebProxySession]:
    session = await db.get(Session, session_id)
    if session is None or session.user_id != current_user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Web proxy session not found")
    if session.status != "ACTIVE" or session.protocol not in ("HTTP", "HTTPS") or not session.application_id:
        await gateway.close_connection(session.id)
        await _revoke_proxy_cookie(cookie_id)
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Web proxy session is no longer active")

    app_row = await db.get(Application, session.application_id)
    if (
        app_row is None
        or app_row.is_deleted
        or not app_row.enabled
        or app_row.status != "ACTIVE"
        or app_row.access_mode != "STANDARD_PROXY"
    ):
        await gateway.close_connection(session.id)
        await _revoke_proxy_cookie(cookie_id)
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Application is disabled or no longer in STANDARD_PROXY mode")

    grant = await db.get(JITGrant, session.jit_grant_id) if session.jit_grant_id else None
    live_grant = await _jit.live_grant(
        db, grant, user_id=current_user.id, target_id=app_row.id, protocol=app_row.protocol
    )
    if live_grant is None:
        await gateway.close_connection(session.id)
        await _revoke_proxy_cookie(cookie_id)
        await db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Just-in-time access grant has expired or been revoked")

    entry = gateway.get_live_connection(session.id)
    if entry is None:
        pinned_ip = resolve_and_pin_host(app_row.hostname, app_row.port, app_row.protocol)
        entry = gateway.register(StandardWebProxySession(
            session_id=session.id,
            user_id=current_user.id,
            application_id=app_row.id,
            request_id=session.request_id,
            jit_grant_id=live_grant.id,
            scheme=app_row.protocol.lower(),
            hostname=app_row.hostname,
            port=app_row.port,
            start_path=app_row.start_path or "/",
            pinned_ip=pinned_ip,
            download_allowed=bool(app_row.download_allowed),
            upload_allowed=bool(app_row.upload_allowed),
            tls_pin_sha256=app_row.tls_pin_sha256,
        ))
    return session, app_row, entry


@router.api_route(
    "/web-proxy/{session_id}/http",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
@router.api_route(
    "/web-proxy/{session_id}/http/{subpath:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
async def proxy_standard_web_request(
    session_id: uuid.UUID,
    request: Request,
    subpath: str = "",
    db: AsyncSession = Depends(get_db),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    gateway: StandardWebProxyGateway = Depends(get_web_proxy_gateway),
):
    """Reverse-proxy a registered application HTTP(S) request via its server-side pinned IP."""
    src_ip = client_ip(request)
    current_user, _, cookie_id = await _resolve_proxy_user(session_id, request, db, credentials)

    try:
        session, app_row, entry = await _authorize_proxy_request(db, session_id, current_user, gateway, cookie_id)
    except ProxyDestinationError as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, exc.detail)

    body = await request.body()
    try:
        status_code, resp_headers, content = await gateway.forward_http(
            entry=entry,
            method=request.method,
            subpath=subpath or entry.start_path,
            query=request.url.query or "",
            headers=dict(request.headers),
            body=body,
        )
    except ProxyDestinationError as exc:
        await _audit(
            db, current_user, "DESTINATION_DENIED",
            session_id=session.id, request_id=session.request_id, application_id=app_row.id,
            source_ip=src_ip, result="DENIED", severity="HIGH", reason=exc.code, subpath=subpath,
        )
        await db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, exc.detail)
    except httpx.HTTPError:
        await _audit(
            db, current_user, "WEB_PROXY_REQUEST",
            session_id=session.id, request_id=session.request_id, application_id=app_row.id,
            source_ip=src_ip, result="FAILURE", severity="MEDIUM", method=request.method, subpath=subpath,
        )
        await db.commit()
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Registered web application could not be reached.")

    await _audit(
        db, current_user, "WEB_PROXY_REQUEST",
        session_id=session.id, request_id=session.request_id, application_id=app_row.id,
        source_ip=src_ip, result="SUCCESS", severity="INFO",
        method=request.method, subpath=f"/{subpath.lstrip('/')}" if subpath else entry.start_path,
        status_code=status_code,
    )
    await db.commit()
    return Response(content=content, status_code=status_code, headers=resp_headers)


@router.websocket("/web-proxy/{session_id}/http/{subpath:path}")
async def proxy_upstream_websocket(
    websocket: WebSocket,
    session_id: uuid.UUID,
    subpath: str = "",
    gateway: StandardWebProxyGateway = Depends(get_web_proxy_gateway),
):
    """Forward application WebSocket connections strictly to the session's pinned IP with isolated cookies."""
    cookie_id = websocket.cookies.get(_proxy_cookie_name(session_id))
    record = await _load_proxy_cookie(cookie_id) if cookie_id else None
    if record is None or record.get("session_id") != str(session_id):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    async with async_session_factory() as db:
        user = await db.get(User, uuid.UUID(record["user_id"]))
        if user is None or not user.is_active or user.is_deleted:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        try:
            _, _, entry = await _authorize_proxy_request(db, session_id, user, gateway, cookie_id)
        except (HTTPException, ProxyDestinationError):
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

    try:
        target_path = normalize_subpath(subpath, "/")
    except ProxyDestinationError:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    try:
        import websockets  # provided by uvicorn[standard]
    except ImportError:
        await websocket.close(code=status.WS_1011_INTERNAL_ERROR)
        return

    ws_scheme = "wss" if entry.scheme == "https" else "ws"
    ip_host = f"[{entry.pinned_ip}]" if ":" in entry.pinned_ip else entry.pinned_ip
    upstream_url = f"{ws_scheme}://{ip_host}:{entry.port}{target_path}"
    if websocket.url.query:
        upstream_url = f"{upstream_url}?{websocket.url.query}"

    extra_headers = {"Host": f"{entry.hostname}:{entry.port}" if entry.port not in (80, 443) else entry.hostname}
    if entry.upstream_cookies:
        extra_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in entry.upstream_cookies.items())

    await websocket.accept()
    try:
        async with websockets.connect(upstream_url, additional_headers=extra_headers, open_timeout=5) as upstream:
            async def client_to_upstream():
                while True:
                    msg = await websocket.receive_text()
                    await upstream.send(msg)

            async def upstream_to_client():
                async for msg in upstream:
                    if isinstance(msg, bytes):
                        await websocket.send_bytes(msg)
                    else:
                        await websocket.send_text(msg)

            async def jit_guard():
                while True:
                    await asyncio.sleep(2)
                    async with async_session_factory() as db:
                        row = await db.get(Session, session_id)
                        grant = await db.get(JITGrant, row.jit_grant_id) if (row and row.jit_grant_id) else None
                        if (
                            row is None
                            or row.status != "ACTIVE"
                            or grant is None
                            or grant.status != "ACTIVE"
                            or grant.expires_at <= datetime.now(timezone.utc)
                        ):
                            await gateway.close_connection(session_id)
                            await _revoke_proxy_cookie(cookie_id)
                            return

            tasks = [
                asyncio.create_task(client_to_upstream()),
                asyncio.create_task(upstream_to_client()),
                asyncio.create_task(jit_guard()),
            ]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass


@router.websocket("/web-proxy/{session_id}/ws")
async def web_proxy_websocket(
    websocket: WebSocket,
    session_id: uuid.UUID,
    ticket_service: SSHTicketService = Depends(get_ssh_ticket_service),
    gateway: StandardWebProxyGateway = Depends(get_web_proxy_gateway),
):
    """WebSocket ticket-authenticated control & keepalive stream for STANDARD_PROXY sessions."""
    await websocket.accept()
    ticket = None
    try:
        first = json.loads(await asyncio.wait_for(websocket.receive_text(), 5))
        if isinstance(first, dict) and first.get("type") == "auth":
            ticket = first.get("ticket")
    except (asyncio.TimeoutError, WebSocketDisconnect, json.JSONDecodeError, ValueError):
        pass
    if not isinstance(ticket, str) or not ticket:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    async with async_session_factory() as db:
        session = await db.get(Session, session_id)
        if session is None or session.status != "ACTIVE" or not session.application_id:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        try:
            await ticket_service.consume_ticket(
                ticket=ticket, expected_session_id=session.id,
                expected_user_id=session.user_id, expected_asset_id=session.application_id,
            )
        except (SSHTicketInvalidError, SSHTicketStorageError):
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

    await websocket.send_text(json.dumps({"type": "ready", "mode": "STANDARD_PROXY"}))
    try:
        while True:
            async with async_session_factory() as db:
                row = await db.get(Session, session_id)
                grant = await db.get(JITGrant, row.jit_grant_id) if (row and row.jit_grant_id) else None
                if (
                    row is None
                    or row.status != "ACTIVE"
                    or grant is None
                    or grant.status != "ACTIVE"
                    or grant.expires_at <= datetime.now(timezone.utc)
                ):
                    await gateway.close_connection(session_id)
                    await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                    return
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        return
