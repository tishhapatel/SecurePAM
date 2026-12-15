"""
Standard Web Access Gateway (STANDARD_PROXY) endpoints.

    POST /sessions/web-proxy/launch                 -> validate JIT & pin target IP -> ACTIVE session
    ANY  /sessions/web-proxy/{id}/http              -> proxy root HTTP(S) request
    ANY  /sessions/web-proxy/{id}/http/{subpath}    -> proxy subpath HTTP(S) request
    WS   /sessions/web-proxy/{id}/ws                -> first-frame ticket -> WebSocket relay to pinned IP
"""

import asyncio
import hashlib
import hmac
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import client_ip, write_audit_log
from app.core.config import settings
from app.core.deps import PermissionChecker, check_step_up_mfa, get_current_active_user, get_current_user, get_db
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
    resolve_and_pin_host,
)

router = APIRouter(prefix="/sessions", tags=["Standard web proxy sessions"])
_jit = JITService()
_optional_bearer = HTTPBearer(auto_error=False)
_PROXY_COOKIE_NAME = "pam_web_proxy"


def _sign_proxy_cookie(*, session_id: uuid.UUID, user_id: uuid.UUID, exp: int) -> str:
    payload = f"{session_id}:{user_id}:{exp}"
    sig = hmac.new(settings.SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def _verify_proxy_cookie(token: str, expected_session_id: uuid.UUID) -> Optional[uuid.UUID]:
    parts = token.split(":")
    if len(parts) != 4:
        return None
    sid_s, uid_s, exp_s, sig = parts
    try:
        sid = uuid.UUID(sid_s)
        uid = uuid.UUID(uid_s)
        exp = int(exp_s)
    except (ValueError, TypeError):
        return None
    if sid != expected_session_id or exp < int(time.time()):
        return None
    expected = hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        f"{sid}:{uid}:{exp}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return uid


async def _resolve_proxy_request_user(
    session_id: uuid.UUID,
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_optional_bearer),
    db: AsyncSession = Depends(get_db),
) -> User:
    if credentials is not None:
        return await get_current_user(request=request, credentials=credentials, db=db)

    cookie_val = request.cookies.get(_PROXY_COOKIE_NAME, "")
    if cookie_val:
        uid = _verify_proxy_cookie(cookie_val, session_id)
        if uid is not None:
            user = (
                await db.execute(
                    select(User).where(User.id == uid, User.is_active == True, User.is_deleted == False)  # noqa: E712
                )
            ).scalar_one_or_none()
            if user is not None:
                return user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


class WebProxyLaunch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: uuid.UUID
    application_id: uuid.UUID


async def _audit(db: AsyncSession, actor: Optional[User], action: str, *, session_id=None, request_id=None,
                 application_id=None, source_ip=None, result="SUCCESS", severity="INFO", **metadata):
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

    ticket = await ticket_service.issue_ticket(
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
    return {
        "session_id": str(session.id),
        "session_number": session.session_number,
        "status": "ACTIVE",
        "mode": "STANDARD_PROXY",
        "ticket": ticket,
        "proxy_url": f"/api/v1/sessions/web-proxy/{session.id}/http{start_path}",
        "ws_url": f"/api/v1/sessions/web-proxy/{session.id}/ws",
        "connection": {
            "protocol": app_row.protocol.lower(),
            "target_application": app_row.name,
            "mode": "STANDARD_PROXY",
            "is_connected": True,
        },
        "message": "Standard web proxy session is active.",
    }


async def _authorize_proxy_request(
    db: AsyncSession, session_id: uuid.UUID, current_user: User, gateway: StandardWebProxyGateway
) -> tuple[Session, Application, StandardWebProxySession]:
    session = await db.get(Session, session_id)
    if session is None or session.user_id != current_user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Web proxy session not found")
    if session.status != "ACTIVE" or session.protocol not in ("HTTP", "HTTPS") or not session.application_id:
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
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Application is disabled or no longer in STANDARD_PROXY mode")

    grant = await db.get(JITGrant, session.jit_grant_id) if session.jit_grant_id else None
    live_grant = await _jit.live_grant(
        db, grant, user_id=current_user.id, target_id=app_row.id, protocol=app_row.protocol
    )
    if live_grant is None:
        await gateway.close_connection(session.id)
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


@router.post("/web-proxy/{session_id}/browser-session")
async def authorize_web_proxy_browser_session(
    session_id: uuid.UUID,
    response: Response,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    gateway: StandardWebProxyGateway = Depends(get_web_proxy_gateway),
):
    """Mint a session-path-scoped HttpOnly cookie so proxied iframes/tabs authenticate safely."""
    try:
        session, _, _ = await _authorize_proxy_request(db, session_id, current_user, gateway)
    except ProxyDestinationError as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, exc.detail)
    exp = int(time.time()) + 900
    cookie_val = _sign_proxy_cookie(session_id=session.id, user_id=current_user.id, exp=exp)
    response.set_cookie(
        key=_PROXY_COOKIE_NAME,
        value=cookie_val,
        max_age=900,
        path=f"/api/v1/sessions/web-proxy/{session.id}/http",
        httponly=True,
        samesite="lax",
    )
    return {"ok": True}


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
    current_user: User = Depends(_resolve_proxy_request_user),
    gateway: StandardWebProxyGateway = Depends(get_web_proxy_gateway),
):
    """Reverse-proxy a registered application HTTP(S) request via its server-side pinned IP."""
    src_ip = client_ip(request)
    try:
        session, app_row, entry = await _authorize_proxy_request(db, session_id, current_user, gateway)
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
