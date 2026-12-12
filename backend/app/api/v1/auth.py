"""
Authentication endpoints — login, token management, MFA status/enrollment, and Keycloak event webhook.

In DEV_MODE: Uses MockIdP with local JWT tokens.
In production: Uses Keycloak OIDC Authorization Code + PKCE (S256) and Keycloak-managed TOTP MFA.
"""

import hashlib
import hmac
import json
import time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlencode

import httpx
import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import client_ip, write_audit_log
from app.core.config import settings
from app.core.deps import get_current_active_user, get_db, get_token_identity
from app.core.security import (
    create_dev_access_token,
    create_dev_refresh_token,
    verify_password,
)
from app.auth.base import TokenIdentity, classify_auth_assurance
from app.models.audit import AuditLog
from app.models.user import User
from app.schemas.common import UserInfo

router = APIRouter(prefix="/auth", tags=["authentication"])


# --- Schemas ---

class LoginRequest(BaseModel):
    """Dev-mode login request."""
    username: str
    password: str


class TokenResponse(BaseModel):
    """Token response."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class AuthConfig(BaseModel):
    """Auth configuration for frontend."""
    dev_mode: bool
    auth_url: Optional[str] = None
    client_id: Optional[str] = None
    realm: Optional[str] = None
    base_url: Optional[str] = None
    logout_url: Optional[str] = None


class LogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: Optional[str] = None


class LogoutResponse(BaseModel):
    logged_out: bool
    idp_session_ended: bool = False


class WebhookIngestOut(BaseModel):
    accepted: bool
    imported: int
    event_id: Optional[str] = None
    mfa_state_updated: Optional[bool] = None


class MfaStatusOut(BaseModel):
    mfa_enabled: bool
    managed_by: str
    assurance_level: str = "PASSWORD_ONLY"
    step_up_enforced: bool
    step_up_max_age_seconds: int
    account_security_url: Optional[str] = None
    enroll_action_url: Optional[str] = None
    token_amr: list[str] = []
    token_acr: Optional[str] = None
    token_auth_time: Optional[int] = None


class MfaEnrollStartOut(BaseModel):
    provider: str
    action: str
    enrollment_url: str
    account_security_url: str
    instructions: str


# --- Endpoints ---

@router.get("/config", response_model=AuthConfig)
async def get_auth_config():
    """
    Return auth configuration for the frontend.
    Frontend uses this to determine whether to use dev login or OIDC redirect.
    """
    if settings.DEV_MODE:
        return AuthConfig(dev_mode=True)
    return AuthConfig(
        dev_mode=False,
        auth_url=settings.KEYCLOAK_AUTH_URL,
        client_id=settings.KEYCLOAK_CLIENT_ID,
        realm=settings.KEYCLOAK_REALM,
        base_url=settings.KEYCLOAK_URL.rstrip("/"),
        logout_url=f"{settings.KEYCLOAK_ISSUER_URL}/protocol/openid-connect/logout",
    )


@router.post("/login", response_model=TokenResponse)
async def dev_login(
    request: Request,
    body: LoginRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Dev-mode login endpoint.
    Only available when DEV_MODE=true.
    In production, authentication goes through Keycloak OIDC.
    """
    if not settings.DEV_MODE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Direct login is disabled. Use Keycloak OIDC authentication.",
        )

    result = await db.execute(
        select(User).where(
            User.username == body.username,
            User.is_active == True,
            User.is_deleted == False,
        )
    )
    user = result.scalar_one_or_none()

    if not user or not user.hashed_password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not verify_password(body.password, user.hashed_password):
        await db.execute(
            update(User)
            .where(User.id == user.id)
            .values(failed_login_count=User.failed_login_count + 1)
        )
        await db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    roles = [
        ur.role.name
        for ur in user.roles
        if ur.role and ur.role.is_active
    ]

    access_token = create_dev_access_token(
        subject=user.username,
        roles=roles,
        extra_claims={
            "email": user.email,
            "name": user.full_name,
        },
    )
    refresh_token = create_dev_refresh_token(subject=user.username)

    req_ip = client_ip(request)
    await db.execute(
        update(User)
        .where(User.id == user.id)
        .values(
            last_login=datetime.now(timezone.utc),
            last_login_ip=req_ip,
            failed_login_count=0,
        )
    )
    await db.commit()

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.TOKEN_EXPIRY_MINUTES * 60,
    )


@router.get("/me", response_model=UserInfo)
async def get_current_user_info(
    current_user: User = Depends(get_current_active_user),
):
    """Return the current authenticated user's info and permissions."""
    roles = [
        ur.role.name
        for ur in current_user.roles
        if ur.role and ur.role.is_active
    ]

    permissions = set()
    for ur in current_user.roles:
        if ur.role and ur.role.is_active:
            for perm in ur.role.permissions:
                permissions.add(f"{perm.resource}:{perm.action}")

    return UserInfo(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        full_name=current_user.full_name,
        roles=roles,
        permissions=sorted(permissions),
        mfa_enabled=current_user.mfa_enabled,
        is_active=current_user.is_active,
    )


@router.post("/logout", response_model=LogoutResponse)
async def logout(
    request: Request,
    body: Optional[LogoutRequest] = None,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Audit session logout and revoke the Keycloak refresh/SSO session when in OIDC mode."""
    idp_ended = False
    if not settings.DEV_MODE and body and body.refresh_token:
        base_url = (settings.KEYCLOAK_INTERNAL_URL or settings.KEYCLOAK_URL).rstrip("/")
        logout_endpoint = f"{base_url}/realms/{settings.KEYCLOAK_REALM}/protocol/openid-connect/logout"
        form_data = {
            "client_id": settings.KEYCLOAK_CLIENT_ID,
            "refresh_token": body.refresh_token,
        }
        if settings.KEYCLOAK_CLIENT_SECRET:
            form_data["client_secret"] = settings.KEYCLOAK_CLIENT_SECRET
        try:
            async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
                resp = await client.post(logout_endpoint, data=form_data)
                idp_ended = resp.status_code in (200, 204)
        except httpx.HTTPError:
            idp_ended = False

    await write_audit_log(
        db,
        actor=current_user,
        action="AUTH_LOGOUT",
        target_type="auth",
        target_id=str(current_user.id),
        source_ip=client_ip(request),
        result="SUCCESS",
        severity="INFO",
        metadata={"idp_session_ended": idp_ended, "mode": "dev" if settings.DEV_MODE else "oidc"},
    )
    await db.commit()
    return LogoutResponse(logged_out=True, idp_session_ended=idp_ended)


# --- Keycloak-Managed MFA Enrollment & Status Synchronization ---

def _keycloak_mfa_urls() -> tuple[Optional[str], Optional[str]]:
    if settings.DEV_MODE:
        return None, None
    issuer = settings.KEYCLOAK_ISSUER_URL.rstrip("/")
    account_url = f"{issuer}/account/#/security/signingin"
    enroll_params = urlencode(
        {
            "client_id": settings.KEYCLOAK_CLIENT_ID,
            "response_type": "code",
            "scope": "openid",
            "kc_action": "CONFIGURE_TOTP",
        }
    )
    enroll_url = f"{issuer}/protocol/openid-connect/auth?{enroll_params}"
    return account_url, enroll_url


@router.get("/mfa/status", response_model=MfaStatusOut)
async def get_mfa_status(
    current_user: User = Depends(get_current_active_user),
    identity: TokenIdentity = Depends(get_token_identity),
):
    """Return the user's Keycloak-managed MFA enrollment and token assurance status."""
    account_url, enroll_url = _keycloak_mfa_urls()
    return MfaStatusOut(
        mfa_enabled=bool(current_user.mfa_enabled),
        managed_by="keycloak" if not settings.DEV_MODE else "dev_mode",
        assurance_level=classify_auth_assurance(identity),
        step_up_enforced=bool(settings.KEYCLOAK_ENFORCE_STEP_UP_MFA and not settings.DEV_MODE),
        step_up_max_age_seconds=settings.KEYCLOAK_STEP_UP_MAX_AGE_SECONDS,
        account_security_url=account_url,
        enroll_action_url=enroll_url,
        token_amr=list(identity.amr or []),
        token_acr=identity.acr,
        token_auth_time=identity.auth_time,
    )


@router.post("/mfa/enroll", response_model=MfaEnrollStartOut)
async def start_keycloak_mfa_enrollment(
    request: Request,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Initiate TOTP QR-code enrollment through the trusted Keycloak CONFIGURE_TOTP flow.

    SecurePAM deliberately never creates or stores a separate local TOTP secret;
    Keycloak remains the sole authoritative TOTP authenticator store.
    """
    if settings.DEV_MODE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TOTP MFA enrollment requires Keycloak OIDC mode (DEV_MODE=false).",
        )
    account_url, enroll_url = _keycloak_mfa_urls()
    await write_audit_log(
        db,
        actor=current_user,
        action="MFA_ENROLLMENT_INITIATED",
        target_type="user",
        target_id=str(current_user.id),
        source_ip=client_ip(request),
        result="SUCCESS",
        severity="INFO",
        metadata={"provider": "keycloak", "action": "CONFIGURE_TOTP"},
    )
    await db.commit()
    return MfaEnrollStartOut(
        provider="keycloak",
        action="CONFIGURE_TOTP",
        enrollment_url=enroll_url or "",
        account_security_url=account_url or "",
        instructions=(
            "Complete TOTP QR-code enrollment inside Keycloak's trusted authenticator setup screen. "
            "After saving your 6-digit code, you will be returned to SecurePAM with MFA active."
        ),
    )


@router.post("/mfa/sync", response_model=MfaStatusOut)
async def sync_current_user_mfa_status(
    request: Request,
    current_user: User = Depends(get_current_active_user),
    identity: TokenIdentity = Depends(get_token_identity),
    db: AsyncSession = Depends(get_db),
):
    """Synchronize the authenticated user's MFA enrollment status from Keycloak / OIDC assurance."""
    if settings.DEV_MODE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA status sync requires Keycloak OIDC mode (DEV_MODE=false).",
        )

    observed_mfa: Optional[bool] = None
    # Check OIDC token assurance claims first (authoritative proof of OTP on this login)
    amr_lower = {v.lower() for v in (identity.amr or [])}
    if any(k in amr_lower for k in ("otp", "totp", "mfa", "hwk", "swk")):
        observed_mfa = True
    elif identity.acr and any(k in identity.acr.lower() for k in ("mfa", "otp", "aal2", "aal3", "2")):
        observed_mfa = True

    # Also query Keycloak Admin API if admin credentials are configured and external_id is known
    if observed_mfa is None and current_user.external_id and settings.KEYCLOAK_ADMIN_PASSWORD:
        base_url = (settings.KEYCLOAK_INTERNAL_URL or settings.KEYCLOAK_URL).rstrip("/")
        try:
            async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
                tok = await client.post(
                    f"{base_url}/realms/master/protocol/openid-connect/token",
                    data={
                        "grant_type": "password",
                        "client_id": "admin-cli",
                        "username": settings.KEYCLOAK_ADMIN_USER,
                        "password": settings.KEYCLOAK_ADMIN_PASSWORD,
                    },
                )
                if tok.status_code == 200:
                    hdr = {"Authorization": f"Bearer {tok.json()['access_token']}"}
                    creds = await client.get(
                        f"{base_url}/admin/realms/{settings.KEYCLOAK_REALM}/users/{current_user.external_id}/credentials",
                        headers=hdr,
                    )
                    if creds.status_code == 200:
                        observed_mfa = any(
                            c.get("type") in ("otp", "totp", "webauthn")
                            for c in (creds.json() or [])
                        )
        except httpx.HTTPError:
            pass

    if observed_mfa is not None and observed_mfa != current_user.mfa_enabled:
        current_user.mfa_enabled = observed_mfa
        await write_audit_log(
            db,
            actor=current_user,
            action="MFA_STATUS_SYNCED",
            target_type="user",
            target_id=str(current_user.id),
            source_ip=client_ip(request),
            result="SUCCESS",
            severity="INFO",
            metadata={"mfa_enabled": observed_mfa, "source": "keycloak"},
        )
        await db.commit()

    account_url, enroll_url = _keycloak_mfa_urls()
    return MfaStatusOut(
        mfa_enabled=bool(current_user.mfa_enabled),
        managed_by="keycloak",
        step_up_enforced=bool(settings.KEYCLOAK_ENFORCE_STEP_UP_MFA),
        step_up_max_age_seconds=settings.KEYCLOAK_STEP_UP_MAX_AGE_SECONDS,
        account_security_url=account_url,
        enroll_action_url=enroll_url,
        token_amr=list(identity.amr or []),
        token_acr=identity.acr,
        token_auth_time=identity.auth_time,
    )


# --- Real-Time Keycloak Event Webhook ---

@router.post("/keycloak-events", response_model=WebhookIngestOut)
async def receive_keycloak_event(
    request: Request,
    x_securepam_timestamp: Optional[str] = Header(None),
    x_securepam_signature: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db),
):
    """Receive real-time MFA failure and TOTP enrollment/removal events pushed by the Keycloak SPI.

    Enforces HMAC-SHA256 signature verification, 300s timestamp window, Redis replay
    protection, and AuditLog event_id deduplication.
    """
    secret = settings.KEYCLOAK_WEBHOOK_SECRET.get_secret_value()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak webhook receiver is not configured",
        )
    if not x_securepam_timestamp or not x_securepam_signature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing webhook signature headers",
        )

    try:
        ts = int(x_securepam_timestamp)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook timestamp",
        )
    if abs(int(time.time()) - ts) > 300:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Webhook timestamp expired",
        )

    raw_body = await request.body()
    expected = hmac.new(
        secret.encode("utf-8"),
        f"{x_securepam_timestamp}.".encode("utf-8") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    provided = x_securepam_signature.removeprefix("sha256=")
    if not hmac.compare_digest(expected, provided):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook signature",
        )

    try:
        event = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed JSON payload",
        )

    from app.services.keycloak_mfa_sync import audit_event_id, is_otp_failure

    event_type = str(event.get("type") or "")
    is_totp_state = event_type in ("UPDATE_TOTP", "REMOVE_TOTP")
    is_email_otp = event_type in ("EMAIL_OTP_SUCCESS", "EMAIL_OTP_FAILURE")
    is_mfa_fail = is_otp_failure(event) or event_type == "SECUREPAM_MFA_FAILURE"

    if not is_totp_state and not is_email_otp and not is_mfa_fail:
        return WebhookIngestOut(accepted=True, imported=0)

    ev_id = audit_event_id(event)

    # Redis replay protection (best-effort dedup backed by DB uniqueness check)
    try:
        r = aioredis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        try:
            is_fresh = await r.set(f"kc_webhook:{ev_id}", "1", ex=600, nx=True)
        finally:
            await r.aclose()
        if not is_fresh:
            return WebhookIngestOut(accepted=True, imported=0, event_id=ev_id)
    except Exception:
        # Fall back to database event_id deduplication if Redis is temporarily unreachable
        pass

    existing = (
        await db.execute(select(AuditLog.id).where(AuditLog.event_id == ev_id))
    ).scalar_one_or_none()
    if existing is not None:
        return WebhookIngestOut(accepted=True, imported=0, event_id=ev_id)

    ext_user_id = event.get("userId")
    matched_user = None
    if ext_user_id:
        matched_user = (
            await db.execute(select(User).where(User.external_id == str(ext_user_id)))
        ).scalar_one_or_none()

    mfa_updated: Optional[bool] = None
    if is_totp_state:
        new_mfa_state = event_type == "UPDATE_TOTP"
        if matched_user is not None:
            matched_user.mfa_enabled = new_mfa_state
            mfa_updated = new_mfa_state
        action = "MFA_ENROLLED" if new_mfa_state else "MFA_REMOVED"
        result_str = "SUCCESS"
        severity = "INFO" if new_mfa_state else "HIGH"
    elif is_email_otp:
        if event_type == "EMAIL_OTP_SUCCESS":
            if matched_user is not None and not matched_user.mfa_enabled:
                matched_user.mfa_enabled = True
                mfa_updated = True
            action = "EMAIL_OTP_SUCCESS"
            result_str = "SUCCESS"
            severity = "INFO"
        else:
            action = "EMAIL_OTP_FAILURE"
            result_str = "FAILURE"
            severity = "HIGH"
    else:
        action = "MFA_FAILURE"
        result_str = "FAILURE"
        severity = "HIGH"

    await write_audit_log(
        db,
        actor=matched_user,
        actor_username=(
            matched_user.username
            if matched_user
            else (str(ext_user_id) if ext_user_id else "keycloak-unknown")
        ),
        action=action,
        target_type="authentication",
        target_id=str(matched_user.id) if matched_user else (str(ext_user_id) if ext_user_id else None),
        source_ip=event.get("ipAddress") or client_ip(request),
        result=result_str,
        severity=severity,
        event_id=ev_id,
        metadata={
            "source": "keycloak_webhook",
            "keycloak_event_type": event_type,
            "client_id": event.get("clientId"),
            "realm_id": event.get("realmId"),
        },
    )
    if action in ("EMAIL_OTP_FAILURE", "MFA_FAILURE"):
        from app.services.notification_service import notify_role_holders, portal_url
        actor_label = matched_user.username if matched_user else (str(ext_user_id) if ext_user_id else "unknown")
        await notify_role_holders(
            db,
            role_names=("ADMIN", "AUDITOR"),
            title=f"Security Alert: {action} ({actor_label})",
            message=f"Authentication verification failure ({event_type}) detected for {actor_label} from {event.get('ipAddress') or client_ip(request)}.",
            notification_type="SECURITY_ALERT",
            severity="HIGH",
            reference_type="authentication",
            send_email=True,
            email_subject=f"SecurePAM | Security Alert: Failed OTP Verification ({actor_label})",
            email_body_builder=(
                "Dear {display_name},\n\n"
                "A failed multi-factor verification event was detected by Keycloak.\n\n"
                f"Event type: {event_type}\n"
                f"Account:    {actor_label}\n"
                f"Source IP:  {event.get('ipAddress') or client_ip(request)}\n\n"
                f"Review security audit logs (authentication required):\n{portal_url('/audit')}\n\n"
                "Regards,\n"
                "SecurePAM Security\n"
                "Risk-Adaptive Privileged Access Management Platform\n"
            ),
            dedup_key=f"otp_fail_alert:{actor_label}",
        )
    await db.commit()

    return WebhookIngestOut(
        accepted=True,
        imported=1,
        event_id=ev_id,
        mfa_state_updated=mfa_updated,
    )
