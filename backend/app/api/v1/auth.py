"""
Authentication endpoints — login, token management, and user info.

In DEV_MODE: Uses MockIdP with local JWT tokens.
In production: Redirects to Keycloak OIDC flow.
"""

from datetime import datetime, timezone
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import client_ip, write_audit_log
from app.core.config import settings
from app.core.deps import get_current_active_user, get_db
from app.core.security import (
    create_dev_access_token,
    create_dev_refresh_token,
    hash_password,
    verify_password,
)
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

    # Find user
    result = await db.execute(
        select(User).where(
            User.username == body.username,
            User.is_active == True,
            User.is_deleted == False,
        )
    )
    user = result.scalar_one_or_none()

    if not user or not user.hashed_password:
        await write_audit_log(
            db,
            actor=None,
            action="AUTH_FAILURE",
            target_type="auth",
            target_id=body.username,
            source_ip=client_ip(request),
            result="FAILURE",
            severity="MEDIUM",
            metadata={"reason": "INVALID_CREDENTIALS", "mode": "dev"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not verify_password(body.password, user.hashed_password):
        # Track failed login
        await db.execute(
            update(User)
            .where(User.id == user.id)
            .values(failed_login_count=User.failed_login_count + 1)
        )
        await write_audit_log(
            db,
            actor=user,
            action="AUTH_FAILURE",
            target_type="auth",
            target_id=str(user.id),
            source_ip=client_ip(request),
            result="FAILURE",
            severity="MEDIUM",
            metadata={"reason": "INVALID_PASSWORD", "mode": "dev"},
        )
        await db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    # Get user roles
    roles = [
        ur.role.name
        for ur in user.roles
        if ur.role and ur.role.is_active
    ]

    # Create tokens
    access_token = create_dev_access_token(
        subject=user.username,
        roles=roles,
        extra_claims={
            "email": user.email,
            "name": user.full_name,
        },
    )
    refresh_token = create_dev_refresh_token(subject=user.username)

    # Update last login
    src_ip = client_ip(request)
    await db.execute(
        update(User)
        .where(User.id == user.id)
        .values(
            last_login=datetime.now(timezone.utc),
            last_login_ip=src_ip,
            failed_login_count=0,
        )
    )
    await write_audit_log(
        db,
        actor=user,
        action="USER_LOGIN",
        target_type="auth",
        target_id=str(user.id),
        source_ip=src_ip,
        result="SUCCESS",
        severity="INFO",
        metadata={"mode": "dev"},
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
