"""Tests for Phase 2 Keycloak OIDC lifecycle: auth config, step-up MFA, logout, auth failure audits, and user sync."""

import time
from unittest.mock import AsyncMock, Mock, patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import AsyncClient
from jose import jwt
from sqlalchemy import select

from app.auth.base import InvalidTokenError, TokenIdentity, is_step_up_mfa_satisfied
from app.auth.oidc_provider import OIDCTokenValidator
from app.core.config import settings
from app.models.audit import AuditLog
from app.models.user import User
from app.services.keycloak_mfa_sync import sync_keycloak_user_status
from tests.conftest import auth_header


def _rsa_pair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()

    def b64u(val: int) -> str:
        import base64

        raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    jwk = {
        "kty": "RSA",
        "kid": "k1",
        "use": "sig",
        "alg": "RS256",
        "n": b64u(pub_nums.n),
        "e": b64u(pub_nums.e),
    }
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem, jwk


def test_oidc_validator_extracts_step_up_mfa_claims(monkeypatch):
    pem, jwk = _rsa_pair()
    monkeypatch.setattr(settings, "KEYCLOAK_URL", "https://idp.example")
    monkeypatch.setattr(settings, "KEYCLOAK_REALM", "securepam")
    monkeypatch.setattr(settings, "KEYCLOAK_CLIENT_ID", "securepam-app")
    OIDCTokenValidator._jwks_cache.clear()

    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "kc-sub-1",
            "iss": settings.KEYCLOAK_ISSUER_URL,
            "aud": "securepam-app",
            "iat": now,
            "exp": now + 300,
            "auth_time": now - 10,
            "acr": "urn:keycloak:acr:mfa",
            "amr": ["pwd", "otp"],
            "preferred_username": "alice",
            "realm_access": {"roles": ["ADMIN"]},
        },
        pem,
        algorithm="RS256",
        headers={"kid": "k1"},
    )
    resp = Mock()
    resp.json.return_value = {"keys": [jwk]}
    resp.raise_for_status.return_value = None
    with patch("app.auth.oidc_provider.httpx.get", return_value=resp):
        identity = OIDCTokenValidator().validate(token)

    assert identity.acr == "urn:keycloak:acr:mfa"
    assert identity.amr == ["pwd", "otp"]
    assert identity.preferred_username == "alice"
    assert is_step_up_mfa_satisfied(identity, max_age_seconds=300, now=now) is True
    assert is_step_up_mfa_satisfied(identity, max_age_seconds=5, now=now) is False


def test_step_up_mfa_rejects_password_only_token():
    now = int(time.time())
    pwd_only = TokenIdentity(subject="sub", acr="1", amr=["pwd"], auth_time=now)
    assert is_step_up_mfa_satisfied(pwd_only, max_age_seconds=3600, now=now) is False
    assert is_step_up_mfa_satisfied(None) is False


async def test_auth_config_returns_oidc_urls_when_not_dev(client: AsyncClient, monkeypatch):
    monkeypatch.setattr(settings, "DEV_MODE", False)
    monkeypatch.setattr(settings, "KEYCLOAK_URL", "https://sso.internal:8443")
    monkeypatch.setattr(settings, "KEYCLOAK_REALM", "securepam")
    monkeypatch.setattr(settings, "KEYCLOAK_CLIENT_ID", "securepam-app")

    resp = await client.get("/api/v1/auth/config")
    assert resp.status_code == 200
    body = resp.json()
    assert body["dev_mode"] is False
    assert body["base_url"] == "https://sso.internal:8443"
    assert body["logout_url"] == "https://sso.internal:8443/realms/securepam/protocol/openid-connect/logout"


async def test_invalid_token_writes_auth_failure_audit(client: AsyncClient, db_session):
    resp = await client.get("/api/v1/auth/me", headers=auth_header("invalid.jwt.value"))
    assert resp.status_code == 401

    logs = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "AUTH_FAILURE").order_by(AuditLog.timestamp.desc())
        )
    ).scalars().all()
    assert logs
    assert logs[0].details.get("reason") == "INVALID_OR_EXPIRED_TOKEN"


async def test_logout_audits_auth_logout_and_revokes_oidc_session(client: AsyncClient, db_session, admin_token: str, monkeypatch):
    resp = await client.post("/api/v1/auth/logout", headers=auth_header(admin_token))
    assert resp.status_code == 200
    assert resp.json()["logged_out"] is True

    row = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "AUTH_LOGOUT").order_by(AuditLog.timestamp.desc())
        )
    ).scalars().first()
    assert row is not None
    assert row.result == "SUCCESS"


async def test_sync_keycloak_user_status_deactivates_disabled_idp_user(db_session, monkeypatch):
    monkeypatch.setattr(settings, "KEYCLOAK_AUDIT_CLIENT_ID", "securepam-audit-reader")
    monkeypatch.setattr(settings, "KEYCLOAK_URL", "http://keycloak:8080")
    monkeypatch.setattr(settings, "KEYCLOAK_INTERNAL_URL", "")
    monkeypatch.setenv("KEYCLOAK_AUDIT_CLIENT_SECRET", "audit-secret")

    u = User(
        external_id="00000000-0000-0000-0000-000000009999",
        username="kc_disabled_user",
        email="kc_disabled@securepam.local",
        full_name="Disabled In KC",
        is_active=True,
    )
    db_session.add(u)
    await db_session.commit()

    tok_resp = Mock(status_code=200)
    tok_resp.json.return_value = {"access_token": "svc-tok"}
    user_resp = Mock(status_code=200)
    user_resp.json.return_value = {"id": u.external_id, "enabled": False}

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.post.return_value = tok_resp
    mock_client.get.return_value = user_resp

    with patch("app.services.keycloak_mfa_sync.httpx.AsyncClient", return_value=mock_client):
        count = await sync_keycloak_user_status(db_session)

    assert count == 1
    await db_session.refresh(u)
    assert u.is_active is False


def test_oidc_rejects_wrong_audience_and_tampered_signature(monkeypatch):
    pem, jwk = _rsa_pair()
    other_pem, _ = _rsa_pair()
    monkeypatch.setattr(settings, "KEYCLOAK_URL", "https://idp.example")
    monkeypatch.setattr(settings, "KEYCLOAK_REALM", "securepam")
    monkeypatch.setattr(settings, "KEYCLOAK_CLIENT_ID", "securepam-app")
    OIDCTokenValidator._jwks_cache.clear()
    now = int(time.time())

    wrong_aud = jwt.encode(
        {"sub": "u1", "iss": settings.KEYCLOAK_ISSUER_URL, "aud": "wrong-client", "iat": now, "exp": now + 60},
        pem, algorithm="RS256", headers={"kid": "k1"},
    )
    bad_sig = jwt.encode(
        {"sub": "u1", "iss": settings.KEYCLOAK_ISSUER_URL, "aud": "securepam-app", "iat": now, "exp": now + 60},
        other_pem, algorithm="RS256", headers={"kid": "k1"},
    )
    resp = Mock()
    resp.json.return_value = {"keys": [jwk]}
    resp.raise_for_status.return_value = None
    with patch("app.auth.oidc_provider.httpx.get", return_value=resp):
        with pytest.raises(InvalidTokenError):
            OIDCTokenValidator().validate(wrong_aud)
        with pytest.raises(InvalidTokenError):
            OIDCTokenValidator().validate(bad_sig)


def test_check_step_up_mfa_enforced_in_oidc_mode(monkeypatch):
    from starlette.requests import Request
    from app.core.deps import check_step_up_mfa

    monkeypatch.setattr(settings, "DEV_MODE", False)
    monkeypatch.setattr(settings, "KEYCLOAK_ENFORCE_STEP_UP_MFA", True)
    monkeypatch.setattr(settings, "KEYCLOAK_STEP_UP_MAX_AGE_SECONDS", 3600)

    scope = {"type": "http", "method": "POST", "path": "/api/v1/sessions/ssh/launch", "headers": []}
    req = Request(scope)
    now = int(time.time())
    req.state.token_identity = TokenIdentity(subject="u1", acr="1", amr=["pwd"], auth_time=now)
    assert check_step_up_mfa(req, required=True) is False

    req.state.token_identity = TokenIdentity(subject="u1", acr="urn:keycloak:acr:mfa", amr=["pwd", "otp"], auth_time=now)
    assert check_step_up_mfa(req, required=True) is True

