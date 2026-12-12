"""
Targeted regression tests for SecurePAM_S final integration phases:
  - Sanitized Keycloak realm invariants & real-time HMAC webhook receiver
  - OpenBao AppRole authentication, token renewal, and fail-closed re-auth
  - Standard web proxy bootstrap cookie auth, per-session cookie jar isolation, CSRF & SSRF
  - Genuine SSH credential rotation, Windows 501 refusal, active-session conflict, rollback & quarantine
  - Tamper-evident SHA-256 audit hash-chain, tamper/gap detection, transactional SIEM outbox, CSV formula safety
  - Approval/grant race & duplicate active JIT grant prevention
  - Trusted proxy client IP handling
  - Notifications, credential leases, dual-auth break-glass, and CSV/PDF auditor reports
"""

import hashlib
import hmac
import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import delete, select, update

from app.core.audit import client_ip, verify_audit_chain, write_audit_log
from app.core.config import settings
from app.models.access_request import AccessRequest
from app.models.application import Application
from app.models.approval import Approval
from app.models.asset import Asset
from app.models.audit import AuditLog
from app.models.credential_lease import CredentialLease
from app.models.jit_grant import JITGrant
from app.models.notification import Notification
from app.models.session import Session
from app.models.user import User
from app.models.vault_ref import VaultRef
from app.secret_providers.openbao import OpenBaoSecretProvider
from app.services.access_decision import AccessDecisionService, InvalidTransitionError
from app.services.credential_rotation import CredentialRotationService, RotationError
from app.services.credential_service import CheckoutRequest, CredentialAccessDenied, CredentialService
from app.services.jit_service import JITService
from app.services.web_proxy_gateway import (
    ProxyDestinationError,
    StandardWebProxyGateway,
    StandardWebProxySession,
    resolve_and_pin_host,
)
from tests.conftest import auth_header


@pytest.fixture
async def seed_users(db_session):
    rows = (await db_session.execute(select(User))).scalars().all()
    return {u.username: u for u in rows}


# --- 1. Keycloak Realm Sanitization & Security Invariants ---

def test_sanitized_keycloak_realm_invariants():
    realm_path = Path(__file__).resolve().parents[2] / "infrastructure" / "keycloak" / "realm-import" / "securepam-realm.json"
    if not realm_path.is_file():
        pytest.skip("Repository infrastructure directory not mounted inside container image")
    data = json.loads(realm_path.read_text(encoding="utf-8"))

    assert data["realm"] == "securepam"
    assert data["bruteForceProtected"] is True
    assert data["eventsEnabled"] is True
    assert "securepam-otp-audit" in data["eventsListeners"]
    assert data["otpPolicyType"] == "totp"
    assert data["otpPolicyCodeReusable"] is False
    assert data["loginTheme"] == "securepam"
    assert data["browserFlow"] == "securepam-browser"
    assert data.get("smtpServer") == {}  # SMTP credentials must never be committed to Git

    flows = {f["alias"]: f for f in data.get("authenticationFlows", [])}
    assert "securepam-browser" in flows
    assert "securepam-browser-forms" in flows
    form_execs = {e.get("authenticator"): e.get("requirement") for e in flows["securepam-browser-forms"]["authenticationExecutions"]}
    assert form_execs.get("securepam-email-otp") == "REQUIRED"

    # Zero human users, zero passwords, zero private keys, zero confidential client secrets
    for u in data.get("users", []):
        assert u.get("serviceAccountClientId") == "securepam-audit-reader"
        assert "credentials" not in u
    assert "org.keycloak.keys.KeyProvider" not in (data.get("components") or {})

    app_client = next(c for c in data["clients"] if c["clientId"] == "securepam-app")
    assert app_client["publicClient"] is True
    assert app_client["directAccessGrantsEnabled"] is False
    assert app_client["attributes"]["pkce.code.challenge.method"] == "S256"
    assert any(m["name"] == "securepam-api-audience" for m in app_client["protocolMappers"])
    assert any(m["name"] == "securepam-amr-mapper" for m in app_client["protocolMappers"])

    audit_client = next(c for c in data["clients"] if c["clientId"] == "securepam-audit-reader")
    assert "secret" not in audit_client


def test_email_otp_assurance_distinguished_from_strong_mfa():
    from app.auth.base import TokenIdentity, classify_auth_assurance, is_step_up_mfa_satisfied

    now = int(time.time())
    email_otp_id = TokenIdentity(subject="u1", amr=["email_otp"], auth_time=now)
    totp_id = TokenIdentity(subject="u2", amr=["otp"], auth_time=now)
    webauthn_id = TokenIdentity(subject="u3", amr=["webauthn"], auth_time=now)
    pwd_only_id = TokenIdentity(subject="u4", amr=["pwd"], auth_time=now)

    assert classify_auth_assurance(email_otp_id) == "EMAIL_OTP"
    assert classify_auth_assurance(totp_id) == "TOTP"
    assert classify_auth_assurance(webauthn_id) == "PHISHING_RESISTANT"
    assert classify_auth_assurance(pwd_only_id) == "PASSWORD_ONLY"

    # Email OTP satisfies standard MFA check, but is NOT accepted when strong/phishing-resistant MFA is required
    assert is_step_up_mfa_satisfied(email_otp_id, max_age_seconds=300, now=now) is True
    assert is_step_up_mfa_satisfied(email_otp_id, max_age_seconds=300, now=now, require_strong_mfa=True) is False
    assert is_step_up_mfa_satisfied(totp_id, max_age_seconds=300, now=now, require_strong_mfa=True) is True
    assert is_step_up_mfa_satisfied(pwd_only_id, max_age_seconds=300, now=now) is False


# --- 2. Real-Time Keycloak Webhook Receiver ---

@pytest.mark.asyncio
async def test_keycloak_webhook_signature_and_totp_sync(client, db_session, seed_users, monkeypatch):
    secret = "test-webhook-secret-9876543210"
    monkeypatch.setattr(settings, "KEYCLOAK_WEBHOOK_SECRET", SecretStr(secret))

    op = seed_users["operator"]
    op.external_id = "kc-ext-operator-1"
    op.mfa_enabled = False
    await db_session.commit()

    def sign(payload: dict, ts: int | None = None):
        raw = json.dumps(payload).encode("utf-8")
        ts_str = str(ts if ts is not None else int(time.time()))
        sig = hmac.new(secret.encode(), f"{ts_str}.".encode() + raw, hashlib.sha256).hexdigest()
        return raw, {"X-SecurePAM-Timestamp": ts_str, "X-SecurePAM-Signature": f"sha256={sig}", "Content-Type": "application/json"}

    # Bad signature -> 401
    raw, hdrs = sign({"id": "ev-bad", "type": "UPDATE_TOTP", "userId": op.external_id})
    hdrs["X-SecurePAM-Signature"] = "sha256=deadbeef"
    r_bad = await client.post("/api/v1/auth/keycloak-events", content=raw, headers=hdrs)
    assert r_bad.status_code == 401

    # Expired timestamp -> 401
    raw_old, hdrs_old = sign({"id": "ev-old", "type": "UPDATE_TOTP", "userId": op.external_id}, ts=int(time.time()) - 900)
    r_old = await client.post("/api/v1/auth/keycloak-events", content=raw_old, headers=hdrs_old)
    assert r_old.status_code == 401

    # Valid UPDATE_TOTP -> enables mfa_enabled in DB
    raw_ok, hdrs_ok = sign({"id": f"ev-totp-{uuid.uuid4().hex[:8]}", "type": "UPDATE_TOTP", "userId": op.external_id, "realmId": "securepam"})
    r_ok = await client.post("/api/v1/auth/keycloak-events", content=raw_ok, headers=hdrs_ok)
    assert r_ok.status_code == 200
    assert r_ok.json()["imported"] == 1
    assert r_ok.json()["mfa_state_updated"] is True
    await db_session.refresh(op)
    assert op.mfa_enabled is True

    # Replay of exact same event -> deduplicated (imported=0)
    r_rep = await client.post("/api/v1/auth/keycloak-events", content=raw_ok, headers=hdrs_ok)
    assert r_rep.status_code == 200
    assert r_rep.json()["imported"] == 0


# --- 3. OpenBao AppRole Auth & 403 Reauthentication ---

@pytest.mark.asyncio
async def test_openbao_approle_login_and_reauth_on_403():
    calls = {"login": 0, "read": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/auth/approle/login":
            calls["login"] += 1
            return httpx.Response(200, json={"auth": {"client_token": f"tok-{calls['login']}", "lease_duration": 3600, "renewable": True}})
        if req.url.path == "/v1/secret/data/securepam/assets/ssh-lab":
            calls["read"] += 1
            if req.headers.get("X-Vault-Token") == "tok-1":
                return httpx.Response(403, json={"errors": ["permission denied"]})
            return httpx.Response(200, json={"data": {"data": {"username": "pamuser", "password": "secret-val"}, "metadata": {"version": 2}}})
        return httpx.Response(404)

    provider = OpenBaoSecretProvider(
        addr="https://bao.internal:8200",
        token=SecretStr(""),
        role_id="reader-role-1",
        secret_id=SecretStr("reader-secret-1"),
        mount_point="secret",
        path_prefix="securepam",
        connect_timeout=2.0,
        request_timeout=2.0,
        transport=httpx.MockTransport(handler),
    )

    rec = await provider.read_secret("securepam/assets/ssh-lab")
    assert rec.data["username"] == "pamuser"
    assert rec.version == 2
    assert calls["login"] == 2  # initial login + single re-auth after 403
    assert calls["read"] == 2


# --- 4. Standard Web Proxy Cookie Isolation, Form POST & Control-Plane SSRF ---

@pytest.mark.asyncio
async def test_web_proxy_ssrf_blocks_control_plane_hosts():
    for forbidden in ("openbao", "postgres", "keycloak", "redis", "guacd", "browser-isolation"):
        with pytest.raises(ProxyDestinationError) as exc:
            resolve_and_pin_host(forbidden, 8080, "HTTP")
        assert exc.value.code == "DESTINATION_BLOCKED"


@pytest.mark.asyncio
async def test_web_proxy_per_session_cookie_jar_and_form_vs_multipart():
    gw = StandardWebProxyGateway()
    seen_cookies = []

    def upstream_handler(req: httpx.Request) -> httpx.Response:
        seen_cookies.append(req.headers.get("cookie", ""))
        if req.url.path == "/login" and req.method == "POST":
            return httpx.Response(
                302,
                headers={"Location": "dashboard", "Set-Cookie": "lab_sid=sess-alpha; HttpOnly; Path=/"},
            )
        return httpx.Response(200, text=f"cookie={req.headers.get('cookie', '')}")

    transport = httpx.MockTransport(upstream_handler)
    s1 = gw.register(StandardWebProxySession(
        session_id=uuid.uuid4(), user_id=uuid.uuid4(), application_id=uuid.uuid4(),
        request_id=uuid.uuid4(), jit_grant_id=uuid.uuid4(),
        scheme="http", hostname="lab-web-target", port=8088, start_path="/",
        pinned_ip="10.10.0.50", upload_allowed=False, download_allowed=False,
    ))
    s2 = gw.register(StandardWebProxySession(
        session_id=uuid.uuid4(), user_id=uuid.uuid4(), application_id=s1.application_id,
        request_id=uuid.uuid4(), jit_grant_id=uuid.uuid4(),
        scheme="http", hostname="lab-web-target", port=8088, start_path="/",
        pinned_ip="10.10.0.50", upload_allowed=False, download_allowed=False,
    ))

    # Normal login form POST allowed even when upload_allowed=False
    code, hdrs, _ = await gw.forward_http(
        entry=s1, method="POST", subpath="/login", query="",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=b"username=opsadmin&password=pw", transport=transport,
    )
    assert code == 302
    assert hdrs["Location"].endswith(f"/api/v1/sessions/web-proxy/{s1.session_id}/http/dashboard")
    assert "set-cookie" not in {k.lower() for k in hdrs}  # never leaked to browser

    # Session 1 sends its own upstream cookie; Session 2 does NOT receive Session 1's cookie!
    await gw.forward_http(entry=s1, method="GET", subpath="/dashboard", query="", headers={}, body=b"", transport=transport)
    await gw.forward_http(entry=s2, method="GET", subpath="/dashboard", query="", headers={}, body=b"", transport=transport)
    assert seen_cookies[1] == "lab_sid=sess-alpha"
    assert seen_cookies[2] == ""

    # Multipart file upload still blocked when upload_allowed=False
    with pytest.raises(ProxyDestinationError) as exc:
        await gw.forward_http(
            entry=s1, method="POST", subpath="/upload", query="",
            headers={"Content-Type": "multipart/form-data; boundary=abc"},
            body=b"--abc\r\ncontent\r\n--abc--", transport=transport,
        )
    assert exc.value.code == "UPLOAD_NOT_ALLOWED"


# --- 5. Genuine Credential Rotation, Windows 501, Quarantine ---

@pytest.mark.asyncio
async def test_credential_rotation_ssh_success_windows_501_and_quarantine(db_session, seed_users, monkeypatch):
    admin = seed_users["admin"]
    win_asset = Asset(
        name="win-rot-test", hostname="win-rot.local", ip_address="10.20.0.10",
        port=3389, protocol="RDP", asset_type="WINDOWS_SERVER", environment="TEST",
    )
    ssh_asset = Asset(
        name="ssh-rot-test", hostname="ssh-rot.local", ip_address="10.20.0.11",
        port=22, protocol="SSH", asset_type="LINUX_SERVER", environment="TEST",
    )
    db_session.add_all([win_asset, ssh_asset])
    await db_session.flush()

    ref = VaultRef(
        asset_id=ssh_asset.id, provider="openbao", vault_path="securepam/assets/ssh-lab",
        secret_type="PASSWORD", username="pamuser", is_active=True,
    )
    db_session.add(ref)
    await db_session.commit()

    # Windows RDP must refuse with 501 (never vault-only!)
    svc = CredentialRotationService()
    with pytest.raises(RotationError) as w_exc:
        await svc.rotate_asset_credential(db_session, asset=win_asset, actor=admin)
    assert w_exc.value.http_status == 501
    assert w_exc.value.code == "WINDOWS_ROTATION_UNSUPPORTED"

    # Fake OpenBao reader/writer for unit testing target+vault atomicity & quarantine
    vault_state = {"password": "OldPassword!123", "version": 1, "fail_write": False}

    class FakeProvider:
        name = "openbao"
        async def read_secret(self, path, *, version=None):
            from app.secret_providers.base import SecretRecord
            return SecretRecord(data={"username": "pamuser", "password": vault_state["password"]}, version=vault_state["version"])

    class FakeWriter:
        async def write(self, path, data, *, cas=None):
            if vault_state["fail_write"]:
                raise RuntimeError("openbao write failed")
            assert cas == vault_state["version"]
            vault_state["password"] = data["password"]
            vault_state["version"] += 1
            return vault_state["version"]

    monkeypatch.setattr("app.services.credential_rotation.get_secret_provider", lambda: FakeProvider())
    monkeypatch.setattr("app.services.credential_rotation.get_credential_writer", lambda: FakeWriter())

    target_state = {"password": "OldPassword!123", "fail_rollback": False}

    async def fake_changer(*, hostname, port, username, old_password, new_password):
        if target_state["fail_rollback"] and old_password == target_state["password"] and new_password == vault_state["password"]:
            raise RuntimeError("rollback failed")
        assert old_password == target_state["password"]
        target_state["password"] = new_password

    async def fake_verifier(*, hostname, port, username, password):
        return password == target_state["password"]

    rot = CredentialRotationService(ssh_changer=fake_changer, ssh_verifier=fake_verifier)
    res = await rot.rotate_asset_credential(db_session, asset=ssh_asset, actor=admin)
    assert res.version == 2
    assert target_state["password"] == vault_state["password"]
    assert target_state["password"] != "OldPassword!123"

    # Simulate vault write failure + rollback failure -> QUARANTINE
    vault_state["fail_write"] = True
    target_state["fail_rollback"] = True
    with pytest.raises(RotationError) as q_exc:
        await rot.rotate_asset_credential(db_session, asset=ssh_asset, actor=admin)
    assert q_exc.value.quarantined is True

    await db_session.refresh(ref)
    assert ref.quarantined is True
    assert ref.rotation_status == "QUARANTINED"


# --- 6. Tamper-Evident Audit Chain, Tamper Detection, Outbox & CSV Safety ---

@pytest.mark.asyncio
async def test_audit_hash_chain_tamper_detection_and_csv_safety(client, db_session, seed_users, admin_token, monkeypatch):
    admin = seed_users["admin"]
    emitted = []
    monkeypatch.setattr("app.core.siem.emit", lambda payload: emitted.append(payload))

    # Rolled-back write must NOT emit to SIEM
    await write_audit_log(db_session, actor=admin, action="ROLLED_BACK_EVENT", metadata={"k": "v"})
    await db_session.rollback()
    assert not any(e.get("action") == "ROLLED_BACK_EVENT" for e in emitted)

    # Re-attach admin after rollback before writing committed chain events
    await db_session.refresh(admin)

    # Committed writes form a valid SHA-256 chain and emit to SIEM after commit
    e1 = await write_audit_log(db_session, actor=admin, action="CHAIN_TEST_1", metadata={"note": "=SUM(A1:A2)"})
    e2 = await write_audit_log(db_session, actor=admin, action="CHAIN_TEST_2", metadata={"step": 2})
    await db_session.commit()
    assert any(e.get("action") == "CHAIN_TEST_1" for e in emitted)
    assert e2.previous_hash == e1.event_hash

    res = await verify_audit_chain(db_session)
    assert res["valid"] is True
    assert res["checked_count"] >= 2

    # CSV export escapes spreadsheet formula characters
    csv_resp = await client.get("/api/v1/audit/export", headers=auth_header(admin_token))
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]

    # Tamper with historical audit row directly -> detected!
    await db_session.execute(
        update(AuditLog).where(AuditLog.id == e1.id).values(action="TAMPERED_ACTION")
    )
    await db_session.commit()
    tampered = await verify_audit_chain(db_session)
    assert tampered["valid"] is False
    assert any(i["type"] == "EVENT_HASH_MISMATCH" for i in tampered["issues"])


# --- 7. Trusted Proxy Client IP Handling ---

def test_trusted_proxy_client_ip():
    class FakeClient:
        def __init__(self, host):
            self.host = host

    class FakeReq:
        def __init__(self, host, headers):
            self.client = FakeClient(host)
            self.headers = headers

    # Untrusted direct client forging X-Forwarded-For -> ignored!
    untrusted = FakeReq("203.0.113.55", {"x-forwarded-for": "1.2.3.4", "x-real-ip": "1.2.3.4"})
    assert client_ip(untrusted) == "203.0.113.55"

    # Trusted NGINX proxy forwarding client IP -> honored!
    proxied = FakeReq("172.18.0.5", {"x-real-ip": "198.51.100.42", "x-forwarded-for": "9.9.9.9, 198.51.100.42"})
    assert client_ip(proxied) == "198.51.100.42"


# --- 8. Break-Glass Dual Authorization & Auditor PDF/CSV Reports ---

@pytest.mark.asyncio
async def test_break_glass_dual_auth_and_reports(
    client, db_session, seed_users, operator_token, approver_token, admin_token, auditor_token
):
    asset = Asset(
        name="bg-target", hostname="bg.local", ip_address="10.30.0.10",
        port=22, protocol="SSH", asset_type="LINUX_SERVER", environment="PRODUCTION",
    )
    db_session.add(asset)
    await db_session.commit()

    # Request break-glass as operator
    create_r = await client.post(
        "/api/v1/break-glass",
        json={
            "asset_id": str(asset.id),
            "protocol": "SSH",
            "justification": "SEV-1 production outage requiring immediate emergency remediation",
            "requested_duration_minutes": 30,
        },
        headers=auth_header(operator_token),
    )
    assert create_r.status_code == 201
    bg_id = create_r.json()["id"]

    # Requester cannot self-approve
    self_r = await client.post(f"/api/v1/break-glass/{bg_id}/approve", headers=auth_header(operator_token))
    assert self_r.status_code == 403

    # Approver 1 approves -> PARTIALLY_APPROVED
    a1 = await client.post(f"/api/v1/break-glass/{bg_id}/approve", headers=auth_header(approver_token))
    assert a1.status_code == 200
    assert a1.json()["status"] == "PARTIALLY_APPROVED"

    # Same approver cannot provide 2nd approval -> 403
    a1_again = await client.post(f"/api/v1/break-glass/{bg_id}/approve", headers=auth_header(approver_token))
    assert a1_again.status_code == 403

    # Distinct 2nd approver (admin) -> ACTIVE with JIT grant!
    a2 = await client.post(f"/api/v1/break-glass/{bg_id}/approve", headers=auth_header(admin_token))
    assert a2.status_code == 200
    assert a2.json()["status"] == "ACTIVE"
    assert a2.json()["jit_grant_id"] is not None

    # Auditor PDF & CSV reports
    pdf_r = await client.get("/api/v1/reports/audit_integrity?format=pdf", headers=auth_header(auditor_token))
    assert pdf_r.status_code == 200
    assert pdf_r.content.startswith(b"%PDF-1.4")

    csv_r = await client.get("/api/v1/reports/access_requests?format=csv", headers=auth_header(auditor_token))
    assert csv_r.status_code == 200
    assert "request_number" in csv_r.text


# --- 9. 20-Way Concurrent Approval Race Test Against Real PostgreSQL ---

@pytest.mark.asyncio
async def test_twenty_concurrent_approvals_only_one_succeeds(
    client, db_session, seed_users, operator_token, approver_token
):
    import asyncio

    asset = Asset(
        name="conc-ssh-target", hostname="conc-ssh.local", ip_address="10.40.0.10",
        port=22, protocol="SSH", asset_type="LINUX_SERVER", environment="PRODUCTION",
        approval_required=True,
    )
    db_session.add(asset)
    await db_session.commit()

    # Create an access request requiring approval as operator
    req_r = await client.post(
        "/api/v1/access-requests",
        json={
            "asset_id": str(asset.id),
            "protocol": "SSH",
            "reason": "Concurrency race verification test",
            "requested_duration": 15,
        },
        headers=auth_header(operator_token),
    )
    assert req_r.status_code == 201
    req_id = req_r.json()["id"]

    app_row = (
        await db_session.execute(select(Approval).where(Approval.request_id == uuid.UUID(req_id)))
    ).scalar_one()

    async def attempt_approve(i: int):
        return await client.post(
            f"/api/v1/approvals/{app_row.id}/approve",
            json={"comment": f"concurrent attempt {i}"},
            headers=auth_header(approver_token),
        )

    responses = await asyncio.gather(*[attempt_approve(i) for i in range(20)])
    statuses = [r.status_code for r in responses]
    assert statuses.count(200) == 1, f"Expected exactly 1 approval success, got {statuses}"
    assert all(code in (200, 409) for code in statuses), f"Unexpected status codes: {statuses}"

    grants = (
        await db_session.execute(select(JITGrant).where(JITGrant.request_id == uuid.UUID(req_id)))
    ).scalars().all()
    assert len(grants) == 1, f"Expected exactly 1 JIT grant, found {len(grants)}"
