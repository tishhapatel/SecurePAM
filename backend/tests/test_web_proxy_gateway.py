"""Tests for Phase 6 STANDARD_PROXY Web Access Gateway: SSRF, DNS-rebinding pinning, JIT, policy flags, and audit."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import generate_request_number
from app.main import app
from app.models.access_request import AccessRequest
from app.models.application import Application
from app.models.audit import AuditLog
from app.models.jit_grant import JITGrant
from app.models.user import User
from app.services.ssh_ticket import get_ssh_ticket_service
from app.services.web_proxy_gateway import (
    ProxyDestinationError,
    StandardWebProxyGateway,
    StandardWebProxySession,
    is_proxy_ip_allowed,
    normalize_subpath,
    resolve_and_pin_host,
)
from tests.conftest import auth_header


def test_ip_allow_and_block_rules():
    assert is_proxy_ip_allowed("10.0.5.10") is True
    assert is_proxy_ip_allowed("172.18.0.5") is True
    assert is_proxy_ip_allowed("127.0.0.1") is False
    assert is_proxy_ip_allowed("::1") is False
    assert is_proxy_ip_allowed("169.254.169.254") is False
    assert is_proxy_ip_allowed("100.64.0.1") is False


def test_normalize_subpath_blocks_absolute_and_traversal():
    assert normalize_subpath("/admin/login") == "/admin/login"
    assert normalize_subpath("") == "/"
    with pytest.raises(ProxyDestinationError):
        normalize_subpath("https://evil.example/steal")
    with pytest.raises(ProxyDestinationError):
        normalize_subpath("/../../etc/passwd")


def test_resolve_and_pin_host_blocks_metadata_rebinding():
    fake_dns = [(2, 1, 6, "", ("169.254.169.254", 80))]
    with patch("app.services.web_proxy_gateway._resolve_dns", return_value=fake_dns):
        with pytest.raises(ProxyDestinationError) as exc:
            resolve_and_pin_host("admin.internal", 80, "HTTP")
        assert exc.value.code == "DESTINATION_BLOCKED"


async def test_standard_proxy_launch_pinning_proxy_and_jit_revocation(
    client: AsyncClient, db_session, operator_token: str, admin_token: str
):
    operator = (await db_session.execute(select(User).where(User.username == "operator"))).scalar_one()
    app_row = Application(
        name="Internal Portal",
        hostname="portal.internal",
        port=8080,
        protocol="HTTP",
        target_url="http://portal.internal:8080/home",
        start_path="/home",
        environment="PRODUCTION",
        criticality="MEDIUM",
        access_mode="STANDARD_PROXY",
        enabled=True,
        status="ACTIVE",
        upload_allowed=False,
        download_allowed=False,
    )
    db_session.add(app_row)
    await db_session.flush()

    req = AccessRequest(
        request_number=generate_request_number(),
        user_id=operator.id,
        application_id=app_row.id,
        protocol="HTTP",
        reason="Proxy gateway test",
        requested_duration=30,
        status="ACTIVE",
        approval_required=False,
        jit_required=True,
        mfa_required=False,
        recording_required=False,
    )
    db_session.add(req)
    await db_session.flush()
    now = datetime.now(timezone.utc)
    grant = JITGrant(
        request_id=req.id,
        user_id=operator.id,
        application_id=app_row.id,
        protocol="HTTP",
        granted_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(minutes=29),
        status="ACTIVE",
    )
    db_session.add(grant)
    await db_session.commit()

    fake_tickets = AsyncMock()
    fake_tickets.issue_ticket = AsyncMock(return_value="test-ticket-123")
    app.dependency_overrides[get_ssh_ticket_service] = lambda: fake_tickets

    # Launch pins resolved safe IP
    fake_dns = [(2, 1, 6, "", ("10.20.30.40", 8080))]
    try:
        with patch("app.services.web_proxy_gateway._resolve_dns", return_value=fake_dns):
            launch_resp = await client.post(
                "/api/v1/sessions/web-proxy/launch",
                json={"request_id": str(req.id), "application_id": str(app_row.id)},
                headers=auth_header(operator_token),
            )
    finally:
        app.dependency_overrides.pop(get_ssh_ticket_service, None)
    assert launch_resp.status_code == 201
    launch_body = launch_resp.json()
    assert launch_body["mode"] == "STANDARD_PROXY"
    session_id = launch_body["session_id"]

    # Forward request hits pinned_ip and sets Host header
    seen = []

    def fake_handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("host")))
        return httpx.Response(200, text="<html>Internal Home</html>", headers={"content-type": "text/html"})

    with patch("app.services.web_proxy_gateway.StandardWebProxyGateway.forward_http", wraps=None) as _:
        pass

    # Call proxy helper with MockTransport directly to prove pinned IP usage
    gw = StandardWebProxyGateway()
    entry = StandardWebProxySession(
        session_id=uuid.UUID(session_id),
        user_id=operator.id,
        application_id=app_row.id,
        request_id=req.id,
        jit_grant_id=grant.id,
        scheme="http",
        hostname="portal.internal",
        port=8080,
        start_path="/home",
        pinned_ip="10.20.30.40",
        download_allowed=False,
        upload_allowed=False,
    )
    code, resp_hdrs, content = await gw.forward_http(
        entry=entry,
        method="GET",
        subpath="/home",
        query="",
        headers={},
        body=b"",
        transport=httpx.MockTransport(fake_handler),
    )
    assert code == 200
    assert seen == [("http://10.20.30.40:8080/home", "portal.internal:8080")]
    assert resp_hdrs["X-Content-Type-Options"] == "nosniff"
    assert b"Internal Home" in content

    # Enforce upload_allowed=False
    with pytest.raises(ProxyDestinationError) as exc:
        await gw.forward_http(
            entry=entry, method="POST", subpath="/upload", query="", headers={}, body=b"secret",
            transport=httpx.MockTransport(fake_handler),
        )
    assert exc.value.code == "UPLOAD_NOT_ALLOWED"

    # Admin revokes grant -> subsequent proxy HTTP request immediately blocked
    rev = await client.post(f"/api/v1/jit-grants/{grant.id}/revoke", headers=auth_header(admin_token))
    assert rev.status_code == 200
    after_rev = await client.get(f"/api/v1/sessions/web-proxy/{session_id}/http/home", headers=auth_header(operator_token))
    assert after_rev.status_code == 403

    # Also verify non-owner cannot access someone else's proxy session (returns 404)
    other_resp = await client.get(f"/api/v1/sessions/web-proxy/{session_id}/http/home", headers=auth_header(admin_token))
    assert other_resp.status_code == 404

    audit = (await db_session.execute(select(AuditLog).where(AuditLog.action == "SESSION_STARTED"))).scalars().first()
    assert audit is not None
