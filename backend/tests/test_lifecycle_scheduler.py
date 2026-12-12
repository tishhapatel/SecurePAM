"""Tests for Phase 3 unified policy engine bridge, dynamic risk policy, and scheduled JIT/retention lifecycle."""

import uuid
from datetime import datetime, timedelta, timezone

from httpx import AsyncClient
from sqlalchemy import select

from app.core.config import settings
from app.models.access_request import AccessRequest
from app.models.approval import Approval
from app.models.asset import Asset
from app.models.audit import AuditLog
from app.models.jit_grant import JITGrant
from app.models.recording import Recording
from app.models.session import Session
from app.models.user import User
from app.services.lifecycle_scheduler import reconcile_expired_grants, reconcile_recording_retention
from tests.conftest import auth_header


async def test_dynamic_risk_policy_endpoint_and_evaluation(client: AsyncClient, db_session, admin_token: str, operator_token: str):
    resp = await client.get("/api/v1/settings/risk-policy", headers=auth_header(admin_token))
    assert resp.status_code == 200
    orig = resp.json()

    updated = {
        "weights": {**orig["weights"], "PRODUCTION_ASSET": 50, "LONG_DURATION": 25},
        "long_duration_threshold_minutes": 15,
        "medium_threshold": 20,
        "high_threshold": 50,
        "critical_threshold": 90,
    }
    put_resp = await client.put("/api/v1/settings/risk-policy", json=updated, headers=auth_header(admin_token))
    assert put_resp.status_code == 200
    assert put_resp.json()["weights"]["PRODUCTION_ASSET"] == 50

    asset = (await db_session.execute(select(Asset).where(Asset.name == "LINUX-DEV-01"))).scalar_one()
    req_resp = await client.post(
        "/api/v1/access-requests",
        json={"asset_id": str(asset.id), "protocol": "SSH", "reason": "Verify risk override", "requested_duration": 20},
        headers=auth_header(operator_token),
    )
    assert req_resp.status_code == 201
    codes = {f["code"] for f in req_resp.json()["risk_factors"]}
    assert "LONG_DURATION" in codes  # triggered because threshold lowered to 15m


async def test_scheduler_expires_overdue_jit_grants_approvals_and_sessions(db_session):
    operator = (await db_session.execute(select(User).where(User.username == "operator"))).scalar_one()
    asset = (await db_session.execute(select(Asset).where(Asset.name == "LINUX-DEV-01"))).scalar_one()
    past = datetime.now(timezone.utc) - timedelta(minutes=10)

    active_req = AccessRequest(
        request_number=f"REQ-SCHED-{uuid.uuid4().hex[:6]}",
        user_id=operator.id,
        asset_id=asset.id,
        protocol="SSH",
        reason="Test scheduled JIT expiry",
        requested_duration=30,
        status="ACTIVE",
        approval_required=False,
        jit_required=True,
        mfa_required=False,
        recording_required=False,
    )
    db_session.add(active_req)
    await db_session.flush()

    expired_grant = JITGrant(
        request_id=active_req.id,
        user_id=operator.id,
        asset_id=asset.id,
        protocol="SSH",
        granted_at=past - timedelta(minutes=30),
        expires_at=past,
        status="ACTIVE",
    )
    db_session.add(expired_grant)
    await db_session.flush()

    live_sess = Session(
        session_number=f"SES-SCHED-{uuid.uuid4().hex[:5]}",
        user_id=operator.id,
        asset_id=asset.id,
        request_id=active_req.id,
        jit_grant_id=expired_grant.id,
        protocol="SSH",
        status="ACTIVE",
        start_time=past - timedelta(minutes=25),
    )
    db_session.add(live_sess)

    stale_req = AccessRequest(
        request_number=f"REQ-APPEXP-{uuid.uuid4().hex[:6]}",
        user_id=operator.id,
        asset_id=asset.id,
        protocol="SSH",
        reason="Test lapsed approval",
        requested_duration=30,
        status="APPROVAL_REQUIRED",
        approval_required=True,
        jit_required=True,
        mfa_required=False,
        recording_required=False,
        expires_at=past,
    )
    db_session.add(stale_req)
    await db_session.flush()
    pending_app = Approval(request_id=stale_req.id, status="PENDING")
    db_session.add(pending_app)
    await db_session.commit()

    stats = await reconcile_expired_grants(db_session)
    assert stats["grants_expired"] >= 1
    assert stats["sessions_expired"] >= 1
    assert stats["requests_expired"] >= 1

    await db_session.refresh(expired_grant)
    await db_session.refresh(live_sess)
    await db_session.refresh(active_req)
    await db_session.refresh(stale_req)
    await db_session.refresh(pending_app)

    assert expired_grant.status == "EXPIRED"
    assert live_sess.status == "EXPIRED"
    assert active_req.status == "EXPIRED"
    assert stale_req.status == "EXPIRED"
    assert pending_app.status == "EXPIRED"

    audit = (
        await db_session.execute(select(AuditLog).where(AuditLog.action == "ACCESS_REQUEST_EXPIRED"))
    ).scalars().first()
    assert audit is not None


async def test_recording_retention_purges_expired_artifacts(db_session, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "RECORDING_STORAGE_PATH", str(tmp_path))
    monkeypatch.setattr(settings, "RECORDING_RETENTION_DAYS", 30)

    operator = (await db_session.execute(select(User).where(User.username == "operator"))).scalar_one()
    asset = (await db_session.execute(select(Asset).where(Asset.name == "LINUX-DEV-01"))).scalar_one()
    req = AccessRequest(
        request_number=f"REQ-RET-{uuid.uuid4().hex[:6]}",
        user_id=operator.id,
        asset_id=asset.id,
        protocol="SSH",
        reason="Retention test",
        requested_duration=15,
        status="EXPIRED",
        approval_required=False,
        jit_required=True,
        mfa_required=False,
        recording_required=True,
    )
    db_session.add(req)
    await db_session.flush()
    sess = Session(
        session_number=f"SES-RET-{uuid.uuid4().hex[:5]}",
        user_id=operator.id,
        asset_id=asset.id,
        request_id=req.id,
        protocol="SSH",
        status="COMPLETED",
    )
    db_session.add(sess)
    await db_session.flush()

    artifact = tmp_path / f"session_{sess.id}.cast"
    artifact.write_text('{"version": 2}\n')
    rec = Recording(
        session_id=sess.id,
        recording_type="TERMINAL",
        status="COMPLETED",
        file_path=str(artifact),
        retention_date=datetime.now(timezone.utc) - timedelta(days=1),
    )
    db_session.add(rec)
    await db_session.commit()

    purged = await reconcile_recording_retention(db_session)
    assert purged == 1
    assert not artifact.exists()
    await db_session.refresh(rec)
    assert rec.status == "DELETED"
