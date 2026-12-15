"""
Prometheus custom PAM domain & dependency health metrics (Phase 9).

Exposes aggregate gauges/counters only (never usernames, credentials, tokens, or IPs).
Updated periodically in the background lifecycle loop and directly queryable via `/metrics`.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional

from prometheus_client import Gauge, Histogram
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.access_request import AccessRequest
from app.models.approval import Approval
from app.models.audit import AuditLog
from app.models.jit_grant import JITGrant
from app.models.recording import Recording
from app.models.session import Session

SERVICE_UP = Gauge("securepam_service_up", "Health of SecurePAM dependency (1=healthy, 0=unhealthy/not_configured)", ["service"])
ACTIVE_SESSIONS = Gauge("securepam_active_sessions", "Count of live privileged sessions by protocol", ["protocol"])
ACCESS_REQUESTS = Gauge("securepam_access_requests_count", "Access request totals by status", ["status"])
APPROVALS_COUNT = Gauge("securepam_approvals_count", "Approval workflow counts by status", ["status"])
JIT_GRANTS_COUNT = Gauge("securepam_jit_grants_count", "JIT grant counts by status", ["status"])
RISK_SCORE_AVG = Gauge("securepam_risk_score_avg", "Average risk score across evaluated access requests")
GATEWAY_FAILURES = Gauge("securepam_gateway_failures_24h", "Gateway launch/session failures over past 24h", ["action"])
RECORDINGS_COUNT = Gauge("securepam_recordings_count", "Session recording counts by status", ["status"])
SESSION_DURATION_AVG = Gauge("securepam_session_duration_avg_seconds", "Average duration of ended privileged sessions in seconds", ["protocol"])
SESSION_DURATION_SECONDS = Histogram(
    "securepam_session_duration_seconds",
    "Privileged session duration distribution in seconds",
    ["protocol"],
    buckets=(5, 15, 30, 60, 180, 300, 900, 1800, 3600, 14400),
)


async def update_pam_metrics(db: AsyncSession, *, service_statuses: Optional[dict[str, str]] = None) -> None:
    """Snapshot PostgreSQL PAM state and subsystem health into Prometheus gauges."""
    if service_statuses:
        for svc, st in service_statuses.items():
            SERVICE_UP.labels(service=svc).set(1.0 if st == "healthy" else 0.0)

    for proto in ("SSH", "RDP", "HTTP", "HTTPS"):
        cnt = await db.scalar(
            select(func.count()).select_from(Session).where(
                Session.protocol == proto,
                Session.status.in_(("CREATED", "STARTING", "ACTIVE")),
            )
        )
        ACTIVE_SESSIONS.labels(protocol=proto).set(float(cnt or 0))

    req_rows = (
        await db.execute(select(AccessRequest.status, func.count()).group_by(AccessRequest.status))
    ).all()
    seen_req = {r[0]: r[1] for r in req_rows}
    for st in ("PENDING", "APPROVAL_REQUIRED", "APPROVED", "ACTIVE", "DENIED", "REJECTED", "EXPIRED", "CANCELLED"):
        ACCESS_REQUESTS.labels(status=st).set(float(seen_req.get(st, 0)))

    app_rows = (
        await db.execute(select(Approval.status, func.count()).group_by(Approval.status))
    ).all()
    seen_app = {r[0]: r[1] for r in app_rows}
    for st in ("PENDING", "APPROVED", "REJECTED", "EXPIRED"):
        APPROVALS_COUNT.labels(status=st).set(float(seen_app.get(st, 0)))

    jit_rows = (
        await db.execute(select(JITGrant.status, func.count()).group_by(JITGrant.status))
    ).all()
    seen_jit = {r[0]: r[1] for r in jit_rows}
    for st in ("ACTIVE", "EXPIRED", "REVOKED"):
        JIT_GRANTS_COUNT.labels(status=st).set(float(seen_jit.get(st, 0)))

    avg_risk = await db.scalar(select(func.avg(AccessRequest.risk_score)).where(AccessRequest.risk_score.is_not(None)))
    RISK_SCORE_AVG.set(float(round(avg_risk, 2)) if avg_risk is not None else 0.0)

    since = datetime.now(timezone.utc) - timedelta(hours=24)
    for act in ("SESSION_LAUNCH_DENIED", "SESSION_LAUNCH_FAILED", "DESTINATION_DENIED", "TLS_VALIDATION_FAILED"):
        cnt = await db.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == act, AuditLog.timestamp >= since)
        )
        GATEWAY_FAILURES.labels(action=act).set(float(cnt or 0))

    rec_rows = (
        await db.execute(select(Recording.status, func.count()).group_by(Recording.status))
    ).all()
    seen_rec = {r[0]: r[1] for r in rec_rows}
    for st in ("PENDING", "RECORDING", "COMPLETED", "FAILED", "DELETED"):
        RECORDINGS_COUNT.labels(status=st).set(float(seen_rec.get(st, 0)))

    for proto in ("SSH", "RDP", "HTTP", "HTTPS"):
        ended_rows = (
            await db.execute(
                select(Session.start_time, Session.end_time).where(
                    Session.protocol == proto,
                    Session.start_time.is_not(None),
                    Session.end_time.is_not(None),
                )
            )
        ).all()
        if ended_rows:
            durations = [max(0.0, (end - start).total_seconds()) for start, end in ended_rows]
            SESSION_DURATION_AVG.labels(protocol=proto).set(round(sum(durations) / len(durations), 2))
        else:
            SESSION_DURATION_AVG.labels(protocol=proto).set(0.0)
