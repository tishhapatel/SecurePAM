"""
Scheduled background lifecycle reconciliation for JIT grants, approvals, detached sessions, and recording retention.

Never relies on frontend countdown timers or lazy read-path expiry alone.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Optional

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import write_audit_log
from app.core.config import settings
from app.models.access_request import AccessRequest
from app.models.approval import Approval
from app.models.jit_grant import JITGrant
from app.models.recording import Recording
from app.models.session import Session, SessionEvent
from app.services.jit_service import JITService, LIVE_SESSION_STATUSES
from app.services.notification_service import notify_user, portal_url

_SCHEDULER_LEADER_LOCK_KEY = 732873799


async def try_acquire_scheduler_leader(db: AsyncSession) -> bool:
    """Transaction-scoped PostgreSQL advisory leader lock so multi-worker deployments
    never double-execute lifecycle reconciliation or scheduled credential rotation."""
    bind = db.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return True
    res = await db.execute(text(f"SELECT pg_try_advisory_xact_lock({_SCHEDULER_LEADER_LOCK_KEY})"))
    return bool(res.scalar())


async def reconcile_expired_grants(db: AsyncSession, *, now: Optional[datetime] = None) -> Dict[str, int]:
    """Expire overdue JIT grants, lapsed approval requests, and orphaned active sessions."""
    now = now or datetime.now(timezone.utc)
    jit = JITService()
    stats = {"grants_expired": 0, "requests_expired": 0, "sessions_expired": 0}

    # 1. Overdue active JIT grants -> EXPIRED (and close bound live sessions).
    overdue_grants = (
        await db.execute(
            select(JITGrant).where(JITGrant.status == "ACTIVE", JITGrant.expires_at <= now)
        )
    ).scalars().all()

    for grant in overdue_grants:
        ended_sessions = await jit._end_bound_sessions(db, grant, "JIT_EXPIRED")
        grant.status = "EXPIRED"
        stats["grants_expired"] += 1
        stats["sessions_expired"] += ended_sessions

        req = await db.get(AccessRequest, grant.request_id)
        if req and req.status == "ACTIVE":
            req.status = "EXPIRED"

        await write_audit_log(
            db,
            actor=None,
            action="JIT_EXPIRED",
            target_type="jit_grant",
            target_id=str(grant.id),
            request_id=grant.request_id,
            result="SUCCESS",
            severity="INFO",
            metadata={
                "user_id": str(grant.user_id),
                "expires_at": grant.expires_at.isoformat(),
                "sessions_ended": ended_sessions,
                "reconciled_by": "lifecycle_scheduler",
            },
        )
        await notify_user(
            db,
            user_id=grant.user_id,
            title=f"Privileged Access Expired ({grant.protocol})",
            message=(
                f"Your JIT grant for {grant.protocol} access expired at {grant.expires_at.isoformat()} UTC "
                f"({ended_sessions} active session(s) closed)."
            ),
            notification_type="EXPIRATION",
            severity="INFO",
            reference_type="jit_grant",
            reference_id=grant.id,
            send_email=True,
            email_subject=f"SecurePAM | Privileged Access Expired ({grant.protocol})",
            email_body=(
                "Dear User,\n\n"
                "Your time-bound privileged access grant in SecurePAM has expired.\n\n"
                f"Protocol:         {grant.protocol}\n"
                f"Expired at (UTC): {grant.expires_at.isoformat()}\n"
                f"Sessions closed:  {ended_sessions}\n\n"
                f"Submit a new access request if continued access is required:\n{portal_url('/access-requests')}\n\n"
                "Regards,\n"
                "SecurePAM Security\n"
                "Risk-Adaptive Privileged Access Management Platform\n"
            ),
            dedup_key=f"jit_expired:{grant.id}",
        )

    # 2. Overdue pending approval requests -> EXPIRED.
    lapsed_requests = (
        await db.execute(
            select(AccessRequest).where(
                AccessRequest.status == "APPROVAL_REQUIRED",
                AccessRequest.expires_at.is_not(None),
                AccessRequest.expires_at <= now,
            )
        )
    ).scalars().all()

    for req in lapsed_requests:
        req.status = "EXPIRED"
        stats["requests_expired"] += 1
        pending_approvals = (
            await db.execute(
                select(Approval).where(Approval.request_id == req.id, Approval.status == "PENDING")
            )
        ).scalars().all()
        for app in pending_approvals:
            app.status = "EXPIRED"
            app.decided_at = now
        await write_audit_log(
            db,
            actor=None,
            action="ACCESS_REQUEST_EXPIRED",
            target_type="access_request",
            target_id=str(req.id),
            request_id=req.id,
            result="SUCCESS",
            severity="INFO",
            metadata={"request_number": req.request_number, "reconciled_by": "lifecycle_scheduler"},
        )

    # 3. Detached live sessions whose JIT grant is missing, revoked, or expired.
    live_sessions = (
        await db.execute(select(Session).where(Session.status.in_(LIVE_SESSION_STATUSES)))
    ).scalars().all()
    for sess in live_sessions:
        grant = await db.get(JITGrant, sess.jit_grant_id) if sess.jit_grant_id else None
        if grant is None or grant.status != "ACTIVE" or grant.expires_at <= now:
            sess.status = "EXPIRED"
            sess.end_time = now
            stats["sessions_expired"] += 1
            db.add(
                SessionEvent(
                    session_id=sess.id,
                    event_type="SESSION_ENDED_BY_GRANT",
                    timestamp=now,
                    details={"reason": "JIT_EXPIRED", "reconciled_by": "lifecycle_scheduler"},
                )
            )
            await write_audit_log(
                db,
                actor=None,
                action="SESSION_EXPIRED_BY_RECONCILER",
                target_type="session",
                target_id=str(sess.id),
                session_id=sess.id,
                request_id=sess.request_id,
                result="SUCCESS",
                severity="INFO",
                metadata={"session_number": sess.session_number, "protocol": sess.protocol},
            )

    if any(stats.values()):
        await db.commit()
    return stats


async def reconcile_recording_retention(
    db: AsyncSession, *, retention_days: Optional[int] = None, now: Optional[datetime] = None
) -> int:
    """Populate missing retention_date and purge COMPLETED recordings past retention."""
    from app.services.rdp_gateway import rdp_recording_root

    now = now or datetime.now(timezone.utc)
    days = settings.RECORDING_RETENTION_DAYS if retention_days is None else retention_days
    if days <= 0:
        return 0

    changed = False
    missing_ret = (
        await db.execute(
            select(Recording).where(Recording.status == "COMPLETED", Recording.retention_date.is_(None))
        )
    ).scalars().all()
    for rec in missing_ret:
        base_dt = rec.created_at or now
        rec.retention_date = base_dt + timedelta(days=days)
        changed = True

    expired = (
        await db.execute(
            select(Recording).where(
                Recording.status == "COMPLETED",
                Recording.retention_date.is_not(None),
                Recording.retention_date <= now,
            )
        )
    ).scalars().all()

    purged = 0
    roots = (Path(settings.RECORDING_STORAGE_PATH).resolve(), rdp_recording_root())
    for rec in expired:
        if rec.file_path:
            for suffix in ("", ".m4v", ".mp4", ".transcript.json"):
                candidate = Path(f"{rec.file_path}{suffix}").resolve()
                if any(candidate.is_relative_to(r) for r in roots) and candidate.is_file():
                    try:
                        candidate.unlink()
                    except OSError:
                        pass
        rec.status = "DELETED"
        purged += 1
        changed = True
        await write_audit_log(
            db,
            actor=None,
            action="RECORDING_RETENTION_PURGED",
            target_type="recording",
            target_id=str(rec.id),
            session_id=rec.session_id,
            result="SUCCESS",
            severity="INFO",
            metadata={"retention_days": days},
        )

    if changed:
        await db.commit()
    return purged
