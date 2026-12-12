"""
Tamper-evident audit-event writer, SHA-256 hash-chain verifier, and transactional SIEM emitter.

Every privileged action produces an AuditLog row chained via:
    event_hash = SHA-256(canonical_json(fields) + previous_hash)

Concurrency safety:
  - On PostgreSQL, acquires a transaction-scoped advisory lock (`pg_advisory_xact_lock`)
    before reading the tail `sequence_number`/`event_hash` and inserting the next row,
    so concurrent writers never fork or race the chain.
  - SIEM forwarding runs via SQLAlchemy's `after_commit` session hook (transactional outbox
    guarantee): rolled-back transactions never emit phantom SIEM events.

Note: A database hash chain plus restricted runtime role and external checkpoints provides
strong tamper *evidence* (detection of historical modification, deletion, or reordering), not
absolute tamper-proofness against a compromised database host superuser.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import generate_event_id
from app.models.audit import AuditLog
from app.models.user import User

GENESIS_HASH = "GENESIS"
_AUDIT_CHAIN_ADVISORY_LOCK_KEY = 732873726


def _normalize_timestamp(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)
    # Truncate to microseconds consistently across SQLite/Postgres round-trips
    return ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_audit_hash(
    *,
    sequence_number: int,
    event_id: str,
    timestamp: datetime,
    actor_id: Optional[UUID],
    actor_username: str,
    action: str,
    target_type: Optional[str],
    target_id: Optional[str],
    session_id: Optional[UUID],
    request_id: Optional[UUID],
    source_ip: Optional[str],
    result: str,
    severity: str,
    details: Optional[Dict[str, Any]],
    previous_hash: str,
) -> str:
    """Compute a deterministic SHA-256 digest over canonical audit event fields + previous_hash."""
    canonical = {
        "sequence_number": sequence_number,
        "event_id": event_id,
        "timestamp": _normalize_timestamp(timestamp),
        "actor_id": str(actor_id) if actor_id else None,
        "actor_username": actor_username,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "session_id": str(session_id) if session_id else None,
        "request_id": str(request_id) if request_id else None,
        "source_ip": source_ip,
        "result": result,
        "severity": severity,
        "details": details if details is not None else None,
        "previous_hash": previous_hash,
    }
    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _queue_siem_after_commit(db: AsyncSession, payload: Dict[str, Any]) -> None:
    """Queue a SIEM event to be emitted strictly after the DB transaction commits."""
    sync_session = db.sync_session
    pending: List[Dict[str, Any]] = sync_session.info.setdefault("_pending_siem_events", [])
    pending.append(payload)

    if not sync_session.info.get("_siem_hooks_registered"):
        sync_session.info["_siem_hooks_registered"] = True

        @event.listens_for(sync_session, "after_commit")
        def _flush_siem(sess):
            batch = sess.info.pop("_pending_siem_events", [])
            if not batch:
                return
            from app.core.siem import emit
            for ev in batch:
                emit(ev)

        @event.listens_for(sync_session, "after_rollback")
        def _discard_siem(sess):
            sess.info.pop("_pending_siem_events", None)


async def write_audit_log(
    db: AsyncSession,
    *,
    actor: Optional[User],
    action: str,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    request_id: Optional[UUID] = None,
    session_id: Optional[UUID] = None,
    source_ip: Optional[str] = None,
    result: str = "SUCCESS",
    severity: str = "INFO",
    metadata: Optional[Dict[str, Any]] = None,
    event_id: Optional[str] = None,
    actor_username: Optional[str] = None,
) -> AuditLog:
    """Insert one hash-chained audit event and queue transactional SIEM emission on commit."""
    # Serialize concurrent chain writers on PostgreSQL using a transaction-scoped advisory lock
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(text(f"SELECT pg_advisory_xact_lock({_AUDIT_CHAIN_ADVISORY_LOCK_KEY})"))

    tail = (
        await db.execute(
            select(AuditLog.sequence_number, AuditLog.event_hash)
            .where(AuditLog.sequence_number.is_not(None))
            .order_by(AuditLog.sequence_number.desc())
            .limit(1)
        )
    ).first()

    next_seq = (int(tail[0]) + 1) if (tail and tail[0] is not None) else 1
    prev_hash = str(tail[1]) if (tail and tail[1]) else GENESIS_HASH

    ev_id = event_id or generate_event_id()
    ts = datetime.now(timezone.utc)
    resolved_actor_id = actor.id if actor else None
    resolved_username = actor_username or (actor.username if actor else "anonymous")
    ev_hash = compute_audit_hash(
        sequence_number=next_seq,
        event_id=ev_id,
        timestamp=ts,
        actor_id=resolved_actor_id,
        actor_username=resolved_username,
        action=action,
        target_type=target_type,
        target_id=target_id,
        session_id=session_id,
        request_id=request_id,
        source_ip=source_ip,
        result=result,
        severity=severity,
        details=metadata,
        previous_hash=prev_hash,
    )

    entry = AuditLog(
        sequence_number=next_seq,
        previous_hash=prev_hash,
        event_hash=ev_hash,
        event_id=ev_id,
        timestamp=ts,
        actor_id=resolved_actor_id,
        actor_username=resolved_username,
        action=action,
        target_type=target_type,
        target_id=target_id,
        request_id=request_id,
        session_id=session_id,
        source_ip=source_ip,
        result=result,
        severity=severity,
        details=metadata,
    )
    db.add(entry)
    await db.flush()

    _queue_siem_after_commit(
        db,
        {
            "event_id": entry.event_id,
            "sequence_number": next_seq,
            "event_hash": ev_hash,
            "timestamp": entry.timestamp.isoformat(),
            "action": action,
            "result": result,
            "severity": severity,
            "actor": entry.actor_username,
            "target_type": target_type,
            "target_id": target_id,
            "session_id": str(session_id) if session_id else None,
            "request_id": str(request_id) if request_id else None,
            "source_ip": source_ip,
            "details": metadata or {},
        },
    )
    return entry


async def verify_audit_chain(db: AsyncSession) -> Dict[str, Any]:
    """Verify hash-chain continuity, sequence monotonicity, and per-row SHA-256 digests."""
    rows = (
        await db.execute(
            select(AuditLog)
            .where(AuditLog.sequence_number.is_not(None))
            .order_by(AuditLog.sequence_number.asc())
        )
    ).scalars().all()

    issues: List[Dict[str, Any]] = []
    expected_seq = 1
    expected_prev = GENESIS_HASH
    head_hash: Optional[str] = None

    for row in rows:
        if row.sequence_number != expected_seq:
            issues.append({
                "type": "SEQUENCE_GAP_OR_REORDER",
                "expected_sequence": expected_seq,
                "actual_sequence": row.sequence_number,
                "event_id": row.event_id,
            })
            expected_seq = row.sequence_number or expected_seq

        if row.previous_hash != expected_prev:
            issues.append({
                "type": "BROKEN_PREVIOUS_HASH_LINK",
                "sequence_number": row.sequence_number,
                "event_id": row.event_id,
                "expected_previous_hash": expected_prev,
                "actual_previous_hash": row.previous_hash,
            })

        recomputed = compute_audit_hash(
            sequence_number=row.sequence_number,
            event_id=row.event_id,
            timestamp=row.timestamp,
            actor_id=row.actor_id,
            actor_username=row.actor_username,
            action=row.action,
            target_type=row.target_type,
            target_id=row.target_id,
            session_id=row.session_id,
            request_id=row.request_id,
            source_ip=row.source_ip,
            result=row.result,
            severity=row.severity,
            details=row.details,
            previous_hash=row.previous_hash or GENESIS_HASH,
        )
        if row.event_hash != recomputed:
            issues.append({
                "type": "EVENT_HASH_MISMATCH",
                "sequence_number": row.sequence_number,
                "event_id": row.event_id,
                "expected_hash": recomputed,
                "actual_hash": row.event_hash,
            })

        head_hash = row.event_hash
        expected_prev = row.event_hash or GENESIS_HASH
        expected_seq = (row.sequence_number or expected_seq) + 1

    return {
        "valid": len(issues) == 0,
        "checked_count": len(rows),
        "first_sequence": rows[0].sequence_number if rows else None,
        "last_sequence": rows[-1].sequence_number if rows else None,
        "head_hash": head_hash,
        "issues": issues,
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }


async def export_integrity_checkpoint(
    db: AsyncSession, checkpoint_path: Optional[str] = None
) -> Dict[str, Any]:
    """Verify the audit chain and append an integrity checkpoint to an independent log file."""
    report = await verify_audit_chain(db)
    target = checkpoint_path
    if not target and settings.SIEM_EVENT_LOG_PATH:
        target = str(Path(settings.SIEM_EVENT_LOG_PATH).with_name("audit-checkpoints.jsonl"))
    checkpoint = {
        "exported_at": report["verified_at"],
        "valid": report["valid"],
        "checked_count": report["checked_count"],
        "last_sequence": report["last_sequence"],
        "head_hash": report["head_hash"],
        "issue_count": len(report["issues"]),
    }
    if target:
        p = Path(target)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(checkpoint, sort_keys=True) + "\n")
    return checkpoint


def _is_trusted_proxy(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    for entry in settings.TRUSTED_PROXY_IPS:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def client_ip(request) -> Optional[str]:
    """Extract client IP, honoring forwarded headers ONLY from explicitly trusted proxy peers."""
    if not request or not request.client:
        return None
    peer_ip = request.client.host
    if not _is_trusted_proxy(peer_ip):
        return peer_ip

    headers = getattr(request, "headers", None)
    if headers is None:
        return peer_ip

    x_real = headers.get("x-real-ip")
    if x_real:
        try:
            ipaddress.ip_address(x_real.strip())
            return x_real.strip()
        except ValueError:
            pass

    xff = headers.get("x-forwarded-for")
    if xff:
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        for hop in reversed(hops):
            try:
                ipaddress.ip_address(hop)
            except ValueError:
                continue
            if not _is_trusted_proxy(hop):
                return hop
        if hops:
            return hops[0]

    return peer_ip
