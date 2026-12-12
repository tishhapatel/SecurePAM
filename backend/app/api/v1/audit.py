"""
Audit API Router — M12 Structured Audit Logs, Integrity Verification, and Auditor Exports.

Read-only, strictly for holders of audit:read (AUDITOR, ADMIN).
"""

import csv
import io
import uuid
from datetime import datetime
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import export_integrity_checkpoint, verify_audit_chain
from app.core.deps import PermissionChecker, get_db
from app.core.pagination import apply_sorting, paginate
from app.models.audit import AuditLog
from app.models.user import User
from app.schemas.common import PaginatedResponse, PaginationParams

router = APIRouter(prefix="/audit", tags=["Audit"])
_SORTABLE_COLUMNS = {
    "timestamp",
    "action",
    "severity",
    "result",
    "actor_username",
    "target_type",
    "sequence_number",
}


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    sequence_number: Optional[int] = None
    event_id: str
    timestamp: datetime
    actor_username: str
    action: str
    target_type: Optional[str]
    target_id: Optional[str]
    result: str
    severity: str
    details: Optional[dict]
    previous_hash: Optional[str] = None
    event_hash: Optional[str] = None


class AuditIntegrityResponse(BaseModel):
    valid: bool
    checked_count: int
    first_sequence: Optional[int]
    last_sequence: Optional[int]
    head_hash: Optional[str]
    issues: List[dict[str, Any]]
    verified_at: str


def _csv_safe(value: Any) -> str:
    """Prevent CSV / spreadsheet formula injection (=, +, -, @, tab, CR)."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


@router.get("/", response_model=PaginatedResponse[AuditLogResponse])
async def get_audit_logs(
    pagination: PaginationParams = Depends(),
    action: Optional[str] = Query(None, max_length=50),
    severity: Optional[str] = Query(None, max_length=10),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(PermissionChecker("audit", "read")),
):
    """Retrieve paginated audit logs with optional action and severity filters."""
    query = select(AuditLog)

    if action:
        query = query.where(AuditLog.action == action.upper())
    if severity:
        query = query.where(AuditLog.severity == severity.upper())

    query = apply_sorting(
        query,
        AuditLog,
        pagination.sort_by,
        pagination.sort_order,
        _SORTABLE_COLUMNS,
    )

    if not pagination.sort_by or pagination.sort_by not in _SORTABLE_COLUMNS:
        query = query.order_by(AuditLog.timestamp.desc())

    return await paginate(db, query, pagination, schema=AuditLogResponse)


@router.get("/integrity/verify", response_model=AuditIntegrityResponse)
async def verify_audit_integrity(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(PermissionChecker("audit", "read")),
):
    """Verify SHA-256 hash-chain continuity and detect any tampered, missing, or reordered audit rows."""
    return await verify_audit_chain(db)


@router.post("/integrity/checkpoint")
async def create_integrity_checkpoint(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(PermissionChecker("audit", "read")),
):
    """Verify the audit chain and export an integrity checkpoint to the configured checkpoint sink."""
    return await export_integrity_checkpoint(db)


@router.get("/export")
async def export_audit_csv(
    action: Optional[str] = Query(None, max_length=50),
    severity: Optional[str] = Query(None, max_length=10),
    limit: int = Query(5000, ge=1, le=50000),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(PermissionChecker("audit", "read")),
):
    """Export audit events as formula-injection-safe CSV (never includes secrets)."""
    query = select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit)
    if action:
        query = query.where(AuditLog.action == action.upper())
    if severity:
        query = query.where(AuditLog.severity == severity.upper())
    rows = (await db.execute(query)).scalars().all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "sequence_number", "event_id", "timestamp", "actor_username",
        "action", "target_type", "target_id", "source_ip",
        "result", "severity", "event_hash",
    ])
    for r in rows:
        writer.writerow([
            _csv_safe(r.sequence_number),
            _csv_safe(r.event_id),
            _csv_safe(r.timestamp.isoformat() if r.timestamp else ""),
            _csv_safe(r.actor_username),
            _csv_safe(r.action),
            _csv_safe(r.target_type),
            _csv_safe(r.target_id),
            _csv_safe(r.source_ip),
            _csv_safe(r.result),
            _csv_safe(r.severity),
            _csv_safe(r.event_hash),
        ])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="securepam-audit-export.csv"'},
    )
