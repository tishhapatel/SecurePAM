"""
Auditor Reports API — server-side authorized CSV (formula-injection safe) and PDF exports.

Supported reports (all strictly secret-free, requiring audit:read):
  - access_requests
  - approvals
  - sessions
  - risk_events
  - credential_rotations
  - audit_integrity
"""

import csv
import io
from datetime import datetime, timezone
from typing import Any, List, Sequence

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import verify_audit_chain
from app.core.deps import PermissionChecker, get_db
from app.models.access_request import AccessRequest
from app.models.approval import Approval
from app.models.audit import AuditLog, RiskEvent
from app.models.session import Session
from app.models.user import User

router = APIRouter(prefix="/reports", tags=["Auditor Reports"])


def _csv_safe(value: Any) -> str:
    """Escape leading spreadsheet formula characters (=, +, -, @, tab, CR)."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").encode("latin-1", "replace").decode("latin-1")


def _render_simple_pdf(title: str, headers: Sequence[str], rows: Sequence[Sequence[str]]) -> bytes:
    """Generate a valid single-or-multi-page PDF 1.4 document with zero native binary dependencies."""
    lines: List[str] = [
        f"SecurePAM Auditor Report: {title}",
        f"Generated UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"Total Records: {len(rows)}",
        "-" * 92,
        " | ".join(str(h) for h in headers),
        "-" * 92,
    ]
    for r in rows[:200]:
        lines.append(" | ".join(str(c)[:28] for c in r))
    if len(rows) > 200:
        lines.append(f"... truncated to first 200 of {len(rows)} rows (use format=csv for full dataset)")

    per_page = 46
    pages = [lines[i : i + per_page] for i in range(0, len(lines), per_page)] or [["Empty report"]]

    objects: List[bytes] = []
    # Obj 1: Catalog, Obj 2: Pages, Obj 3: Helvetica Font
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    page_ids: List[int] = []
    content_objs: List[bytes] = []
    for idx, page_lines in enumerate(pages):
        stream_parts = ["BT", "/F1 9 Tf", "36 756 Td", "14 TL"]
        for line in page_lines:
            stream_parts.append(f"({_pdf_escape(line[:110])}) Tj T*")
        stream_parts.append("ET")
        stream_bytes = "\n".join(stream_parts).encode("latin-1")
        content_objs.append(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream"
        )
        page_ids.append(4 + idx * 2)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("latin-1"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    for idx, content in enumerate(content_objs):
        content_id = 5 + idx * 2
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>".encode("latin-1")
        )
        objects.append(content)

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj_num, obj_body in enumerate(objects, start=1):
        offsets.append(buf.tell())
        buf.write(f"{obj_num} 0 obj\n".encode("latin-1"))
        buf.write(obj_body)
        buf.write(b"\nendobj\n")

    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("latin-1"))
    buf.write(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1"))
    return buf.getvalue()


@router.get("/{report_type}")
async def generate_auditor_report(
    report_type: str,
    fmt: str = Query("csv", alias="format", pattern="^(csv|pdf)$"),
    limit: int = Query(2000, ge=1, le=20000),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(PermissionChecker("audit", "read")),
):
    rt = report_type.lower().strip()
    headers: List[str] = []
    rows: List[List[str]] = []

    if rt == "access_requests":
        headers = ["request_number", "user_id", "protocol", "status", "risk_level", "risk_score", "requested_duration", "created_at"]
        items = (await db.execute(select(AccessRequest).order_by(AccessRequest.created_at.desc()).limit(limit))).scalars().all()
        rows = [[r.request_number, str(r.user_id), r.protocol, r.status, r.risk_level or "", str(r.risk_score or 0), str(r.requested_duration), r.created_at.isoformat()] for r in items]
    elif rt == "approvals":
        headers = ["id", "request_id", "approver_id", "status", "decided_at", "comment"]
        items = (await db.execute(select(Approval).order_by(Approval.created_at.desc()).limit(limit))).scalars().all()
        rows = [[str(a.id), str(a.request_id), str(a.approver_id or ""), a.status, a.decided_at.isoformat() if a.decided_at else "", (a.comment or "")[:120]] for a in items]
    elif rt == "sessions":
        headers = ["session_number", "user_id", "protocol", "status", "source_ip", "start_time", "end_time"]
        items = (await db.execute(select(Session).order_by(Session.created_at.desc()).limit(limit))).scalars().all()
        rows = [[s.session_number, str(s.user_id), s.protocol, s.status, s.source_ip or "", s.start_time.isoformat() if s.start_time else "", s.end_time.isoformat() if s.end_time else ""] for s in items]
    elif rt == "risk_events":
        headers = ["id", "request_id", "user_id", "risk_score", "risk_level", "evaluated_at"]
        items = (await db.execute(select(RiskEvent).order_by(RiskEvent.evaluated_at.desc()).limit(limit))).scalars().all()
        rows = [[str(e.id), str(e.request_id), str(e.user_id), str(e.risk_score), e.risk_level, e.evaluated_at.isoformat()] for e in items]
    elif rt == "credential_rotations":
        headers = ["event_id", "timestamp", "actor_username", "action", "target_id", "result", "severity"]
        items = (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.action.in_(["CREDENTIAL_ROTATED", "CREDENTIAL_ROTATION_FAILED", "CREDENTIAL_QUARANTINED"]))
                .order_by(AuditLog.timestamp.desc())
                .limit(limit)
            )
        ).scalars().all()
        rows = [[a.event_id, a.timestamp.isoformat(), a.actor_username, a.action, a.target_id or "", a.result, a.severity] for a in items]
    elif rt == "audit_integrity":
        report = await verify_audit_chain(db)
        headers = ["valid", "checked_count", "first_sequence", "last_sequence", "head_hash", "issue_count", "verified_at"]
        rows = [[
            str(report["valid"]),
            str(report["checked_count"]),
            str(report["first_sequence"] or ""),
            str(report["last_sequence"] or ""),
            str(report["head_hash"] or ""),
            str(len(report["issues"])),
            report["verified_at"],
        ]]
    else:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "Unknown report type. Supported: access_requests, approvals, sessions, risk_events, credential_rotations, audit_integrity.",
        )

    if fmt == "pdf":
        pdf_bytes = _render_simple_pdf(rt, headers, rows)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="securepam-{rt}.pdf"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([_csv_safe(col) for col in row])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="securepam-{rt}.csv"'},
    )
