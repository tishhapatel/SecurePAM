"""Emergency Break-Glass Access API — dual authorization, short TTL, MFA, mandatory recording & review."""

from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import client_ip, write_audit_log
from app.core.deps import PermissionChecker, check_step_up_mfa, get_db
from app.core.security import generate_request_number
from app.models.access_request import AccessRequest
from app.models.application import Application
from app.models.asset import Asset
from app.models.break_glass import BreakGlassRequest
from app.models.user import User
from app.services.jit_service import JITService
from app.services.notification_service import notify_role_holders, notify_user

router = APIRouter(prefix="/break-glass", tags=["Break-Glass Emergency Access"])
_jit = JITService()
MAX_BREAK_GLASS_MINUTES = 60


class BreakGlassCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset_id: Optional[UUID] = None
    application_id: Optional[UUID] = None
    protocol: str = Field(..., pattern="^(SSH|RDP|HTTP|HTTPS)$")
    justification: str = Field(..., min_length=20, max_length=1000)
    requested_duration_minutes: int = Field(default=30, ge=5, le=MAX_BREAK_GLASS_MINUTES)


class BreakGlassReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    review_notes: str = Field(..., min_length=10, max_length=2000)


class BreakGlassOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    request_number: str
    requester_id: UUID
    asset_id: Optional[UUID]
    application_id: Optional[UUID]
    protocol: str
    justification: str
    requested_duration_minutes: int
    status: str
    approver_1_id: Optional[UUID]
    approver_1_at: Optional[datetime]
    approver_2_id: Optional[UUID]
    approver_2_at: Optional[datetime]
    access_request_id: Optional[UUID]
    jit_grant_id: Optional[UUID]
    expires_at: Optional[datetime]
    reviewed_by: Optional[UUID]
    reviewed_at: Optional[datetime]
    review_notes: Optional[str]
    created_at: datetime


@router.get("", response_model=List[BreakGlassOut])
async def list_break_glass(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(PermissionChecker("audit", "read")),
):
    return (
        await db.execute(select(BreakGlassRequest).order_by(BreakGlassRequest.created_at.desc()).limit(100))
    ).scalars().all()


@router.post("", response_model=BreakGlassOut, status_code=status.HTTP_201_CREATED)
async def request_break_glass(
    body: BreakGlassCreateIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(PermissionChecker("sessions", "create")),
):
    if bool(body.asset_id) == bool(body.application_id):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Specify exactly one of asset_id or application_id.")
    if not check_step_up_mfa(request, required=True):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Fresh step-up MFA is mandatory for emergency break-glass access.")

    if body.asset_id:
        target = await db.get(Asset, body.asset_id)
        if target is None or target.is_deleted or not target.enabled:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Target asset not found or disabled.")
    else:
        target = await db.get(Application, body.application_id)
        if target is None or target.is_deleted or not target.enabled:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Target application not found or disabled.")

    if target.protocol != body.protocol:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Protocol must match target ({target.protocol}).")

    req_num = "BG-" + generate_request_number().replace("REQ-", "")
    bg = BreakGlassRequest(
        request_number=req_num,
        requester_id=current_user.id,
        asset_id=body.asset_id,
        application_id=body.application_id,
        protocol=body.protocol,
        justification=body.justification,
        requested_duration_minutes=min(body.requested_duration_minutes, MAX_BREAK_GLASS_MINUTES),
        status="PENDING_DUAL_APPROVAL",
    )
    db.add(bg)
    await db.flush()

    await write_audit_log(
        db,
        actor=current_user,
        action="BREAK_GLASS_REQUESTED",
        target_type="asset" if body.asset_id else "application",
        target_id=str(body.asset_id or body.application_id),
        source_ip=client_ip(request),
        result="SUCCESS",
        severity="CRITICAL",
        metadata={
            "request_number": req_num,
            "duration_minutes": bg.requested_duration_minutes,
            "justification": body.justification[:200],
        },
    )
    await notify_role_holders(
        db,
        role_names=("APPROVER", "ADMIN"),
        exclude_user_id=current_user.id,
        title=f"CRITICAL Break-Glass Request {req_num}",
        message=f"{current_user.username} requested emergency break-glass access ({bg.requested_duration_minutes}m). Dual authorization required.",
        notification_type="ALERT",
        severity="CRITICAL",
        reference_type="break_glass",
        reference_id=bg.id,
    )
    await db.commit()
    await db.refresh(bg)
    return bg


@router.post("/{bg_id}/approve", response_model=BreakGlassOut)
async def approve_break_glass(
    bg_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    approver: User = Depends(PermissionChecker("approvals", "approve")),
):
    if not check_step_up_mfa(request, required=True):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Fresh step-up MFA is required to authorize break-glass access.")

    bind = db.get_bind()
    stmt = select(BreakGlassRequest).where(BreakGlassRequest.id == bg_id)
    if bind is not None and bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    bg = (await db.execute(stmt)).scalar_one_or_none()
    if bg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Break-glass request not found.")
    if bg.status not in ("PENDING_DUAL_APPROVAL", "PARTIALLY_APPROVED"):
        raise HTTPException(status.HTTP_409_CONFLICT, f"Break-glass request is already {bg.status}.")
    if approver.id == bg.requester_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Requester cannot approve their own break-glass request.")
    if bg.approver_1_id == approver.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Dual authorization requires a second distinct approver.")

    now = datetime.now(timezone.utc)
    if bg.approver_1_id is None:
        bg.approver_1_id = approver.id
        bg.approver_1_at = now
        bg.status = "PARTIALLY_APPROVED"
        await write_audit_log(
            db,
            actor=approver,
            action="BREAK_GLASS_APPROVED_STEP_1",
            target_type="break_glass",
            target_id=str(bg.id),
            source_ip=client_ip(request),
            result="SUCCESS",
            severity="CRITICAL",
            metadata={"request_number": bg.request_number},
        )
        await db.commit()
        await db.refresh(bg)
        return bg

    # Second distinct approver -> activate short-lived controlled JIT grant with mandatory recording & MFA!
    bg.approver_2_id = approver.id
    bg.approver_2_at = now
    ar = AccessRequest(
        request_number=generate_request_number(),
        user_id=bg.requester_id,
        asset_id=bg.asset_id,
        application_id=bg.application_id,
        protocol=bg.protocol,
        reason=f"[BREAK-GLASS {bg.request_number}] {bg.justification}",
        requested_duration=bg.requested_duration_minutes,
        status="ACTIVE",
        risk_score=100,
        risk_level="CRITICAL",
        risk_factors=[{"factor": "break_glass_emergency", "points": 100}],
        policy_decision={"allowed": True, "max_duration": bg.requested_duration_minutes, "break_glass": True},
        approval_required=True,
        jit_required=True,
        mfa_required=True,
        recording_required=True,
        decided_at=now,
        decided_by=approver.id,
        source_ip=client_ip(request),
    )
    db.add(ar)
    await db.flush()

    jit = await _jit.grant(
        db,
        request_id=ar.id,
        user_id=bg.requester_id,
        asset_id=bg.asset_id,
        application_id=bg.application_id,
        protocol=bg.protocol,
        duration_minutes=bg.requested_duration_minutes,
        created_by=approver.id,
    )
    bg.access_request_id = ar.id
    bg.jit_grant_id = jit.id
    bg.expires_at = jit.expires_at
    bg.status = "ACTIVE"

    await write_audit_log(
        db,
        actor=approver,
        action="BREAK_GLASS_ACTIVATED",
        target_type="asset" if bg.asset_id else "application",
        target_id=str(bg.asset_id or bg.application_id),
        request_id=ar.id,
        source_ip=client_ip(request),
        result="SUCCESS",
        severity="CRITICAL",
        metadata={
            "request_number": bg.request_number,
            "approver_1_id": str(bg.approver_1_id),
            "approver_2_id": str(approver.id),
            "expires_at": jit.expires_at.isoformat(),
            "mandatory_recording": True,
        },
    )
    await notify_user(
        db,
        user_id=bg.requester_id,
        title=f"Break-Glass {bg.request_number} Activated",
        message=f"Dual authorization complete. Mandatory-recording JIT grant expires at {jit.expires_at.isoformat()}.",
        notification_type="ALERT",
        severity="CRITICAL",
        reference_type="jit_grant",
        reference_id=jit.id,
    )
    await db.commit()
    await db.refresh(bg)
    return bg


@router.post("/{bg_id}/review", response_model=BreakGlassOut)
async def review_break_glass(
    bg_id: UUID,
    body: BreakGlassReviewIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    reviewer: User = Depends(PermissionChecker("audit", "read")),
):
    bg = await db.get(BreakGlassRequest, bg_id)
    if bg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Break-glass request not found.")
    if reviewer.id == bg.requester_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Requester cannot perform post-access review of their own break-glass event.")
    bg.reviewed_by = reviewer.id
    bg.reviewed_at = datetime.now(timezone.utc)
    bg.review_notes = body.review_notes
    bg.status = "REVIEWED"
    await write_audit_log(
        db,
        actor=reviewer,
        action="BREAK_GLASS_REVIEWED",
        target_type="break_glass",
        target_id=str(bg.id),
        source_ip=client_ip(request),
        result="SUCCESS",
        severity="INFO",
        metadata={"request_number": bg.request_number},
    )
    await db.commit()
    await db.refresh(bg)
    return bg
