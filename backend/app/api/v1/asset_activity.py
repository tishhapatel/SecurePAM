"""
Asset Activity endpoints — Wazuh command/event log for PAM assets.

GET  /asset-activity       — paginated list (ADMIN, AUDITOR)
POST /asset-activity       — create a new activity record (ADMIN)
GET  /asset-activity/{id}  — get a single activity record (ADMIN, AUDITOR)
"""

from datetime import datetime
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import client_ip, write_audit_log
from app.core.deps import PermissionChecker, get_db
from app.core.pagination import apply_sorting, paginate
from app.models.asset import Asset
from app.models.asset_activity import AssetActivity
from app.models.user import User
from app.schemas.asset_activity import AssetActivityCreate, AssetActivityOut
from app.schemas.common import PaginatedResponse, PaginationParams

router = APIRouter(prefix="/asset-activity", tags=["asset-activity"])

_SORTABLE_COLUMNS = {
    "occurred_at",
    "activity_type",
    "severity",
    "result",
    "actor_username",
    "created_at",
}


async def _get_activity_or_404(db: AsyncSession, activity_id: UUID) -> AssetActivity:
    result = await db.execute(
        select(AssetActivity).where(AssetActivity.id == activity_id)
    )
    activity = result.scalar_one_or_none()
    if not activity:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset activity not found")
    return activity


@router.get("", response_model=PaginatedResponse[AssetActivityOut])
async def list_asset_activities(
    pagination: PaginationParams = Depends(),
    asset_id: Optional[UUID] = Query(None),
    activity_type: Optional[str] = Query(None, max_length=50),
    severity: Optional[str] = Query(None, max_length=10),
    actor_username: Optional[str] = Query(None, max_length=255, description="Partial match on actor username"),
    from_date: Optional[datetime] = Query(None, description="Filter activities on or after this datetime (UTC)"),
    to_date: Optional[datetime] = Query(None, description="Filter activities on or before this datetime (UTC)"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(PermissionChecker("asset_activity", "read")),
):
    """Return paginated asset activity records with optional filters."""
    query = select(AssetActivity)

    if asset_id is not None:
        query = query.where(AssetActivity.asset_id == asset_id)
    if activity_type:
        query = query.where(AssetActivity.activity_type == activity_type.upper())
    if severity:
        query = query.where(AssetActivity.severity == severity.upper())
    if actor_username:
        query = query.where(AssetActivity.actor_username.ilike(f"%{actor_username}%"))
    if from_date:
        query = query.where(AssetActivity.occurred_at >= from_date)
    if to_date:
        query = query.where(AssetActivity.occurred_at <= to_date)

    query = apply_sorting(query, AssetActivity, pagination.sort_by, pagination.sort_order, _SORTABLE_COLUMNS)

    # Default ordering: newest events first
    if not pagination.sort_by or pagination.sort_by not in _SORTABLE_COLUMNS:
        query = query.order_by(AssetActivity.occurred_at.desc())

    # Paginate (returns AssetActivityOut objects from scalars; asset_name filled below)
    paged = await paginate(db, query, pagination, schema=AssetActivityOut)

    # Enrich with asset_name via a single bulk lookup
    if paged.items:
        asset_ids = {item.asset_id for item in paged.items}
        asset_rows = await db.execute(
            select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids))
        )
        asset_name_map: dict[UUID, str] = {row.id: row.name for row in asset_rows}
        for item in paged.items:
            item.asset_name = asset_name_map.get(item.asset_id)

    return paged


@router.post("", response_model=AssetActivityOut, status_code=status.HTTP_201_CREATED)
async def create_asset_activity(
    body: AssetActivityCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(PermissionChecker("asset_activity", "create")),
):
    """Create a new asset activity record (used by Wazuh integration to push events)."""
    activity = AssetActivity(**body.model_dump())
    db.add(activity)
    await db.flush()

    await write_audit_log(
        db,
        actor=current_user,
        action="ASSET_ACTIVITY_CREATED",
        target_type="asset_activity",
        target_id=str(activity.id),
        source_ip=client_ip(request),
        metadata={
            "asset_id": str(activity.asset_id),
            "activity_type": activity.activity_type,
            "severity": activity.severity,
        },
    )
    await db.commit()
    await db.refresh(activity)

    # Resolve asset_name for the response
    asset_name: Optional[str] = None
    asset_row = await db.execute(select(Asset.name).where(Asset.id == activity.asset_id))
    name_val = asset_row.scalar_one_or_none()
    if name_val:
        asset_name = name_val

    out = AssetActivityOut.model_validate(activity)
    out.asset_name = asset_name
    return out


@router.get("/{activity_id}", response_model=AssetActivityOut)
async def get_asset_activity(
    activity_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(PermissionChecker("asset_activity", "read")),
):
    """Return a single asset activity record by ID."""
    activity = await _get_activity_or_404(db, activity_id)

    asset_name: Optional[str] = None
    asset_row = await db.execute(select(Asset.name).where(Asset.id == activity.asset_id))
    name_val = asset_row.scalar_one_or_none()
    if name_val:
        asset_name = name_val

    out = AssetActivityOut.model_validate(activity)
    out.asset_name = asset_name
    return out
