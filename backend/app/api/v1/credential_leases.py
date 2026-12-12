"""Credential checkout/check-in lease metadata API (never exposes secret material)."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import PermissionChecker, get_db
from app.models.credential_lease import CredentialLease
from app.models.user import User

router = APIRouter(prefix="/credential-leases", tags=["Credential Leases"])


class CredentialLeaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    user_id: UUID
    asset_id: UUID
    session_id: Optional[UUID]
    vault_ref_id: Optional[UUID]
    jit_grant_id: Optional[UUID]
    checked_out_at: datetime
    checked_in_at: Optional[datetime]
    expires_at: datetime
    revoked_at: Optional[datetime]
    status: str


@router.get("", response_model=List[CredentialLeaseOut])
async def list_credential_leases(
    status_filter: Optional[str] = Query(None, alias="status"),
    asset_id: Optional[UUID] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(PermissionChecker("audit", "read")),
):
    stmt = select(CredentialLease).order_by(CredentialLease.checked_out_at.desc()).limit(limit)
    if status_filter:
        stmt = stmt.where(CredentialLease.status == status_filter.upper())
    if asset_id:
        stmt = stmt.where(CredentialLease.asset_id == asset_id)
    return (await db.execute(stmt)).scalars().all()
