"""In-app notification service with optional non-blocking webhook delivery."""

from __future__ import annotations

import logging
import os
from typing import Optional
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.notification import Notification
from app.models.role import Role
from app.models.user import User, UserRole

logger = logging.getLogger("securepam.notifications")


async def notify_user(
    db: AsyncSession,
    *,
    user_id: UUID,
    title: str,
    message: str,
    notification_type: str = "INFO",
    severity: str = "INFO",
    reference_type: Optional[str] = None,
    reference_id: Optional[UUID] = None,
) -> Notification:
    row = Notification(
        user_id=user_id,
        title=title[:255],
        message=message,
        notification_type=notification_type,
        severity=severity,
        is_read=False,
        reference_type=reference_type,
        reference_id=reference_id,
    )
    db.add(row)
    await db.flush()
    return row


async def notify_role_holders(
    db: AsyncSession,
    *,
    role_names: tuple[str, ...] = ("APPROVER", "ADMIN"),
    exclude_user_id: Optional[UUID] = None,
    title: str,
    message: str,
    notification_type: str = "APPROVAL",
    severity: str = "MEDIUM",
    reference_type: Optional[str] = None,
    reference_id: Optional[UUID] = None,
) -> int:
    rows = (
        await db.execute(
            select(User.id)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(
                Role.name.in_(role_names),
                Role.is_active == True,  # noqa: E712
                User.is_active == True,  # noqa: E712
                User.is_deleted == False,  # noqa: E712
            )
            .distinct()
        )
    ).scalars().all()

    count = 0
    for uid in rows:
        if exclude_user_id and uid == exclude_user_id:
            continue
        await notify_user(
            db,
            user_id=uid,
            title=title,
            message=message,
            notification_type=notification_type,
            severity=severity,
            reference_type=reference_type,
            reference_id=reference_id,
        )
        count += 1

    # Optional self-hosted webhook delivery (no paid notification service required)
    webhook_url = os.getenv("NOTIFICATION_WEBHOOK_URL", "").strip()
    if webhook_url and webhook_url.startswith(("http://", "https://")):
        try:
            async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
                await client.post(
                    webhook_url,
                    json={
                        "title": title,
                        "message": message,
                        "type": notification_type,
                        "severity": severity,
                        "reference_type": reference_type,
                        "reference_id": str(reference_id) if reference_id else None,
                    },
                )
        except httpx.HTTPError:
            logger.debug("Optional notification webhook delivery failed")

    return count
