"""In-app notification service with non-blocking, deduplicated SMTP & optional webhook delivery."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import smtplib
from email.message import EmailMessage
from pathlib import Path
from typing import Optional
from uuid import UUID

import httpx
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.notification import Notification
from app.models.role import Role
from app.models.user import User, UserRole

logger = logging.getLogger("securepam.notifications")

_EMAIL_DEDUP_TTL_SECONDS = 120


def _read_smtp_config() -> Optional[dict[str, str]]:
    """Load centralized Gmail SMTP settings from environment + protected secret file.

    Never reads hardcoded credentials; returns None if SMTP password is not configured.
    """
    host = os.getenv("SMTP_HOST", "").strip()
    user = os.getenv("SMTP_USER", "").strip()
    port = os.getenv("SMTP_PORT", "587").strip()
    from_name = os.getenv("SMTP_FROM_NAME", "SecurePAM Security").strip()
    password = os.getenv("SMTP_PASSWORD", "").strip()
    pw_file = os.getenv("SMTP_PASSWORD_FILE", "/run/secrets/smtp_password").strip()
    if not password and pw_file and Path(pw_file).is_file():
        try:
            password = Path(pw_file).read_text(encoding="utf-8").strip().replace(" ", "")
        except OSError:
            password = ""
    if not host or not user or not password:
        return None
    return {
        "host": host,
        "port": port,
        "user": user,
        "from_name": from_name,
        "password": password,
    }


def _smtp_send_sync(cfg: dict[str, str], to_email: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{cfg['from_name']} <{cfg['user']}>"
    msg["To"] = to_email
    msg.set_content(body)

    with smtplib.SMTP(cfg["host"], int(cfg["port"]), timeout=8) as server:
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(cfg["user"], cfg["password"])
        server.send_message(msg)


async def _should_send_dedup(dedup_key: str) -> bool:
    """Best-effort Redis deduplication so workflow/alert emails never spam recipients."""
    digest = hashlib.sha256(dedup_key.encode("utf-8")).hexdigest()[:32]
    try:
        r = aioredis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
        )
        try:
            fresh = await r.set(f"email_dedup:{digest}", "1", ex=_EMAIL_DEDUP_TTL_SECONDS, nx=True)
            return bool(fresh)
        finally:
            await r.aclose()
    except Exception:
        return True


async def send_workflow_email(
    *,
    to_email: str,
    subject: str,
    body: str,
    dedup_key: Optional[str] = None,
) -> bool:
    """Deliver a single branded workflow/alert email via centralized STARTTLS SMTP.

    Failures are logged (without credentials) and swallowed so email issues never
    bypass security policies or corrupt the access request lifecycle.
    """
    if not to_email or "@" not in to_email:
        return False
    cfg = _read_smtp_config()
    if cfg is None:
        return False
    if dedup_key and not await _should_send_dedup(f"{to_email}:{dedup_key}"):
        return False
    try:
        await asyncio.to_thread(_smtp_send_sync, cfg, to_email, subject, body)
        logger.info("workflow_email_sent recipient=%s subject=%s", to_email, subject)
        return True
    except Exception as exc:
        logger.warning(
            "workflow_email_failed recipient=%s error=%s", to_email, type(exc).__name__
        )
        return False


def schedule_workflow_email(
    *,
    to_email: str,
    subject: str,
    body: str,
    dedup_key: Optional[str] = None,
) -> None:
    """Fire-and-forget wrapper so HTTP requests never stall on SMTP latency."""
    if not to_email or "@" not in to_email:
        return
    if _read_smtp_config() is None:
        return
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(
            send_workflow_email(
                to_email=to_email,
                subject=subject,
                body=body,
                dedup_key=dedup_key,
            )
        )
    except RuntimeError:
        pass


def portal_url(path: str = "") -> str:
    base = os.getenv("FRONTEND_PUBLIC_URL", "http://localhost:3002").rstrip("/")
    if not path:
        return base
    return f"{base}/{path.lstrip('/')}"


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
    send_email: bool = False,
    email_subject: Optional[str] = None,
    email_body: Optional[str] = None,
    dedup_key: Optional[str] = None,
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

    if send_email:
        user_row = (
            await db.execute(select(User.email, User.full_name, User.username).where(User.id == user_id))
        ).first()
        if user_row and user_row.email:
            display = user_row.full_name or user_row.username or "User"
            subj = email_subject or f"SecurePAM | {title}"
            body = email_body or (
                f"Dear {display},\n\n"
                f"{message}\n\n"
                f"Sign in to SecurePAM to view details:\n{portal_url()}\n\n"
                "Regards,\n"
                "SecurePAM Security\n"
                "Risk-Adaptive Privileged Access Management Platform\n"
            )
            schedule_workflow_email(
                to_email=user_row.email,
                subject=subj,
                body=body,
                dedup_key=dedup_key or f"{notification_type}:{reference_id or title}",
            )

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
    send_email: bool = False,
    email_subject: Optional[str] = None,
    email_body_builder: Optional[str] = None,
    dedup_key: Optional[str] = None,
) -> int:
    rows = (
        await db.execute(
            select(User.id, User.email, User.full_name, User.username)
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
    ).all()

    seen_ids: set[UUID] = set()
    count = 0
    for uid, email, full_name, username in rows:
        if uid in seen_ids or (exclude_user_id and uid == exclude_user_id):
            continue
        seen_ids.add(uid)
        await notify_user(
            db,
            user_id=uid,
            title=title,
            message=message,
            notification_type=notification_type,
            severity=severity,
            reference_type=reference_type,
            reference_id=reference_id,
            send_email=False,
        )
        count += 1

        if send_email and email:
            display = full_name or username or "Team Member"
            subj = email_subject or f"SecurePAM | {title}"
            body_text = (
                email_body_builder.replace("{display_name}", display)
                if email_body_builder
                else (
                    f"Dear {display},\n\n"
                    f"{message}\n\n"
                    f"Open SecurePAM (authentication required):\n{portal_url()}\n\n"
                    "Regards,\n"
                    "SecurePAM Security\n"
                    "Risk-Adaptive Privileged Access Management Platform\n"
                )
            )
            schedule_workflow_email(
                to_email=email,
                subject=subj,
                body=body_text,
                dedup_key=dedup_key or f"{notification_type}:{reference_id or title}",
            )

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
