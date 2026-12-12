"""
AssetActivity — records commands and activities performed on assets
(especially Wazuh SIEM agent events). Used by the admin activity dashboard.
"""

import uuid
from typing import Optional
from datetime import datetime

from sqlalchemy import String, Text, ForeignKey, DateTime, JSON
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, UUIDMixin


class AssetActivity(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "asset_activities"

    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    session_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # Activity type: COMMAND, LOGIN, LOGOUT, FILE_ACCESS, PROCESS_START, ALERT, OTHER
    activity_type: Mapped[str] = mapped_column(String(50), nullable=False, default="COMMAND", index=True)

    # The actual command or activity detail
    command: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Wazuh-specific fields
    wazuh_rule_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    wazuh_rule_description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    wazuh_level: Mapped[Optional[int]] = mapped_column(nullable=True)

    source_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    # Severity: INFO, LOW, MEDIUM, HIGH, CRITICAL
    severity: Mapped[str] = mapped_column(String(10), nullable=False, default="INFO", index=True)

    # Result: SUCCESS, FAILURE, ALERT
    result: Mapped[str] = mapped_column(String(20), nullable=False, default="SUCCESS")

    # Extra metadata (JSON)
    extra: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # When this activity happened (may differ from created_at which is DB insert time)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    def __repr__(self) -> str:
        return f"<AssetActivity {self.activity_type} on asset={self.asset_id}>"
