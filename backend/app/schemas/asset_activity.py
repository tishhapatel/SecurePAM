"""Schemas for AssetActivity."""
from datetime import datetime
from typing import Optional, Any, Dict
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AssetActivityCreate(BaseModel):
    asset_id: UUID
    session_id: Optional[UUID] = None
    actor_id: Optional[UUID] = None
    actor_username: Optional[str] = None
    activity_type: str = "COMMAND"
    command: Optional[str] = None
    wazuh_rule_id: Optional[str] = None
    wazuh_rule_description: Optional[str] = None
    wazuh_level: Optional[int] = None
    source_ip: Optional[str] = None
    severity: str = "INFO"
    result: str = "SUCCESS"
    extra: Optional[Dict[str, Any]] = None
    occurred_at: datetime


class AssetActivityOut(AssetActivityCreate):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    created_at: datetime
    updated_at: datetime
    # Joined from asset
    asset_name: Optional[str] = None
