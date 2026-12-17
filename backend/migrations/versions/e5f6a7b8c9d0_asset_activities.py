"""asset_activities table for admin asset activity dashboard

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-16 19:50:00

Additive only: creates asset_activities matching app.models.asset_activity.AssetActivity.
Downgrade drops the table cleanly.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = 'e5f6a7b8c9d0'
down_revision: Union[str, None] = 'd4e5f6a7b8c9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'asset_activities',
        sa.Column('id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('asset_id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('session_id', postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column('actor_id', postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column('actor_username', sa.String(length=255), nullable=True),
        sa.Column('activity_type', sa.String(length=50), nullable=False),
        sa.Column('command', sa.Text(), nullable=True),
        sa.Column('wazuh_rule_id', sa.String(length=50), nullable=True),
        sa.Column('wazuh_rule_description', sa.Text(), nullable=True),
        sa.Column('wazuh_level', sa.Integer(), nullable=True),
        sa.Column('source_ip', sa.String(length=45), nullable=True),
        sa.Column('severity', sa.String(length=10), nullable=False),
        sa.Column('result', sa.String(length=20), nullable=False),
        sa.Column('extra', sa.JSON(), nullable=True),
        sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['actor_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    for col in ('asset_id', 'session_id', 'activity_type', 'severity'):
        op.create_index(f'ix_asset_activities_{col}', 'asset_activities', [col])


def downgrade() -> None:
    op.drop_table('asset_activities')
