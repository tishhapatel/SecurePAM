"""Add credential_leases and break_glass_requests tables.

Revision ID: f7a8b9c0d1e2
Revises: e6f7a8b9c0d1
Create Date: 2026-12-12
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "f7a8b9c0d1e2"
down_revision: Union[str, Sequence[str], None] = "e6f7a8b9c0d1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "credential_leases",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=False),
        sa.Column("session_id", sa.UUID(), nullable=True),
        sa.Column("vault_ref_id", sa.UUID(), nullable=True),
        sa.Column("jit_grant_id", sa.UUID(), nullable=True),
        sa.Column("checked_out_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("checked_in_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="CHECKED_OUT"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["session_id"], ["sessions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["vault_ref_id"], ["vault_refs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["jit_grant_id"], ["jit_grants.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_credential_leases_user_id", "credential_leases", ["user_id"])
    op.create_index("ix_credential_leases_asset_id", "credential_leases", ["asset_id"])
    op.create_index("ix_credential_leases_session_id", "credential_leases", ["session_id"])
    op.create_index("ix_credential_leases_jit_grant_id", "credential_leases", ["jit_grant_id"])
    op.create_index("ix_credential_leases_status", "credential_leases", ["status"])

    op.create_table(
        "break_glass_requests",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("request_number", sa.String(length=24), nullable=False),
        sa.Column("requester_id", sa.UUID(), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=True),
        sa.Column("application_id", sa.UUID(), nullable=True),
        sa.Column("protocol", sa.String(length=10), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("requested_duration_minutes", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="PENDING_DUAL_APPROVAL"),
        sa.Column("approver_1_id", sa.UUID(), nullable=True),
        sa.Column("approver_1_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approver_2_id", sa.UUID(), nullable=True),
        sa.Column("approver_2_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("access_request_id", sa.UUID(), nullable=True),
        sa.Column("jit_grant_id", sa.UUID(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reviewed_by", sa.UUID(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["requester_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["approver_1_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["approver_2_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["access_request_id"], ["access_requests.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["jit_grant_id"], ["jit_grants.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["reviewed_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_break_glass_requests_request_number", "break_glass_requests", ["request_number"], unique=True)
    op.create_index("ix_break_glass_requests_requester_id", "break_glass_requests", ["requester_id"])
    op.create_index("ix_break_glass_requests_status", "break_glass_requests", ["status"])


def downgrade() -> None:
    op.drop_table("break_glass_requests")
    op.drop_table("credential_leases")
