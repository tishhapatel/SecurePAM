"""Add credential rotation metadata, tamper-evident audit hash-chain columns, and active JIT uniqueness.

Revision ID: e6f7a8b9c0d1
Revises: d4e5f6a7b8c9
Create Date: 2026-12-12
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e6f7a8b9c0d1"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Credential rotation & quarantine columns on vault_refs
    op.add_column(
        "vault_refs",
        sa.Column("rotation_status", sa.String(length=20), nullable=False, server_default="ACTIVE"),
    )
    op.add_column(
        "vault_refs",
        sa.Column("rotation_error", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "vault_refs",
        sa.Column("post_session_rotation", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.add_column(
        "vault_refs",
        sa.Column("quarantined", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )

    # 2. Tamper-evident SHA-256 hash-chain columns on audit_logs
    op.add_column("audit_logs", sa.Column("sequence_number", sa.BigInteger(), nullable=True))
    op.add_column("audit_logs", sa.Column("previous_hash", sa.String(length=64), nullable=True))
    op.add_column("audit_logs", sa.Column("event_hash", sa.String(length=64), nullable=True))
    op.create_index("ix_audit_logs_sequence_number", "audit_logs", ["sequence_number"], unique=True)
    op.create_index("ix_audit_logs_event_hash", "audit_logs", ["event_hash"], unique=False)

    # 3. Partial unique index preventing duplicate ACTIVE JIT grants for the same request (Phase 12)
    op.create_index(
        "uq_jit_grants_active_request",
        "jit_grants",
        ["request_id"],
        unique=True,
        postgresql_where=sa.text("status = 'ACTIVE'"),
    )


def downgrade() -> None:
    op.drop_index("uq_jit_grants_active_request", table_name="jit_grants")
    op.drop_index("ix_audit_logs_event_hash", table_name="audit_logs")
    op.drop_index("ix_audit_logs_sequence_number", table_name="audit_logs")
    op.drop_column("audit_logs", "event_hash")
    op.drop_column("audit_logs", "previous_hash")
    op.drop_column("audit_logs", "sequence_number")
    op.drop_column("vault_refs", "quarantined")
    op.drop_column("vault_refs", "post_session_rotation")
    op.drop_column("vault_refs", "rotation_error")
    op.drop_column("vault_refs", "rotation_status")
