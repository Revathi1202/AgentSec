"""Add semantic finding deduplication columns on findings table.

Revision ID: 0010_finding_dedup
Revises: 0009_auth_rbac_users
Create Date: 2026-12-16
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0010_finding_dedup"
down_revision = "0009_auth_rbac_users"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("dedup_group_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.add_column("findings", sa.Column("dedup_fingerprint", sa.String(length=64), nullable=True))
    op.add_column("findings", sa.Column("dedup_similarity", sa.Float(), nullable=True))
    op.add_column("findings", sa.Column("is_duplicate", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column("findings", sa.Column("duplicate_count", sa.Integer(), nullable=False, server_default=sa.text("1")))
    op.create_index("ix_findings_dedup_group_id", "findings", ["dedup_group_id"])
    op.create_index("ix_findings_dedup_fingerprint", "findings", ["dedup_fingerprint"])


def downgrade() -> None:
    op.drop_index("ix_findings_dedup_fingerprint", table_name="findings")
    op.drop_index("ix_findings_dedup_group_id", table_name="findings")
    op.drop_column("findings", "duplicate_count")
    op.drop_column("findings", "is_duplicate")
    op.drop_column("findings", "dedup_similarity")
    op.drop_column("findings", "dedup_fingerprint")
    op.drop_column("findings", "dedup_group_id")
