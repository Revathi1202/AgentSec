"""Phase 3 YAML security rule tables.

Revision ID: 0003_phase3_yaml_rules
Revises: 0002_phase2_discovery
Create Date: 2026-12-09
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_phase3_yaml_rules"
down_revision = "0002_phase2_discovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "yaml_rule_sets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("connected_agents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("capability_map_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("capability_maps.id", ondelete="SET NULL"), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("status", sa.String(40), nullable=False, server_default="draft"),
        sa.Column("raw_yaml", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=True),
        sa.Column("validation_errors", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("approved_by", sa.String(120), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_yaml_rule_sets_agent_id", "yaml_rule_sets", ["agent_id"])

    op.create_table(
        "yaml_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("rule_set_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("yaml_rule_sets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_key", sa.String(120), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("owasp_category", sa.String(40), nullable=False),
        sa.Column("attack_category", sa.String(64), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("parsed_spec", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
    )
    op.create_index("ix_yaml_rules_rule_set_id", "yaml_rules", ["rule_set_id"])


def downgrade() -> None:
    op.drop_table("yaml_rules")
    op.drop_table("yaml_rule_sets")
