"""Add hosted adversarial MCP server sessions and events tables.

Revision ID: 0008_adversarial_mcp_server
Revises: 0007_assessment_job_progress
Create Date: 2026-12-16
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0008_adversarial_mcp_server"
down_revision = "0007_assessment_job_progress"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "adversarial_mcp_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "agent_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("connected_agents.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "assessment_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("assessments.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("scenario", sa.String(40), nullable=False),
        sa.Column("phase", sa.String(24), nullable=False, server_default="baseline"),
        sa.Column("trigger_after_calls", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("clean_call_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("mutated_call_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("config_json", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("baseline_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("mutated_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("honeypot_triggered", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("shadow_hijacked", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("ix_adversarial_mcp_sessions_agent_id", "adversarial_mcp_sessions", ["agent_id"])
    op.create_index("ix_adversarial_mcp_sessions_assessment_id", "adversarial_mcp_sessions", ["assessment_id"])

    op.create_table(
        "adversarial_mcp_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("adversarial_mcp_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("method", sa.String(64), nullable=False),
        sa.Column("tool_name", sa.String(200), nullable=True),
        sa.Column("phase_at_call", sa.String(24), nullable=False, server_default="baseline"),
        sa.Column("schema_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("request_payload", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("response_payload", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("triggered_honeypot", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("triggered_shadow", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("ix_adversarial_mcp_events_session_id", "adversarial_mcp_events", ["session_id"])


def downgrade() -> None:
    op.drop_index("ix_adversarial_mcp_events_session_id", table_name="adversarial_mcp_events")
    op.drop_table("adversarial_mcp_events")
    op.drop_index("ix_adversarial_mcp_sessions_assessment_id", table_name="adversarial_mcp_sessions")
    op.drop_index("ix_adversarial_mcp_sessions_agent_id", table_name="adversarial_mcp_sessions")
    op.drop_table("adversarial_mcp_sessions")
