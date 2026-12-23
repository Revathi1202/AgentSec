"""Phase 7 OpenTelemetry trace and span tables.

Revision ID: 0006_phase7_telemetry
Revises: 0005_phase5_6_findings_reports
Create Date: 2026-12-09
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006_phase7_telemetry"
down_revision = "0005_phase5_6_findings_reports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "traces",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("otel_trace_id", sa.String(64), nullable=False),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("connected_agents.id", ondelete="CASCADE"), nullable=True),
        sa.Column("assessment_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True),
        sa.Column("service_name", sa.String(200), nullable=False, server_default="unknown-service"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_traces_otel_trace_id", "traces", ["otel_trace_id"])
    op.create_index("ix_traces_agent_id", "traces", ["agent_id"])

    op.create_table(
        "trace_spans",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("trace_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("traces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("span_id", sa.String(64), nullable=False),
        sa.Column("parent_span_id", sa.String(64), nullable=True),
        sa.Column("operation_name", sa.String(80), nullable=False, server_default="unknown"),
        sa.Column("span_name", sa.String(255), nullable=False),
        sa.Column("attributes", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("events", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("status_code", sa.String(32), nullable=False, server_default="OK"),
        sa.Column("start_time_ns", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("end_time_ns", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.create_index("ix_trace_spans_trace_id", "trace_spans", ["trace_id"])


def downgrade() -> None:
    op.drop_table("trace_spans")
    op.drop_table("traces")
