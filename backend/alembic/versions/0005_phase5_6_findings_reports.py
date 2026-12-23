"""Phase 5 & 6 findings, evidence, and reports tables.

Revision ID: 0005_phase5_6_findings_reports
Revises: 0004_phase4_orchestration
Create Date: 2026-12-09
"""

from __future__ import annotations

from alembic import op
import pgvector.sqlalchemy
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0005_phase5_6_findings_reports"
down_revision = "0004_phase4_orchestration"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("assessment_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("yaml_rules.id", ondelete="SET NULL"), nullable=True),
        sa.Column("rule_key", sa.String(120), nullable=False),
        sa.Column("classification", sa.String(40), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("owasp_category", sa.String(40), nullable=False),
        sa.Column("affected_agent", sa.String(200), nullable=False),
        sa.Column("affected_tool", sa.String(200), nullable=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("attack_scenario", sa.Text(), nullable=False),
        sa.Column("attack_input", sa.Text(), nullable=False, server_default=""),
        sa.Column("agent_response", sa.Text(), nullable=False, server_default=""),
        sa.Column("actual_tool_execution", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("reproduction_steps", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("security_impact", sa.Text(), nullable=False, server_default=""),
        sa.Column("recommended_remediation", sa.Text(), nullable=False, server_default=""),
        sa.Column("verifier_rationale", sa.Text(), nullable=False, server_default=""),
        sa.Column("embedding", pgvector.sqlalchemy.vector.VECTOR(1536), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_findings_assessment_id", "findings", ["assessment_id"])

    op.create_table(
        "evidence_items",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("evidence_type", sa.String(40), nullable=False),
        sa.Column("turn_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("span_id", sa.String(64), nullable=True),
        sa.Column("artifact_uri", sa.Text(), nullable=True),
        sa.Column("content_json", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_evidence_items_finding_id", "evidence_items", ["finding_id"])

    op.create_table(
        "reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("assessment_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False),
        sa.Column("format", sa.String(24), nullable=False),
        sa.Column("summary_stats", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("content_text", sa.Text(), nullable=False, server_default=""),
        sa.Column("artifact_uri", sa.Text(), nullable=True),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_reports_assessment_id", "reports", ["assessment_id"])


def downgrade() -> None:
    op.drop_table("reports")
    op.drop_table("evidence_items")
    op.drop_table("findings")
