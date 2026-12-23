"""Add ARQ job_id, incremental progress_json, and error_message to assessments.

Revision ID: 0007_assessment_job_progress
Revises: 0006_phase7_telemetry
Create Date: 2026-12-11
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0007_assessment_job_progress"
down_revision = "0006_phase7_telemetry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assessments", sa.Column("job_id", sa.String(120), nullable=True))
    op.add_column(
        "assessments",
        sa.Column("progress_json", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
    )
    op.add_column("assessments", sa.Column("error_message", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("assessments", "error_message")
    op.drop_column("assessments", "progress_json")
    op.drop_column("assessments", "job_id")
