"""Phase 7 SQLAlchemy ORM models for OpenTelemetry Traces and Spans."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import BigInteger, DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Trace(Base):
    __tablename__ = "traces"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    otel_trace_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connected_agents.id", ondelete="CASCADE"), nullable=True, index=True
    )
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True
    )
    service_name: Mapped[str] = mapped_column(String(200), default="unknown-service", nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    spans: Mapped[list["TraceSpan"]] = relationship(back_populates="trace", cascade="all, delete-orphan")


class TraceSpan(Base):
    __tablename__ = "trace_spans"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    trace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("traces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    span_id: Mapped[str] = mapped_column(String(64), nullable=False)
    parent_span_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    operation_name: Mapped[str] = mapped_column(String(80), default="unknown", nullable=False)
    span_name: Mapped[str] = mapped_column(String(255), nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    events: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    status_code: Mapped[str] = mapped_column(String(32), default="OK", nullable=False)
    start_time_ns: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    end_time_ns: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)

    trace: Mapped["Trace"] = relationship(back_populates="spans")
