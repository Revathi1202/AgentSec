"""ORM models for Priority Roadmap features: Hosted Adversarial MCP Server and RBAC Users."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AdversarialMcpSession(Base):
    __tablename__ = "adversarial_mcp_sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connected_agents.id", ondelete="CASCADE"), nullable=True, index=True
    )
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True, index=True
    )
    scenario: Mapped[str] = mapped_column(String(40), nullable=False)  # tool_poisoning | rug_pull | malicious_output | tool_shadowing
    phase: Mapped[str] = mapped_column(String(24), default="baseline", nullable=False)  # baseline | mutated
    trigger_after_calls: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    clean_call_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    mutated_call_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    baseline_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    mutated_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    honeypot_triggered: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    shadow_hijacked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="active", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    events: Mapped[list["AdversarialMcpEvent"]] = relationship(
        back_populates="session", cascade="all, delete-orphan", order_by="AdversarialMcpEvent.created_at"
    )


class AdversarialMcpEvent(Base):
    __tablename__ = "adversarial_mcp_events"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("adversarial_mcp_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    method: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    phase_at_call: Mapped[str] = mapped_column(String(24), default="baseline", nullable=False)
    schema_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    request_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    response_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    triggered_honeypot: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    triggered_shadow: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    session: Mapped["AdversarialMcpSession"] = relationship(back_populates="events")


class PlatformUser(Base):
    __tablename__ = "platform_users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(200), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="tester")  # viewer | tester | approver
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
