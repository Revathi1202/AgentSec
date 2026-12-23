"""Append-only audit logging service."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.phase1 import AuditLog


async def record_audit_event(
    db: AsyncSession,
    *,
    project_id: uuid.UUID | None,
    action_type: str,
    actor: str = "system",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        project_id=project_id,
        actor=actor,
        action_type=action_type,
        details_json=details or {},
    )
    db.add(entry)
    await db.flush()
    return entry
