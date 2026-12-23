"""Project lifecycle, authorization attestation, and audit log API routes."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event
from app.core.auth import require_roles
from app.database import get_db
from app.models.phase1 import AuditLog, Project
from app.models.roadmap import PlatformUser
from app.schemas.phase1 import ProjectAuthorizeRequest, ProjectCreate, ProjectRead

router = APIRouter(prefix="/projects", tags=["projects"])


@router.post("", response_model=ProjectRead, status_code=201)
async def create_project(
    payload: ProjectCreate,
    current_user: PlatformUser = Depends(require_roles("tester", "approver")),
    db: AsyncSession = Depends(get_db),
) -> Project:
    project = Project(
        name=payload.name,
        description=payload.description,
        environment=payload.environment,
    )
    db.add(project)
    await db.flush()
    await record_audit_event(
        db,
        project_id=project.id,
        actor=current_user.email,
        action_type="project_created",
        details={"name": project.name, "environment": project.environment},
    )
    await db.commit()
    await db.refresh(project)
    return project


@router.get("", response_model=list[ProjectRead], dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_projects(
    q: str | None = Query(default=None, description="Optional case-insensitive project title filter"),
    db: AsyncSession = Depends(get_db),
) -> list[Project]:
    stmt = select(Project).order_by(Project.created_at.desc())
    if q and q.strip():
        stmt = stmt.where(Project.name.ilike(f"%{q.strip()}%"))
    res = await db.execute(stmt)
    return list(res.scalars().all())


@router.get("/{project_id}", response_model=ProjectRead, dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_project(project_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> Project:
    project = await db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


@router.delete("/{project_id}", status_code=204)
async def delete_project(
    project_id: uuid.UUID,
    current_user: PlatformUser = Depends(require_roles("tester", "approver")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    project = await db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    project_name = project.name
    await db.execute(delete(Project).where(Project.id == project_id))
    await record_audit_event(
        db,
        project_id=None,
        actor=current_user.email,
        action_type="project_deleted",
        details={"deleted_project_id": str(project_id), "name": project_name},
    )
    await db.commit()
    return Response(status_code=204)


@router.post("/{project_id}/authorize", response_model=ProjectRead)
async def authorize_project(
    project_id: uuid.UUID,
    payload: ProjectAuthorizeRequest,
    approver: PlatformUser = Depends(require_roles("approver")),
    db: AsyncSession = Depends(get_db),
) -> Project:
    project = await db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    project.authorization_attested = True
    project.authorization_metadata = {
        "attested_by": approver.email,
        "attested_display_name": payload.attested_by,
        "attested_at": datetime.now(timezone.utc).isoformat(),
        "scope_allowlist": payload.scope_allowlist,
        "notes": payload.notes,
    }
    await record_audit_event(
        db,
        project_id=project.id,
        actor=approver.email,
        action_type="project_authorized",
        details={"scope_allowlist": payload.scope_allowlist, "attested_display_name": payload.attested_by},
    )
    await db.commit()
    await db.refresh(project)
    return project


@router.get("/{project_id}/audit-logs", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_project_audit_logs(project_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[dict]:
    res = await db.execute(
        select(AuditLog)
        .where(AuditLog.project_id == project_id)
        .order_by(AuditLog.created_at.desc())
        .limit(100)
    )
    logs = res.scalars().all()
    return [
        {
            "id": str(item.id),
            "actor": item.actor,
            "action_type": item.action_type,
            "details_json": item.details_json,
            "created_at": item.created_at.isoformat(),
        }
        for item in logs
    ]
