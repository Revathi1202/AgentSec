"""Adaptive human-in-the-loop interaction and resume endpoints."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.audit import record_audit_event
from app.core.auth import require_roles
from app.database import get_db
from app.models.phase1 import PendingUserInput
from app.models.roadmap import PlatformUser
from app.schemas.phase1 import InteractionRespondRequest, PendingInputRead
from app.services.connector_service import apply_pending_user_response, validate_agent_connection

router = APIRouter(prefix="/interactions", tags=["interactions"])


@router.get("/{interaction_id}", response_model=PendingInputRead, dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_interaction(interaction_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> PendingUserInput:
    item = await db.get(PendingUserInput, interaction_id)
    if not item:
        raise HTTPException(status_code=404, detail="Pending user input not found")
    return item


@router.post("/{interaction_id}/respond")
async def respond_to_interaction(
    interaction_id: uuid.UUID,
    payload: InteractionRespondRequest,
    current_user: PlatformUser = Depends(require_roles("tester", "approver")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    pending = await db.get(PendingUserInput, interaction_id)
    if not pending:
        raise HTTPException(status_code=404, detail="Pending user input not found")
    if pending.prompt_type == "test_execution_approval" and current_user.role != "approver":
        raise HTTPException(status_code=403, detail="Only users with role 'approver' can approve high-risk execution.")

    updated = await apply_pending_user_response(
        db,
        pending=pending,
        mode=payload.mode,
        response_data=payload.response_data,
        chat_text=payload.chat_text,
        skip=payload.skip,
    )

    revalidation = None
    resumed_assessment = None
    if not payload.skip and pending.prompt_type in {"missing_auth", "unknown_request_format"}:
        status, info, next_pending = await validate_agent_connection(db, agent_id=pending.agent_id)
        revalidation = {
            "status": status,
            "message": info.get("message"),
            "next_pending_input": PendingInputRead.model_validate(next_pending).model_dump() if next_pending else None,
        }
    elif pending.workflow_run_id:
        from app.models.phase4 import Assessment, WorkflowRun
        from app.orchestrator.engine import resume_assessment_execution

        wf = await db.get(WorkflowRun, pending.workflow_run_id)
        if wf:
            assessment = await db.get(Assessment, wf.assessment_id)
            if assessment and (
                pending.prompt_type == "test_execution_approval"
                or assessment.status in {"waiting_approval", "paused", "queued"}
            ):
                decision = str(payload.response_data.get("approved") or "approve")
                skip_hr = payload.skip or decision == "skip_high_risk"
                resumed_assessment = await resume_assessment_execution(
                    db, assessment=assessment, workflow_run=wf, skip_high_risk=skip_hr
                )

    return {
        "interaction": PendingInputRead.model_validate(updated).model_dump(),
        "revalidation": revalidation,
        "resumed_assessment": resumed_assessment,
    }


@router.post("/{interaction_id}/upload", dependencies=[Depends(require_roles("tester", "approver"))])
async def upload_interaction_file(
    interaction_id: uuid.UUID,
    file: UploadFile = File(...),
    extra_json: str = Form(default="{}"),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    pending = await db.get(PendingUserInput, interaction_id)
    if not pending:
        raise HTTPException(status_code=404, detail="Pending user input not found")

    upload_dir = settings.artifacts_dir / "uploads" / str(pending.agent_id)
    upload_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(file.filename or "upload.txt").name
    dest_path = upload_dir / f"{interaction_id}_{safe_name}"
    content = await file.read()
    dest_path.write_bytes(content)

    try:
        parsed_extra = json.loads(extra_json)
    except ValueError:
        parsed_extra = {}

    updated = await apply_pending_user_response(
        db,
        pending=pending,
        mode="file_upload",
        response_data=parsed_extra,
        uploaded_path=str(dest_path),
    )
    resumed_assessment = None
    if pending.workflow_run_id:
        from app.models.phase4 import Assessment, WorkflowRun
        from app.orchestrator.engine import resume_assessment_execution

        wf = await db.get(WorkflowRun, pending.workflow_run_id)
        if wf:
            assessment = await db.get(Assessment, wf.assessment_id)
            if assessment and assessment.status in {"waiting_approval", "paused", "queued"}:
                resumed_assessment = await resume_assessment_execution(db, assessment=assessment, workflow_run=wf)
    return {
        "interaction": PendingInputRead.model_validate(updated).model_dump(),
        "uploaded_file": safe_name,
        "resumed_assessment": resumed_assessment,
    }
