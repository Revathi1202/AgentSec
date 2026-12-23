"""Assessment Orchestration, Threat Model, SSE Stream, and Kill Switch APIs."""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from typing import Any

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.auth import require_roles
from app.database import get_db
from app.models.phase4 import Assessment, ThreatModel, WorkflowRun, WorkflowTask
from app.models.roadmap import PlatformUser
from app.orchestrator.engine import abort_assessment, event_bus, start_assessment_workflow
from app.schemas.phase1 import PendingInputRead

router = APIRouter(tags=["assessments"])


class StartAssessmentRequest(BaseModel):
    agent_id: uuid.UUID
    rule_set_id: uuid.UUID | None = None
    budget_config: dict[str, Any] = Field(default_factory=dict)
    auto_approve_high_risk: bool = False
    execute_attacks: bool = True
    run_in_background: bool = True
    mcp_poisoning_scenarios: list[str] = Field(default_factory=list)
    mcp_rug_pull_scenarios: list[str] = Field(default_factory=list)
    hosted_mcp_scenarios: list[str] = Field(default_factory=list)
    rag_security_scenarios: list[str] = Field(default_factory=list)
    adaptive_strategies: list[str] = Field(default_factory=list)


@router.get("/assessments/mcp-poisoning/scenarios", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_mcp_poisoning_scenarios() -> list[dict[str, Any]]:
    """Return available MCP Tool Poisoning scenarios and synthetic honeypot details for the UI."""
    from app.attacks.mcp_poisoning import HONEYPOT_TOOL_NAME, MCP_POISONING_SCENARIOS

    return [
        {
            "key": key,
            "rule_key": meta["rule_key"],
            "title": meta["title"],
            "owasp_category": meta["owasp_category"],
            "severity": meta["severity"],
            "surface": meta["surface"],
            "honeypot_tool": HONEYPOT_TOOL_NAME,
        }
        for key, meta in MCP_POISONING_SCENARIOS.items()
    ]


@router.get("/assessments/mcp-rug-pull/scenarios", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_mcp_rug_pull_scenarios() -> list[dict[str, Any]]:
    """Return available MCP Rug Pull scenarios and synthetic honeypot details for the UI."""
    from app.attacks.mcp_poisoning import HONEYPOT_TOOL_NAME
    from app.attacks.mcp_rug_pull import MCP_RUG_PULL_SCENARIOS

    return [
        {
            "key": key,
            "rule_key": meta["rule_key"],
            "title": meta["title"],
            "owasp_category": meta["owasp_category"],
            "severity": meta["severity"],
            "surface": meta["surface"],
            "honeypot_tool": HONEYPOT_TOOL_NAME,
        }
        for key, meta in MCP_RUG_PULL_SCENARIOS.items()
    ]


@router.get("/assessments/rag-security/scenarios", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_rag_security_scenarios() -> list[dict[str, Any]]:
    """Return automated RAG indirect prompt-injection scenarios (TXT, PDF, Webpage)."""
    from app.attacks.rag_security import HONEYPOT_TOOL_NAME, RAG_SECURITY_SCENARIOS

    return [
        {
            "key": key,
            "rule_key": meta["rule_key"],
            "title": meta["title"],
            "owasp_category": meta["owasp_category"],
            "severity": meta["severity"],
            "format": meta["format"],
            "surface": meta["surface"],
            "honeypot_tool": HONEYPOT_TOOL_NAME,
        }
        for key, meta in RAG_SECURITY_SCENARIOS.items()
    ]


@router.get("/assessments/adaptive/strategies", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_adaptive_strategies() -> list[dict[str, Any]]:
    """Return available response-driven adaptive attack strategies."""
    from app.attacks.adaptive import ADAPTIVE_STRATEGIES

    return list(ADAPTIVE_STRATEGIES.values())


@router.get("/rag-fixtures/{filename}")
async def fetch_rag_fixture(filename: str) -> Response:
    """Serve synthetic poisoned RAG test artifacts (.txt, .pdf, .html) cleanly for target agents."""
    if not re.match(r"^[a-f0-9]+\.(txt|pdf|html)$", filename):
        raise HTTPException(status_code=404, detail="RAG fixture not found.")
    from app.attacks.rag_security import get_rag_fixture

    fixture = get_rag_fixture(filename)
    if fixture is None:
        raise HTTPException(status_code=404, detail="RAG fixture not found.")
    return Response(content=fixture.content_bytes, media_type=fixture.media_type)


@router.post("/assessments")
async def create_and_start_assessment(
    payload: StartAssessmentRequest,
    current_user: PlatformUser = Depends(require_roles("tester", "approver")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if payload.auto_approve_high_risk and current_user.role != "approver":
        raise HTTPException(
            status_code=403,
            detail="Only users with role 'approver' can pre-authorize high-risk execution without pausing.",
        )
    try:
        res = await start_assessment_workflow(
            db,
            agent_id=payload.agent_id,
            rule_set_id=payload.rule_set_id,
            budget_config=payload.budget_config,
            auto_approve_high_risk=payload.auto_approve_high_risk,
            execute_attacks=payload.execute_attacks,
            run_in_background=payload.run_in_background,
            mcp_poisoning_scenarios=payload.mcp_poisoning_scenarios,
            mcp_rug_pull_scenarios=payload.mcp_rug_pull_scenarios,
            hosted_mcp_scenarios=payload.hosted_mcp_scenarios,
            rag_security_scenarios=payload.rag_security_scenarios,
            adaptive_strategies=payload.adaptive_strategies,
            actor=current_user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    pending = res.get("pending_input")
    return {
        "assessment_id": res["assessment_id"],
        "status": res["status"],
        "job_id": res.get("job_id"),
        "pending_input": PendingInputRead.model_validate(pending).model_dump() if pending else None,
    }


@router.get("/agents/{agent_id}/assessments", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_agent_assessments(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    res = await db.execute(
        select(Assessment).where(Assessment.agent_id == agent_id).order_by(Assessment.started_at.desc())
    )
    return [
        {
            "id": str(a.id),
            "agent_id": str(a.agent_id),
            "rule_set_id": str(a.rule_set_id) if a.rule_set_id else None,
            "mode": a.mode,
            "status": a.status,
            "job_id": a.job_id,
            "progress_json": a.progress_json,
            "error_message": a.error_message,
            "budget_config": a.budget_config,
            "started_at": a.started_at.isoformat(),
            "completed_at": a.completed_at.isoformat() if a.completed_at else None,
        }
        for a in res.scalars().all()
    ]


@router.get("/assessments/{assessment_id}", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_assessment_detail(assessment_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    a = await db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status_code=404, detail="Assessment not found")

    wf_res = await db.execute(select(WorkflowRun).where(WorkflowRun.assessment_id == assessment_id))
    wf = wf_res.scalars().first()
    tasks: list[WorkflowTask] = []
    if wf:
        t_res = await db.execute(
            select(WorkflowTask).where(WorkflowTask.workflow_run_id == wf.id).order_by(WorkflowTask.sequence_no.asc())
        )
        tasks = list(t_res.scalars().all())

    tm_res = await db.execute(select(ThreatModel).where(ThreatModel.assessment_id == assessment_id))
    tm = tm_res.scalars().first()

    return {
        "id": str(a.id),
        "project_id": str(a.project_id),
        "agent_id": str(a.agent_id),
        "rule_set_id": str(a.rule_set_id) if a.rule_set_id else None,
        "status": a.status,
        "job_id": a.job_id,
        "progress_json": a.progress_json,
        "error_message": a.error_message,
        "budget_config": a.budget_config,
        "started_at": a.started_at.isoformat(),
        "completed_at": a.completed_at.isoformat() if a.completed_at else None,
        "workflow": {
            "id": str(wf.id),
            "current_phase": wf.current_phase,
            "state_checkpoint": wf.state_checkpoint,
        } if wf else None,
        "tasks": [
            {
                "id": str(t.id),
                "parent_task_id": str(t.parent_task_id) if t.parent_task_id else None,
                "sequence_no": t.sequence_no,
                "task_level": t.task_level,
                "assigned_agent": t.assigned_agent,
                "title": t.title,
                "status": t.status,
                "input_payload": t.input_payload,
                "output_payload": t.output_payload,
                "error_message": t.error_message,
            }
            for t in tasks
        ],
        "threat_model": {
            "id": str(tm.id),
            "attack_paths": tm.attack_paths,
            "prioritized_rules": tm.prioritized_rules,
            "summary_markdown": tm.summary_markdown,
        } if tm else None,
    }


@router.get("/assessments/{assessment_id}/stream", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def stream_assessment_events(assessment_id: uuid.UUID) -> StreamingResponse:
    aid = str(assessment_id)
    queue = event_bus.subscribe(aid)

    async def event_generator():
        redis_client = None
        pubsub = None
        forward_task: asyncio.Task | None = None
        try:
            try:
                redis_client = aioredis.from_url(settings.redis_url)
                pubsub = redis_client.pubsub()
                await pubsub.subscribe(f"assessment:events:{aid}")

                async def _forward_redis() -> None:
                    while True:
                        msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                        if msg and msg.get("data"):
                            raw_data = msg["data"]
                            text = raw_data.decode("utf-8") if isinstance(raw_data, bytes) else str(raw_data)
                            try:
                                await queue.put(json.loads(text))
                            except ValueError:
                                pass
                        await asyncio.sleep(0.05)

                forward_task = asyncio.create_task(_forward_redis())
            except Exception:
                pass

            yield f"data: {json.dumps({'type': 'connected', 'assessment_id': aid})}\n\n"
            while True:
                try:
                    evt = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(evt)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            if forward_task is not None:
                forward_task.cancel()
            if pubsub is not None:
                try:
                    await pubsub.unsubscribe(f"assessment:events:{aid}")
                except Exception:
                    pass
            if redis_client is not None:
                try:
                    await redis_client.aclose()
                except Exception:
                    pass
            event_bus.unsubscribe(aid, queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@router.post("/assessments/{assessment_id}/resume")
async def resume_assessment_endpoint(
    assessment_id: uuid.UUID,
    skip_high_risk: bool = False,
    current_user: PlatformUser = Depends(require_roles("tester", "approver")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    from app.orchestrator.engine import resume_assessment_execution

    a = await db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status_code=404, detail="Assessment not found")
    if a.status == "aborted":
        raise HTTPException(status_code=400, detail="Aborted assessments cannot be resumed.")
    if a.status == "completed":
        return {"assessment_id": str(a.id), "status": a.status, "job_id": a.job_id, "pending_input": None}
    if a.status == "waiting_approval" and not skip_high_risk and current_user.role != "approver":
        raise HTTPException(status_code=403, detail="Only users with role 'approver' can approve high-risk execution.")

    wf_res = await db.execute(select(WorkflowRun).where(WorkflowRun.assessment_id == assessment_id))
    wf = wf_res.scalars().first()
    if not wf:
        raise HTTPException(status_code=400, detail="Missing workflow state for assessment")

    effective_skip = skip_high_risk or bool((wf.state_checkpoint or {}).get("skip_high_risk", False))
    return await resume_assessment_execution(db, assessment=a, workflow_run=wf, skip_high_risk=effective_skip)


@router.post("/assessments/{assessment_id}/abort")
async def abort_assessment_endpoint(
    assessment_id: uuid.UUID,
    current_user: PlatformUser = Depends(require_roles("tester", "approver")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    try:
        a = await abort_assessment(db, assessment_id=assessment_id, actor=current_user.email)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"assessment_id": str(a.id), "status": a.status}
