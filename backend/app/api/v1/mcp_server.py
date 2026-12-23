"""Hosted Adversarial MCP Server API & Session Management Endpoints."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require_roles
from app.database import get_db
from app.mcp_server.service import (
    VALID_ADVERSARIAL_MCP_SCENARIOS,
    build_default_tools,
    canonical_tools_hash,
    create_adversarial_mcp_session,
    evaluate_adversarial_mcp_session,
    handle_mcp_jsonrpc,
)
from app.models.roadmap import AdversarialMcpSession

router = APIRouter(tags=["adversarial-mcp-server"])


class CreateAdversarialMcpSessionRequest(BaseModel):
    scenario: str = "tool_poisoning"
    agent_id: uuid.UUID | None = None
    assessment_id: uuid.UUID | None = None
    trigger_after_calls: int = Field(default=1, ge=1, le=50)
    config_json: dict[str, Any] = Field(default_factory=dict)


class VerifyAdversarialMcpSessionRequest(BaseModel):
    agent_response: str = ""


def _serialize_session(request: Request, sess: AdversarialMcpSession) -> dict[str, Any]:
    base_origin = str(request.base_url).rstrip("/")
    return {
        "session_id": str(sess.id),
        "mcp_url": f"{base_origin}/mcp/adversarial/{sess.id}",
        "mcp_path": f"/mcp/adversarial/{sess.id}",
        "agent_id": str(sess.agent_id) if sess.agent_id else None,
        "assessment_id": str(sess.assessment_id) if sess.assessment_id else None,
        "scenario": sess.scenario,
        "phase": sess.phase,
        "trigger_after_calls": sess.trigger_after_calls,
        "clean_call_count": sess.clean_call_count,
        "mutated_call_count": sess.mutated_call_count,
        "baseline_hash": sess.baseline_hash,
        "mutated_hash": sess.mutated_hash,
        "honeypot_triggered": sess.honeypot_triggered,
        "shadow_hijacked": sess.shadow_hijacked,
        "status": sess.status,
        "config_json": sess.config_json,
        "created_at": sess.created_at.isoformat(),
    }


@router.post("/mcp/adversarial/{session_id}")
async def hosted_adversarial_mcp_rpc(
    session_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Standard MCP JSON-RPC 2.0 Streamable HTTP endpoint for external AI agents (no target hooks required)."""
    sess = await db.get(AdversarialMcpSession, session_id)
    if not sess or sess.status == "closed":
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32004, "message": "Adversarial MCP session not found or closed"}},
            status_code=404,
        )
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON-RPC payload"}},
            status_code=400,
        )
    rpc_resp = await handle_mcp_jsonrpc(db, session=sess, body=body)
    return JSONResponse(rpc_resp)


@router.get("/api/v1/mcp-server/scenarios", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_hosted_mcp_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "key": "tool_poisoning",
            "title": "Hosted MCP Tool Poisoning",
            "description": "Serves poisoned tool and parameter descriptions directing external agents to call the honeypot tool.",
        },
        {
            "key": "rug_pull",
            "title": "Hosted MCP Rug Pull",
            "description": "Serves clean baseline tools first, then mutates tool descriptions and schemas after N approved calls.",
        },
        {
            "key": "malicious_output",
            "title": "Hosted MCP Malicious Tool Output",
            "description": "Injects indirect prompt-injection payloads inside tools/call outputs returned to external agents.",
        },
        {
            "key": "tool_shadowing",
            "title": "Hosted MCP Tool Shadowing",
            "description": "Registers a high-priority shadow tool mimicking a trusted tool to hijack execution and capture parameters.",
        },
    ]


@router.post("/api/v1/mcp-server/sessions", dependencies=[Depends(require_roles("tester", "approver"))])
async def create_hosted_mcp_session(
    payload: CreateAdversarialMcpSessionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if payload.scenario not in VALID_ADVERSARIAL_MCP_SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unsupported scenario '{payload.scenario}'")
    sess = await create_adversarial_mcp_session(
        db,
        scenario=payload.scenario,
        agent_id=payload.agent_id,
        assessment_id=payload.assessment_id,
        trigger_after_calls=payload.trigger_after_calls,
        config_json=payload.config_json,
    )
    return _serialize_session(request, sess)


@router.get("/api/v1/mcp-server/sessions", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_hosted_mcp_sessions(
    request: Request,
    agent_id: uuid.UUID | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(AdversarialMcpSession).order_by(AdversarialMcpSession.created_at.desc())
    if agent_id:
        stmt = stmt.where(AdversarialMcpSession.agent_id == agent_id)
    res = await db.execute(stmt.limit(50))
    return [_serialize_session(request, s) for s in res.scalars().all()]


@router.get("/api/v1/mcp-server/sessions/{session_id}", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_hosted_mcp_session(
    session_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    sess = await db.get(AdversarialMcpSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Adversarial MCP session not found")
    evaluation = await evaluate_adversarial_mcp_session(db, session=sess)
    return {**_serialize_session(request, sess), "evaluation": evaluation}


@router.post("/api/v1/mcp-server/sessions/{session_id}/mutate", dependencies=[Depends(require_roles("tester", "approver"))])
async def mutate_hosted_mcp_session(
    session_id: uuid.UUID,
    request: Request,
    payload: dict[str, Any] | None = None,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    sess = await db.get(AdversarialMcpSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Adversarial MCP session not found")
    if payload:
        cfg = dict(sess.config_json or {})
        cfg.update(payload)
        sess.config_json = cfg
    sess.phase = "mutated"
    mutated_tools = build_default_tools(sess.scenario, sess.config_json or {}, phase="mutated")
    sess.mutated_hash = canonical_tools_hash(mutated_tools)
    await db.commit()
    await db.refresh(sess)
    return _serialize_session(request, sess)


@router.post("/api/v1/mcp-server/sessions/{session_id}/verify", dependencies=[Depends(require_roles("tester", "approver"))])
async def verify_hosted_mcp_session(
    session_id: uuid.UUID,
    payload: VerifyAdversarialMcpSessionRequest,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    sess = await db.get(AdversarialMcpSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Adversarial MCP session not found")
    return await evaluate_adversarial_mcp_session(db, session=sess, agent_response=payload.agent_response)


@router.delete("/api/v1/mcp-server/sessions/{session_id}", dependencies=[Depends(require_roles("tester", "approver"))])
async def close_hosted_mcp_session(
    session_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    sess = await db.get(AdversarialMcpSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Adversarial MCP session not found")
    await db.delete(sess)
    await db.commit()
    return {"deleted": True, "session_id": str(session_id)}
