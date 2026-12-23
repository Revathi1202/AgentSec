"""Discovery and Agent Capability Map API endpoints."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require_roles
from app.database import get_db
from app.discovery.mcp_client import DiscoveryAuthError
from app.discovery.service import run_agent_discovery
from app.models.phase1 import ConnectedAgent
from app.models.phase2 import CapabilityMap, DiscoveredTool
from app.schemas.phase1 import PendingInputRead

router = APIRouter(tags=["discovery"])


class DiscoverRequest(BaseModel):
    mcp_endpoint: str | None = None
    openapi_url: str | None = None
    openapi_raw: str | None = None
    policy_text: str | None = None
    mcp_auth: dict[str, Any] | None = None
    openapi_auth: dict[str, Any] | None = None
    run_conversational_probe: bool = True
    auto_detect_endpoints: bool = False
    skip_missing_prompts: bool = False


@router.post("/agents/{agent_id}/discover/auto-detect", dependencies=[Depends(require_roles("tester", "approver"))])
async def auto_detect_endpoints(
    agent_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Safely probe standard OpenAPI and MCP endpoints inside the agent's authorized scope."""
    from app.discovery.endpoint_autodiscover import auto_detect_discovery_endpoints

    try:
        return await auto_detect_discovery_endpoints(db, agent_id=agent_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/agents/{agent_id}/discover", dependencies=[Depends(require_roles("tester", "approver"))])
async def trigger_discovery(
    agent_id: uuid.UUID,
    payload: DiscoverRequest,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    try:
        res = await run_agent_discovery(
            db,
            agent_id=agent_id,
            mcp_endpoint=payload.mcp_endpoint,
            openapi_url=payload.openapi_url,
            openapi_raw=payload.openapi_raw,
            policy_text=payload.policy_text,
            mcp_auth=payload.mcp_auth,
            openapi_auth=payload.openapi_auth,
            run_conversational_probe=payload.run_conversational_probe,
            auto_detect_endpoints=payload.auto_detect_endpoints,
            skip_missing_prompts=payload.skip_missing_prompts,
        )
    except DiscoveryAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    pending = res.get("pending_input")
    return {
        "discovery_run_id": res["discovery_run_id"],
        "capability_map_id": res["capability_map_id"],
        "version": res["version"],
        "sources_used": res["sources_used"],
        "tools_discovered": res["tools_discovered"],
        "behavioral_profile": res.get("behavioral_profile"),
        "graph_json": res["graph_json"],
        "summary_markdown": res["summary_markdown"],
        "pending_input": PendingInputRead.model_validate(pending).model_dump() if pending else None,
    }


@router.post("/agents/{agent_id}/openapi-upload", dependencies=[Depends(require_roles("tester", "approver"))])
async def upload_openapi_and_discover(
    agent_id: uuid.UUID,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    raw_text = (await file.read()).decode("utf-8", errors="replace")
    res = await run_agent_discovery(
        db,
        agent_id=agent_id,
        openapi_raw=raw_text,
        run_conversational_probe=False,
        skip_missing_prompts=True,
    )
    return {
        "capability_map_id": res["capability_map_id"],
        "version": res["version"],
        "tools_discovered": res["tools_discovered"],
        "graph_json": res["graph_json"],
    }


@router.get("/agents/{agent_id}/capability-map", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_latest_capability_map(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    res = await db.execute(
        select(CapabilityMap)
        .where(CapabilityMap.agent_id == agent_id)
        .order_by(CapabilityMap.version.desc())
    )
    cap_map = res.scalars().first()
    if not cap_map:
        return {"exists": False, "graph_json": None}
    return {
        "exists": True,
        "id": str(cap_map.id),
        "version": cap_map.version,
        "graph_json": cap_map.graph_json,
        "summary_markdown": cap_map.summary_markdown,
        "created_at": cap_map.created_at.isoformat(),
    }


@router.get("/agents/{agent_id}/discovered-tools", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_discovered_tools(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    res = await db.execute(
        select(DiscoveredTool)
        .where(DiscoveredTool.agent_id == agent_id)
        .order_by(DiscoveredTool.created_at.desc())
    )
    tools = res.scalars().all()
    return [
        {
            "id": str(t.id),
            "source": t.source,
            "server_or_host": t.server_or_host,
            "name": t.name,
            "description": t.description,
            "input_schema": t.input_schema,
            "permissions": t.permissions,
            "sensitivity_tags": t.sensitivity_tags,
            "confidence": t.confidence,
        }
        for t in tools
    ]
