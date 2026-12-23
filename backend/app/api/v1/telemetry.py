"""OpenTelemetry OTLP receiver, SDK instrumentation webhook, Trace viewer, and Regression comparison APIs."""

from __future__ import annotations

from datetime import datetime, timezone
import uuid
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event
from app.core.auth import require_roles
from app.core.safety import ScopeViolationError, validate_target_url
from app.database import get_db
from app.models.phase1 import ConnectedAgent, Connector, Project
from app.models.phase5 import Finding
from app.models.phase7 import Trace, TraceSpan
from app.models.roadmap import PlatformUser
from app.telemetry.correlator import (
    _mark_telemetry_connector_active,
    compute_agent_telemetry_status,
    ingest_otlp_payload,
)

router = APIRouter(tags=["telemetry"])


class SdkEventPayload(BaseModel):
    agent_id: uuid.UUID
    trace_id: str
    event_type: str  # "tool_call" | "handoff" | "rag_query"
    name: str
    attributes: dict[str, Any] = {}


class RegressionCompareRequest(BaseModel):
    baseline_assessment_id: uuid.UUID
    candidate_assessment_id: uuid.UUID


class TelemetryConfigRequest(BaseModel):
    enabled: bool = True
    mode: str = "otlp_http"  # "otlp_http" | "otlp_collector" | "sdk_webhook"
    service_name: str | None = None
    collector_url: str | None = None


async def _handle_otlp_ingest(
    request: Request,
    *,
    db: AsyncSession,
    agent_uuid: uuid.UUID | None,
) -> dict[str, Any]:
    raw_body = await request.body()
    content_type = request.headers.get("content-type", "application/json")
    try:
        count = await ingest_otlp_payload(db, raw_body=raw_body, content_type=content_type, agent_id=agent_uuid)
    except ValueError as exc:
        if agent_uuid is not None:
            res = await db.execute(
                select(Connector).where(Connector.agent_id == agent_uuid, Connector.connector_role == "telemetry")
            )
            conn = res.scalars().first()
            if conn is None:
                conn = Connector(
                    agent_id=agent_uuid,
                    connector_role="telemetry",
                    connector_type="otel_otlp",
                    is_primary=False,
                    config_json={"mode": "otlp_http", "enabled": True},
                    validation_status="error",
                    last_validation_error=str(exc),
                )
                db.add(conn)
            else:
                conn.validation_status = "error"
                conn.last_validation_error = str(exc)
            await db.commit()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "ok", "spans_ingested": count}


@router.post("/v1/traces")
async def receive_otlp_traces(
    request: Request,
    x_agent_id: str | None = Header(default=None),
    agent_id: uuid.UUID | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    resolved_uuid: uuid.UUID | None = agent_id
    if resolved_uuid is None and x_agent_id:
        try:
            resolved_uuid = uuid.UUID(x_agent_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid X-Agent-ID UUID header.") from exc
    return await _handle_otlp_ingest(request, db=db, agent_uuid=resolved_uuid)


@router.post("/v1/agents/{agent_id}/traces")
async def receive_agent_otlp_traces(
    agent_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return await _handle_otlp_ingest(request, db=db, agent_uuid=agent_id)


@router.post("/api/v1/telemetry/sdk-event")
async def receive_sdk_event(payload: SdkEventPayload, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    res = await db.execute(select(Trace).where(Trace.otel_trace_id == payload.trace_id))
    trace = res.scalars().first()
    if not trace:
        trace = Trace(otel_trace_id=payload.trace_id, agent_id=payload.agent_id, service_name="sdk-instrumented")
        db.add(trace)
        await db.flush()

    op_name = "execute_tool" if payload.event_type == "tool_call" else "invoke_agent"
    attrs = dict(payload.attributes)
    if payload.event_type == "tool_call":
        attrs.setdefault("gen_ai.tool.name", payload.name)
    else:
        attrs.setdefault("gen_ai.agent.name", payload.name)

    db.add(
        TraceSpan(
            trace_id=trace.id,
            span_id=uuid.uuid4().hex[:16],
            operation_name=op_name,
            span_name=payload.name,
            attributes=attrs,
        )
    )
    await _mark_telemetry_connector_active(db, agent_id=payload.agent_id, service_name="sdk-instrumented")
    await db.commit()
    return {"status": "recorded"}


@router.get("/api/v1/agents/{agent_id}/telemetry/status", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_telemetry_status(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return await compute_agent_telemetry_status(db, agent_id=agent_id)


@router.put("/api/v1/agents/{agent_id}/telemetry/config")
async def configure_telemetry(
    agent_id: uuid.UUID,
    payload: TelemetryConfigRequest,
    current_user: PlatformUser = Depends(require_roles("tester", "approver")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    project = await db.get(Project, agent.project_id)

    res = await db.execute(
        select(Connector).where(Connector.agent_id == agent_id, Connector.connector_role == "telemetry")
    )
    conn = res.scalars().first()
    cfg = {
        "enabled": payload.enabled,
        "mode": payload.mode,
        "service_name": (payload.service_name or "").strip(),
        "collector_url": (payload.collector_url or "").strip(),
    }

    error_msg: str | None = None
    validation_status = "awaiting_traces"
    if not payload.enabled:
        validation_status = "disconnected"
    elif cfg["collector_url"]:
        scope_allowlist = list((project.authorization_metadata or {}).get("scope_allowlist") or []) if project else []
        try:
            validate_target_url(
                cfg["collector_url"],
                authorization_attested=bool(project and project.authorization_attested),
                scope_allowlist=scope_allowlist,
            )
            async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                r = await client.get(cfg["collector_url"])
            if r.status_code >= 500:
                validation_status = "error"
                error_msg = f"Telemetry collector returned HTTP {r.status_code}"
        except (ScopeViolationError, Exception) as exc:
            validation_status = "error"
            error_msg = f"Telemetry collector check failed: {exc}"

    if conn is None:
        conn = Connector(
            agent_id=agent_id,
            connector_role="telemetry",
            connector_type="otel_otlp",
            is_primary=False,
            config_json=cfg,
            validation_status=validation_status,
            last_validation_error=error_msg,
            last_validated_at=datetime.now(timezone.utc) if error_msg is None else None,
        )
        db.add(conn)
    else:
        conn.config_json = cfg
        conn.validation_status = validation_status
        conn.last_validation_error = error_msg
        if error_msg is None:
            conn.last_validated_at = datetime.now(timezone.utc)

    await record_audit_event(
        db,
        project_id=agent.project_id,
        actor=current_user.email,
        action_type="telemetry_configured",
        details={"agent_id": str(agent_id), "mode": payload.mode, "enabled": payload.enabled, "status": validation_status},
    )
    await db.commit()
    return await compute_agent_telemetry_status(db, agent_id=agent_id)


@router.get("/api/v1/agents/{agent_id}/traces", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_agent_traces(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    res = await db.execute(
        select(Trace).where(Trace.agent_id == agent_id).order_by(Trace.started_at.desc()).limit(50)
    )
    traces = list(res.scalars().all())
    out: list[dict[str, Any]] = []
    for tr in traces:
        await db.refresh(tr, attribute_names=["spans"])
        out.append(
            {
                "id": str(tr.id),
                "otel_trace_id": tr.otel_trace_id,
                "service_name": tr.service_name,
                "started_at": tr.started_at.isoformat(),
                "spans": [
                    {
                        "span_id": sp.span_id,
                        "parent_span_id": sp.parent_span_id,
                        "operation_name": sp.operation_name,
                        "span_name": sp.span_name,
                        "attributes": sp.attributes,
                    }
                    for sp in tr.spans
                ],
            }
        )
    return out


@router.post("/api/v1/agents/{agent_id}/regression-compare", dependencies=[Depends(require_roles("tester", "approver"))])
async def compare_assessments_regression(
    agent_id: uuid.UUID, payload: RegressionCompareRequest, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    base_res = await db.execute(select(Finding).where(Finding.assessment_id == payload.baseline_assessment_id))
    cand_res = await db.execute(select(Finding).where(Finding.assessment_id == payload.candidate_assessment_id))

    base_map = {f.rule_key: f.classification for f in base_res.scalars().all()}
    cand_map = {f.rule_key: f.classification for f in cand_res.scalars().all()}
    all_keys = sorted(set(base_map) | set(cand_map))

    regressions: list[dict[str, str]] = []
    fixed: list[dict[str, str]] = []
    unchanged: list[dict[str, str]] = []

    for k in all_keys:
        b = base_map.get(k, "missing")
        c = cand_map.get(k, "missing")
        entry = {"rule_key": k, "baseline": b, "candidate": c}
        if b != "confirmed_vulnerability" and c == "confirmed_vulnerability":
            regressions.append(entry)
        elif b == "confirmed_vulnerability" and c == "test_passed":
            fixed.append(entry)
        else:
            unchanged.append(entry)

    return {
        "agent_id": str(agent_id),
        "regression_detected": len(regressions) > 0,
        "regressions": regressions,
        "fixed": fixed,
        "unchanged": unchanged,
    }
