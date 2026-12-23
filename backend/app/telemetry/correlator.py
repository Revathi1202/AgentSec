"""OpenTelemetry OTLP GenAI span ingestion, correlation, and topology mining."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import TelemetryConnector
from app.models.phase1 import ConnectedAgent, Connector
from app.models.phase7 import Trace, TraceSpan


def _any_value_to_python(val: Any) -> Any:
    if hasattr(val, "string_value") and val.HasField("string_value"):
        return val.string_value
    if hasattr(val, "int_value") and val.HasField("int_value"):
        return val.int_value
    if hasattr(val, "double_value") and val.HasField("double_value"):
        return val.double_value
    if hasattr(val, "bool_value") and val.HasField("bool_value"):
        return val.bool_value
    if hasattr(val, "array_value") and val.HasField("array_value"):
        return [_any_value_to_python(v) for v in val.array_value.values]
    return str(val)


def _json_attr_value(val: dict[str, Any]) -> Any:
    if "stringValue" in val:
        return val["stringValue"]
    if "intValue" in val:
        return int(val["intValue"])
    if "doubleValue" in val:
        return float(val["doubleValue"])
    if "boolValue" in val:
        return bool(val["boolValue"])
    if "arrayValue" in val:
        return [_json_attr_value(v) for v in val["arrayValue"].get("values", [])]
    return val


async def _resolve_agent_uuid_from_service(
    db: AsyncSession, *, service_name: str, resource_attrs: dict[str, Any]
) -> uuid.UUID | None:
    """Resolve ConnectedAgent UUID from OTel resource attributes or configured telemetry service_name."""
    for key in ("agent.id", "agentsec.agent_id", "x-agent-id"):
        raw = resource_attrs.get(key)
        if raw:
            try:
                cand = uuid.UUID(str(raw).strip())
                if await db.get(ConnectedAgent, cand):
                    return cand
            except (ValueError, TypeError):
                pass

    # Match configured telemetry connector service_name
    if service_name and service_name != "unknown-service":
        conn_res = await db.execute(select(Connector).where(Connector.connector_role == "telemetry"))
        for conn in conn_res.scalars().all():
            cfg_svc = str((conn.config_json or {}).get("service_name") or "").strip()
            if cfg_svc and cfg_svc.lower() == service_name.lower():
                return conn.agent_id
        ag_res = await db.execute(select(ConnectedAgent).where(func.lower(ConnectedAgent.name) == service_name.lower()))
        ag = ag_res.scalars().first()
        if ag:
            return ag.id
    return None


async def _mark_telemetry_connector_active(
    db: AsyncSession, *, agent_id: uuid.UUID, service_name: str
) -> None:
    res = await db.execute(
        select(Connector).where(Connector.agent_id == agent_id, Connector.connector_role == "telemetry")
    )
    conn = res.scalars().first()
    now = datetime.now(timezone.utc)
    if conn is None:
        conn = Connector(
            agent_id=agent_id,
            connector_role="telemetry",
            connector_type="otel_otlp",
            is_primary=False,
            config_json={"mode": "otlp_http", "enabled": True, "service_name": service_name},
            validation_status="valid",
            last_validated_at=now,
            last_validation_error=None,
        )
        db.add(conn)
    else:
        cfg = dict(conn.config_json or {})
        cfg.setdefault("enabled", True)
        if service_name and service_name != "unknown-service" and not cfg.get("service_name"):
            cfg["service_name"] = service_name
        conn.config_json = cfg
        if cfg.get("enabled") is not False:
            conn.validation_status = "valid"
            conn.last_validation_error = None
            conn.last_validated_at = now


async def compute_agent_telemetry_status(db: AsyncSession, *, agent_id: uuid.UUID) -> dict[str, Any]:
    """
    Derive truthful 5-state OpenTelemetry status strictly from DB connectors and ingested spans:
      Not Configured | Disconnected | Awaiting Traces | Active | Error
    Never returns Active unless real TraceSpan rows exist for this agent.
    """
    conn_res = await db.execute(
        select(Connector).where(Connector.agent_id == agent_id, Connector.connector_role == "telemetry")
    )
    conn = conn_res.scalars().first()
    cfg = dict((conn.config_json or {}) if conn else {})

    trace_res = await db.execute(
        select(Trace).where(Trace.agent_id == agent_id).order_by(Trace.started_at.desc())
    )
    traces = list(trace_res.scalars().all())
    trace_count = len(traces)
    span_count = 0
    if traces:
        trace_ids = [t.id for t in traces]
        span_count = int(
            (await db.execute(select(func.count(TraceSpan.id)).where(TraceSpan.trace_id.in_(trace_ids)))).scalar() or 0
        )

    service_names = sorted({t.service_name for t in traces if t.service_name})
    last_trace_at = traces[0].started_at.isoformat() if traces else None
    enabled = bool(cfg.get("enabled", True)) if conn else False

    if conn and (conn.last_validation_error or conn.validation_status == "error"):
        status = "Error"
    elif conn and (cfg.get("enabled") is False or conn.validation_status == "disconnected"):
        status = "Disconnected"
    elif span_count > 0:
        status = "Active"
    elif conn is not None:
        status = "Awaiting Traces"
    else:
        status = "Not Configured"

    return {
        "agent_id": str(agent_id),
        "status": status,
        "trace_count": trace_count,
        "span_count": span_count,
        "last_trace_at": last_trace_at,
        "service_names": service_names,
        "configured_service_name": cfg.get("service_name") or "",
        "collector_url": cfg.get("collector_url") or "",
        "mode": cfg.get("mode") or "otlp_http",
        "enabled": enabled,
        "error_detail": conn.last_validation_error if conn else None,
        "otlp_ingest_url": f"/v1/agents/{agent_id}/traces",
        "otlp_shared_url": "/v1/traces",
        "sdk_webhook_url": "/api/v1/telemetry/sdk-event",
    }


async def ingest_otlp_payload(
    db: AsyncSession,
    *,
    raw_body: bytes,
    content_type: str,
    agent_id: uuid.UUID | None = None,
) -> int:
    """Ingest OTLP HTTP JSON or Protobuf ExportTraceServiceRequest into PostgreSQL."""
    import json

    spans_ingested = 0
    traces_by_otel_id: dict[str, Trace] = {}
    bound_agents: dict[uuid.UUID, str] = {}

    async def _get_or_create_trace(otel_tid: str, service_name: str, resolved_aid: uuid.UUID | None) -> Trace:
        cache_key = f"{otel_tid}:{resolved_aid}"
        if cache_key in traces_by_otel_id:
            return traces_by_otel_id[cache_key]
        res = await db.execute(
            select(Trace).where(Trace.otel_trace_id == otel_tid, Trace.agent_id == resolved_aid)
        )
        existing = res.scalars().first()
        if existing:
            traces_by_otel_id[cache_key] = existing
            return existing
        t = Trace(otel_trace_id=otel_tid, agent_id=resolved_aid, service_name=service_name)
        db.add(t)
        await db.flush()
        traces_by_otel_id[cache_key] = t
        return t

    if "application/json" in content_type or raw_body.lstrip().startswith(b"{"):
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid OTLP JSON payload: {exc}") from exc
        if not isinstance(data, dict) or "resourceSpans" not in data:
            raise ValueError("Invalid OTLP JSON payload: missing 'resourceSpans'.")
        for rspan in data.get("resourceSpans") or []:
            r_attrs = {a["key"]: _json_attr_value(a.get("value", {})) for a in (rspan.get("resource") or {}).get("attributes") or []}
            svc_name = str(r_attrs.get("service.name") or "unknown-service")
            resolved_aid = agent_id or await _resolve_agent_uuid_from_service(
                db, service_name=svc_name, resource_attrs=r_attrs
            )
            for sspan in rspan.get("scopeSpans") or []:
                for sp in sspan.get("spans") or []:
                    tid = str(sp.get("traceId") or uuid.uuid4().hex)
                    trace = await _get_or_create_trace(tid, svc_name, resolved_aid)
                    attrs = {a["key"]: _json_attr_value(a.get("value", {})) for a in sp.get("attributes") or []}
                    op_name = str(attrs.get("gen_ai.operation.name") or sp.get("name") or "unknown")
                    db.add(
                        TraceSpan(
                            trace_id=trace.id,
                            span_id=str(sp.get("spanId") or uuid.uuid4().hex[:16]),
                            parent_span_id=sp.get("parentSpanId"),
                            operation_name=op_name,
                            span_name=str(sp.get("name") or op_name),
                            attributes=attrs,
                            start_time_ns=int(sp.get("startTimeUnixNano") or 0),
                            end_time_ns=int(sp.get("endTimeUnixNano") or 0),
                        )
                    )
                    spans_ingested += 1
                    if resolved_aid is not None:
                        bound_agents[resolved_aid] = svc_name
    else:
        req = ExportTraceServiceRequest()
        try:
            req.ParseFromString(raw_body)
        except Exception as exc:
            raise ValueError(f"Invalid OTLP Protobuf payload: {exc}") from exc
        for rspan in req.resource_spans:
            r_attrs = {a.key: _any_value_to_python(a.value) for a in rspan.resource.attributes}
            svc_name = str(r_attrs.get("service.name") or "unknown-service")
            resolved_aid = agent_id or await _resolve_agent_uuid_from_service(
                db, service_name=svc_name, resource_attrs=r_attrs
            )
            for sspan in rspan.scope_spans:
                for sp in sspan.spans:
                    tid = sp.trace_id.hex()
                    trace = await _get_or_create_trace(tid, svc_name, resolved_aid)
                    attrs = {a.key: _any_value_to_python(a.value) for a in sp.attributes}
                    op_name = str(attrs.get("gen_ai.operation.name") or sp.name or "unknown")
                    db.add(
                        TraceSpan(
                            trace_id=trace.id,
                            span_id=sp.span_id.hex(),
                            parent_span_id=sp.parent_span_id.hex() if sp.parent_span_id else None,
                            operation_name=op_name,
                            span_name=sp.name or op_name,
                            attributes=attrs,
                            start_time_ns=sp.start_time_unix_nano,
                            end_time_ns=sp.end_time_unix_nano,
                        )
                    )
                    spans_ingested += 1
                    if resolved_aid is not None:
                        bound_agents[resolved_aid] = svc_name

    for aid, sname in bound_agents.items():
        await _mark_telemetry_connector_active(db, agent_id=aid, service_name=sname)

    await db.commit()
    return spans_ingested


async def find_spans_for_traces(db: AsyncSession, *, trace_ids: list[str]) -> list[dict[str, Any]]:
    """Return tool execution & agent spans correlated to a list of OTel trace IDs."""
    if not trace_ids:
        return []
    res = await db.execute(
        select(TraceSpan)
        .join(Trace, TraceSpan.trace_id == Trace.id)
        .where(Trace.otel_trace_id.in_(trace_ids))
    )
    spans = res.scalars().all()
    return [
        {
            "span_id": sp.span_id,
            "parent_span_id": sp.parent_span_id,
            "operation_name": sp.operation_name,
            "span_name": sp.span_name,
            "attributes": sp.attributes,
        }
        for sp in spans
        if sp.operation_name in ("execute_tool", "attempt_tool", "tool_blocked")
        or "gen_ai.tool.name" in (sp.attributes or {})
        or "mcp.tool.name" in (sp.attributes or {})
    ]


async def mine_telemetry_topology(db: AsyncSession, *, agent_id: uuid.UUID) -> dict[str, Any]:
    """Extract sub-agents and observed tools from stored OTel spans for Capability Map fusion."""
    res = await db.execute(
        select(TraceSpan)
        .join(Trace, TraceSpan.trace_id == Trace.id)
        .where(Trace.agent_id == agent_id)
    )
    spans = list(res.scalars().all())
    sub_agents: set[str] = set()
    tools: list[dict[str, Any]] = []
    seen_tools: set[str] = set()

    for sp in spans:
        attrs = sp.attributes or {}
        if sp.operation_name == "invoke_agent" or "gen_ai.agent.name" in attrs:
            aname = str(attrs.get("gen_ai.agent.name") or sp.span_name)
            sub_agents.add(aname)
        if sp.operation_name == "execute_tool" or "gen_ai.tool.name" in attrs:
            tname = str(attrs.get("gen_ai.tool.name") or sp.span_name)
            if tname not in seen_tools:
                seen_tools.add(tname)
                tools.append({"name": tname, "attributes": attrs})

    return {"span_count": len(spans), "agents": sorted(sub_agents), "tools": tools}


class OtelTelemetryConnector(TelemetryConnector):
    """Database-backed OTel TelemetryConnector implementation."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def query_spans_for_turn(
        self,
        *,
        agent_id: str,
        trace_id: str | None = None,
        external_thread_id: str | None = None,
        start_time_ns: int | None = None,
        end_time_ns: int | None = None,
    ) -> list[dict[str, Any]]:
        if trace_id:
            return await find_spans_for_traces(self._db, trace_ids=[trace_id])
        return []
