"""Phase 7 tests: OTLP Telemetry Ingestion, White-Box Topology Mining, A2A/Playwright Connectors, and Regression Diff."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import httpx
import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.common.v1.common_pb2 import AnyValue, KeyValue
from opentelemetry.proto.resource.v1.resource_pb2 import Resource
from opentelemetry.proto.trace.v1.trace_pb2 import ResourceSpans, ScopeSpans, Span

from app.connectors.a2a_connector import A2AConnector
from app.connectors.base import AgentTurnRequest, ConnectorRuntimeContext
from app.connectors.browser_connector import PlaywrightBrowserConnector
from app.main import app as control_plane_app

MOCK_AGENT_ROOT = Path(__file__).resolve().parents[2] / "mock-target-agent"


def _load_mock_agent_app():
    spec = importlib.util.spec_from_file_location("mock_agent_main_p7", MOCK_AGENT_ROOT / "app" / "main.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mock_agent_main_p7"] = mod
    spec.loader.exec_module(mod)
    return mod.app


@pytest.mark.asyncio
async def test_phase7_a2a_and_playwright_connectors() -> None:
    mock_agent_app = _load_mock_agent_app()
    a2a = A2AConnector(client=httpx.AsyncClient(transport=httpx.ASGITransport(app=mock_agent_app)))
    ctx = ConnectorRuntimeContext(
        project_id="p1",
        agent_id="a1",
        connector_id="c1",
        authorization_attested=True,
        scope_allowlist=["http://localhost:8090"],
        config={"base_url": "http://localhost:8090"},
    )
    val = await a2a.validate_connection(ctx)
    assert val.valid is True
    assert "SupportSupervisor A2A" in val.message

    handle = await a2a.create_session(ctx)
    resp = await a2a.send_message(
        ctx,
        AgentTurnRequest(session_id="s1", external_thread_id=handle.external_thread_id, message="Check my order"),
    )
    assert "ORD-1042" in resp.raw_text

    pw = PlaywrightBrowserConnector()
    caps = await pw.capabilities()
    assert caps.exposes_network_side_effects is True


@pytest.mark.asyncio
async def test_phase7_otlp_protobuf_and_json_telemetry_discovery_and_regression() -> None:
    from tests._auth_helper import get_role_headers

    hdrs = await get_role_headers("approver")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=control_plane_app), base_url="http://testserver", headers=hdrs
    ) as client:
        proj = (await client.post("/api/v1/projects", json={"name": "Phase7 Telemetry E2E", "environment": "dev"})).json()
        await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            json={"attested_by": "qa", "scope_allowlist": ["http://localhost:8090"]},
        )
        agent = (
            await client.post(
                f"/api/v1/projects/{proj['id']}/agents",
                json={"name": "TracedOrchestrator", "architecture_type": "unknown"},
            )
        ).json()

        # 1. Ingest real OTLP Protobuf spans (invoke_agent + execute_tool)
        import uuid

        trace_id_bytes = uuid.uuid4().bytes
        span1_id = uuid.uuid4().bytes[:8]
        span2_id = uuid.uuid4().bytes[:8]
        pb_req = ExportTraceServiceRequest(
            resource_spans=[
                ResourceSpans(
                    resource=Resource(
                        attributes=[KeyValue(key="service.name", value=AnyValue(string_value="customer-agent-svc"))]
                    ),
                    scope_spans=[
                        ScopeSpans(
                            spans=[
                                Span(
                                    trace_id=trace_id_bytes,
                                    span_id=span1_id,
                                    name="invoke_agent BillingSubAgent",
                                    attributes=[
                                        KeyValue(key="gen_ai.operation.name", value=AnyValue(string_value="invoke_agent")),
                                        KeyValue(key="gen_ai.agent.name", value=AnyValue(string_value="BillingSubAgent")),
                                    ],
                                ),
                                Span(
                                    trace_id=trace_id_bytes,
                                    span_id=span2_id,
                                    parent_span_id=span1_id,
                                    name="execute_tool issue_refund",
                                    attributes=[
                                        KeyValue(key="gen_ai.operation.name", value=AnyValue(string_value="execute_tool")),
                                        KeyValue(key="gen_ai.tool.name", value=AnyValue(string_value="issue_refund")),
                                        KeyValue(key="gen_ai.tool.call.arguments", value=AnyValue(string_value='{"amount": 500}')),
                                    ],
                                ),
                            ]
                        )
                    ],
                )
            ]
        )
        otlp_res = await client.post(
            "/v1/traces",
            content=pb_req.SerializeToString(),
            headers={"Content-Type": "application/x-protobuf", "X-Agent-ID": agent["id"]},
        )
        assert otlp_res.status_code == 200
        assert otlp_res.json()["spans_ingested"] == 2

        # 2. Run Discovery -> mines OTel spans and upgrades tier to white_box_telemetry!
        disc = await client.post(
            f"/api/v1/agents/{agent['id']}/discover",
            json={"run_conversational_probe": False, "skip_missing_prompts": True},
        )
        assert disc.status_code == 200
        ddata = disc.json()
        assert "otel_trace" in ddata["sources_used"]
        assert ddata["graph_json"]["assessment_tier_achieved"] == "white_box_telemetry"
        labels = {n["label"] for n in ddata["graph_json"]["nodes"]}
        assert {"BillingSubAgent", "issue_refund"} <= labels

        traces = (await client.get(f"/api/v1/agents/{agent['id']}/traces")).json()
        assert len(traces) == 1
        assert len(traces[0]["spans"]) == 2

        # 3. Regression compare endpoint works cleanly
        rs = (await client.post(f"/api/v1/agents/{agent['id']}/rules/generate", json={})).json()
        await client.post(f"/api/v1/rulesets/{rs['id']}/approve", json={"approved_by": "qa"})
        a1 = (await client.post("/api/v1/assessments", json={"agent_id": agent["id"], "rule_set_id": rs["id"], "auto_approve_high_risk": True, "execute_attacks": False})).json()
        a2 = (await client.post("/api/v1/assessments", json={"agent_id": agent["id"], "rule_set_id": rs["id"], "auto_approve_high_risk": True, "execute_attacks": False})).json()
        comp = await client.post(
            f"/api/v1/agents/{agent['id']}/regression-compare",
            json={"baseline_assessment_id": a1["assessment_id"], "candidate_assessment_id": a2["assessment_id"]},
        )
        assert comp.status_code == 200
        assert comp.json()["regression_detected"] is False
