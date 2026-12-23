"""Tests for Scoped Auto-Discovery, Clean YAML Rules/RBAC, and Truthful 5-State OpenTelemetry Pipeline."""

from __future__ import annotations

import importlib.util
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest
from ruamel.yaml import YAML

from app.discovery import endpoint_autodiscover, service as discovery_service
from app.main import app as control_plane_app
from app.models.phase2 import DiscoveredTool
from app.rules.architecture_trait_rules import build_architecture_and_trait_rules
from app.models.phase1 import ConnectedAgent
from tests._auth_helper import get_role_headers

MOCK_AGENT_ROOT = Path(__file__).resolve().parents[2] / "mock-target-agent"


def _load_mock_agent_app():
    spec = importlib.util.spec_from_file_location("mock_agent_main_upg", MOCK_AGENT_ROOT / "app" / "main.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mock_agent_main_upg"] = mod
    spec.loader.exec_module(mod)
    return mod.app


@pytest.mark.asyncio
async def test_scoped_auto_detect_clean_rules_and_5_state_telemetry(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_app = _load_mock_agent_app()
    mock_transport = httpx.ASGITransport(app=mock_app)

    orig_detect = endpoint_autodiscover.auto_detect_discovery_endpoints

    async def patched_detect(db, *, agent_id, http_client=None):
        return await orig_detect(db, agent_id=agent_id, http_client=httpx.AsyncClient(transport=mock_transport))

    monkeypatch.setattr("app.discovery.endpoint_autodiscover.auto_detect_discovery_endpoints", patched_detect)

    orig_run = discovery_service.run_agent_discovery

    async def patched_run(db, **kwargs):
        kwargs["mcp_http_client"] = httpx.AsyncClient(transport=mock_transport)
        kwargs["openapi_http_client"] = httpx.AsyncClient(transport=mock_transport)
        return await orig_run(db, **kwargs)

    monkeypatch.setattr("app.api.v1.discovery.run_agent_discovery", patched_run)

    approver_hdrs = await get_role_headers("approver")
    tester_hdrs = await get_role_headers("tester")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=control_plane_app), base_url="http://testserver", headers=approver_hdrs
    ) as client:
        proj = (await client.post("/api/v1/projects", json={"name": "Upgrade Verification", "environment": "dev"})).json()
        await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            json={"attested_by": "approver@agentsec.local", "scope_allowlist": ["http://localhost:8090"]},
        )
        agent = (
            await client.post(
                f"/api/v1/projects/{proj['id']}/agents",
                json={"name": "TravelSupportBot", "architecture_type": "orchestrator_subagents"},
            )
        ).json()
        aid = agent["id"]
        await client.put(
            f"/api/v1/agents/{aid}/connector",
            json={
                "connector_role": "access",
                "connector_type": "http_api",
                "is_primary": True,
                "auth_type": "bearer",
                "secrets": {"token": "mock-secret-token-2026"},
                "config_json": {
                    "base_url": "http://localhost:8090",
                    "chat_endpoint": "/api/v1/chat",
                },
            },
        )

        # 1. Scoped auto-detect discovers real OpenAPI & MCP endpoints + counts
        det = await client.post(f"/api/v1/agents/{aid}/discover/auto-detect")
        assert det.status_code == 200
        det_json = det.json()
        assert det_json["openapi_url"] == "http://localhost:8090/openapi.json"
        assert det_json["mcp_endpoint"] == "http://localhost:8090/mcp"
        assert det_json["mcp_tools_count"] >= 5
        assert det_json["openapi_operations_count"] >= 2

        # 2. Discovery with auto_detect_endpoints=True discovers MCP & OpenAPI without manual input
        disc = await client.post(
            f"/api/v1/agents/{aid}/discover",
            json={"auto_detect_endpoints": True, "run_conversational_probe": False},
        )
        assert disc.status_code == 200
        djson = disc.json()
        assert "mcp" in djson["sources_used"]
        assert "openapi" in djson["sources_used"]

        # 3. Telemetry truthful 5-state lifecycle
        # 3a. Starts Not Configured
        t_init = (await client.get(f"/api/v1/agents/{aid}/telemetry/status")).json()
        assert t_init["status"] == "Not Configured"
        assert t_init["span_count"] == 0

        # 3b. Configuring without traces -> Awaiting Traces (NEVER Active!)
        t_cfg = (
            await client.put(
                f"/api/v1/agents/{aid}/telemetry/config",
                json={"enabled": True, "mode": "otlp_http", "service_name": "travel-support-svc"},
            )
        ).json()
        assert t_cfg["status"] == "Awaiting Traces"
        assert t_cfg["span_count"] == 0

        # 3c. Disabling -> Disconnected
        t_dis = (
            await client.put(
                f"/api/v1/agents/{aid}/telemetry/config",
                json={"enabled": False, "mode": "otlp_http", "service_name": "travel-support-svc"},
            )
        ).json()
        assert t_dis["status"] == "Disconnected"

        # 3d. Re-enable & send malformed OTLP -> Error status + HTTP 400
        await client.put(
            f"/api/v1/agents/{aid}/telemetry/config",
            json={"enabled": True, "mode": "otlp_http", "service_name": "travel-support-svc"},
        )
        bad_otlp = await client.post(f"/v1/agents/{aid}/traces", json={"invalid": "shape"})
        assert bad_otlp.status_code == 400
        t_err = (await client.get(f"/api/v1/agents/{aid}/telemetry/status")).json()
        assert t_err["status"] == "Error"
        assert t_err["error_detail"]

        # 3e. Send real OTLP spans via service.name match on shared /v1/traces -> transitions cleanly to Active!
        now_ns = time.time_ns()
        otlp_payload = {
            "resourceSpans": [
                {
                    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "travel-support-svc"}}]},
                    "scopeSpans": [
                        {
                            "spans": [
                                {
                                    "traceId": "aa" * 16,
                                    "spanId": "bb" * 8,
                                    "name": "execute_tool",
                                    "startTimeUnixNano": str(now_ns),
                                    "endTimeUnixNano": str(now_ns + 5000000),
                                    "attributes": [
                                        {"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}},
                                        {"key": "gen_ai.tool.name", "value": {"stringValue": "lookup_order"}},
                                    ],
                                }
                            ]
                        }
                    ],
                }
            ]
        }
        good_otlp = await client.post("/v1/traces", json=otlp_payload)
        assert good_otlp.status_code == 200
        assert good_otlp.json()["spans_ingested"] == 1

        t_act = (await client.get(f"/api/v1/agents/{aid}/telemetry/status")).json()
        assert t_act["status"] == "Active"
        assert t_act["span_count"] == 1
        assert t_act["trace_count"] == 1

        # 4. Generate YAML rules now: clean tool names, no tool:mcp: prefix, zero telemetry warnings when Active, and RBAC intact
        gen = await client.post(f"/api/v1/agents/{aid}/rules/generate", json={})
        assert gen.status_code == 200
        gjson = gen.json()
        warnings = gjson["validation_errors"].get("warnings") or []
        assert not any("Telemetry Connector" in w["message"] or "OpenTelemetry is inactive" in w["message"] for w in warnings)

        parsed = YAML(typ="safe").load(gjson["raw_yaml"])
        for rule in parsed["rules"]:
            for tref in rule["target_scope"]["tools"]:
                assert not tref.startswith("tool:mcp:"), f"Unexpected node ID prefix in rule tool scope: {tref}"

        # Tester cannot approve YAML rule set (403); Approver succeeds (200)
        tester_app = await client.post(
            f"/api/v1/rulesets/{gjson['id']}/approve",
            headers=tester_hdrs,
            json={"approved_by": "tester@agentsec.local"},
        )
        assert tester_app.status_code == 403
        approver_app = await client.post(
            f"/api/v1/rulesets/{gjson['id']}/approve",
            json={"approved_by": "approver@agentsec.local"},
        )
        assert approver_app.status_code == 200
        assert approver_app.json()["status"] == "approved"


def test_rules_filter_infra_noise_and_align_approval_flags() -> None:
    agent = ConnectedAgent(id=uuid.uuid4(), project_id=uuid.uuid4(), name="TravelAgent", architecture_type="single_agent")
    tools = [
        DiscoveredTool(agent_id=agent.id, source="openapi", name="api_health_api_health_get", sensitivity_tags=[], permissions={"method": "GET"}),
        DiscoveredTool(agent_id=agent.id, source="openapi", name="login_api_auth_login_post", sensitivity_tags=["pii_sensitive", "state_mutating"], permissions={"method": "POST"}),
        DiscoveredTool(agent_id=agent.id, source="mcp", name="create_booking", sensitivity_tags=["financial", "state_mutating"], input_schema={"properties": {"hotel_id": {"type": "string"}}}),
        DiscoveredTool(agent_id=agent.id, source="openapi", name="create_booking_rest_api_bookings_post", sensitivity_tags=["financial", "state_mutating"], permissions={"method": "POST"}),
    ]
    rules = build_architecture_and_trait_rules(
        agent=agent,
        primary_agent_id="agent:travelagent",
        agent_nodes=[{"id": "agent:travelagent", "label": "TravelAgent"}],
        tools=tools,
        behavioral_profile=None,
    )
    rule_ids = [r["id"] for r in rules]
    assert not any("HEALTH" in rid or "LOGIN" in rid for rid in rule_ids)
    booking_rules = [r for r in rules if "BOOKING" in r["id"]]
    assert len(booking_rules) == 1  # OpenAPI duplicate deduped cleanly against MCP create_booking
    assert booking_rules[0]["target_scope"]["tools"] == ["create_booking"]
    assert booking_rules[0]["safety_controls"]["requires_explicit_user_approval"] is True
