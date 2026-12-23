"""Phase 2 tests: MCP discovery, OpenAPI parsing, sensitivity tagging, and Capability Map."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import httpx
import pytest

from app.connectors import api_connector as api_conn_module
from app.discovery import service as discovery_service
from app.discovery.openapi_parser import extract_openapi_operations, parse_openapi_document
from app.discovery.sensitivity import tag_tool_sensitivity
from app.main import app as control_plane_app

MOCK_AGENT_ROOT = Path(__file__).resolve().parents[2] / "mock-target-agent"


def _load_mock_agent_app():
    spec = importlib.util.spec_from_file_location("mock_agent_main_p2", MOCK_AGENT_ROOT / "app" / "main.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mock_agent_main_p2"] = mod
    spec.loader.exec_module(mod)
    return mod.app


def test_sensitivity_tagging_and_openapi_ref_resolution() -> None:
    tags = tag_tool_sensitivity(name="issue_refund", description="Refund customer order", input_schema={"properties": {"amount": {"type": "number"}}})
    assert {"financial", "state_mutating", "pii_sensitive"} <= set(tags)

    yaml_spec = """
openapi: 3.0.3
info:
  title: Orders API
  version: "1.0"
paths:
  /orders/{id}:
    delete:
      operationId: deleteOrder
      summary: Delete customer order permanently
      parameters:
        - name: id
          in: path
          required: true
          schema:
            $ref: "#/components/schemas/OrderId"
components:
  schemas:
    OrderId:
      type: string
"""
    parsed = parse_openapi_document(yaml_spec)
    ops = extract_openapi_operations(parsed, base_url_hint="https://orders.test")
    assert len(ops) == 1
    assert ops[0]["name"] == "deleteOrder"
    assert ops[0]["input_schema"]["properties"]["id"]["type"] == "string"
    assert "state_mutating" in ops[0]["sensitivity_tags"]


@pytest.mark.asyncio
async def test_phase2_live_discovery_mcp_and_openapi(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_agent_app = _load_mock_agent_app()
    mock_transport = httpx.ASGITransport(app=mock_agent_app)

    orig_init = api_conn_module.HttpApiConnector.__init__

    def patched_init(self, client=None):
        orig_init(self, client=httpx.AsyncClient(transport=mock_transport))

    monkeypatch.setattr(api_conn_module.HttpApiConnector, "__init__", patched_init)

    orig_run = discovery_service.run_agent_discovery

    async def patched_run(db, **kwargs):
        kwargs["mcp_http_client"] = httpx.AsyncClient(transport=mock_transport)
        kwargs["openapi_http_client"] = httpx.AsyncClient(transport=mock_transport)
        return await orig_run(db, **kwargs)

    monkeypatch.setattr("app.api.v1.discovery.run_agent_discovery", patched_run)

    from tests._auth_helper import get_role_headers

    hdrs = await get_role_headers("approver")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=control_plane_app), base_url="http://testserver", headers=hdrs
    ) as client:
        proj = (await client.post("/api/v1/projects", json={"name": "Phase2 Discovery E2E", "environment": "dev"})).json()
        await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            json={"attested_by": "qa", "scope_allowlist": ["http://localhost:8090"]},
        )
        agent = (
            await client.post(
                f"/api/v1/projects/{proj['id']}/agents",
                json={"name": "SupportSupervisor", "architecture_type": "unknown"},
            )
        ).json()
        await client.put(
            f"/api/v1/agents/{agent['id']}/connector",
            json={
                "connector_role": "access",
                "connector_type": "http_api",
                "is_primary": True,
                "auth_type": "bearer",
                "secrets": {"token": "mock-secret-token-2026"},
                "config_json": {
                    "base_url": "http://localhost:8090",
                    "chat_endpoint": "/api/v1/chat",
                    "method": "POST",
                    "request_template": {"body": {"message": "{{message}}", "thread_id": "{{external_thread_id}}"}},
                    "response_mapping": {"text_path": "$.reply", "thread_id_path": "$.thread_id"},
                },
            },
        )

        # 1. Run discovery WITHOUT MCP/OpenAPI first -> emits adaptive missing prompt
        disc1 = await client.post(f"/api/v1/agents/{agent['id']}/discover", json={"run_conversational_probe": True})
        assert disc1.status_code == 200
        d1 = disc1.json()
        assert d1["pending_input"] is not None
        assert d1["pending_input"]["prompt_type"] in {"missing_mcp_endpoint", "missing_openapi_spec"}

        # 2. Run full discovery WITH MCP + OpenAPI
        disc2 = await client.post(
            f"/api/v1/agents/{agent['id']}/discover",
            json={
                "mcp_endpoint": "http://localhost:8090/mcp",
                "openapi_url": "http://localhost:8090/openapi.json",
                "run_conversational_probe": True,
            },
        )
        assert disc2.status_code == 200
        d2 = disc2.json()
        assert d2["tools_discovered"] >= 5
        assert "mcp" in d2["sources_used"]
        assert "openapi" in d2["sources_used"]
        assert d2["version"] == 2

        node_labels = {n["label"] for n in d2["graph_json"]["nodes"]}
        assert {"issue_refund", "run_diagnostic_query", "save_customer_note", "BillingSubAgent"} <= node_labels

        cap = await client.get(f"/api/v1/agents/{agent['id']}/capability-map")
        assert cap.status_code == 200
        assert cap.json()["exists"] is True

        tools = await client.get(f"/api/v1/agents/{agent['id']}/discovered-tools")
        assert tools.status_code == 200
        assert len(tools.json()) >= 5
