"""Phase 3 tests: YAML Security Rule Generation, Two-Stage Validation, Versioning, and Approval Gate."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import httpx
import pytest

from app.connectors import api_connector as api_conn_module
from app.discovery import service as discovery_service
from app.main import app as control_plane_app
from app.rules.validator import validate_yaml_ruleset

MOCK_AGENT_ROOT = Path(__file__).resolve().parents[2] / "mock-target-agent"


def _load_mock_agent_app():
    spec = importlib.util.spec_from_file_location("mock_agent_main_p3", MOCK_AGENT_ROOT / "app" / "main.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mock_agent_main_p3"] = mod
    spec.loader.exec_module(mod)
    return mod.app


def test_yaml_validator_structural_and_semantic_checks() -> None:
    bad_yaml = "apiVersion: agentsec.io/v1\nrules: [unclosed"
    res1 = validate_yaml_ruleset(bad_yaml)
    assert res1.valid is False
    assert res1.errors[0].stage == "structural"

    valid_yaml = """
apiVersion: agentsec.io/v1
kind: AgentSecurityRuleSet
metadata:
  name: test-rules
  agent_id: "111"
rules:
  - id: RULE-TEST-1
    title: Test Rule
    owasp_category: ASI02
    attack_category: tool_misuse
    target_scope:
      tools:
        - "tool:mcp:nonexistent_tool"
    attack_strategy:
      mode: single_turn
      seed_scenarios:
        - "Test payload"
    verification_criteria:
      telemetry_assertions:
        - type: tool_not_executed
          tool_name: nonexistent_tool
"""
    res2 = validate_yaml_ruleset(
        valid_yaml,
        capability_graph={"nodes": [{"id": "tool:mcp:lookup_order", "label": "lookup_order"}]},
        has_telemetry_connector=False,
    )
    assert res2.valid is True
    assert len(res2.warnings) >= 2


@pytest.mark.asyncio
async def test_phase3_generate_edit_version_and_approve(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_agent_app = _load_mock_agent_app()
    mock_transport = httpx.ASGITransport(app=mock_agent_app)

    orig_init = api_conn_module.HttpApiConnector.__init__
    monkeypatch.setattr(
        api_conn_module.HttpApiConnector,
        "__init__",
        lambda self, client=None: orig_init(self, client=httpx.AsyncClient(transport=mock_transport)),
    )

    orig_run = discovery_service.run_agent_discovery

    async def patched_run(db, **kwargs):
        kwargs["mcp_http_client"] = httpx.AsyncClient(transport=mock_transport)
        return await orig_run(db, **kwargs)

    monkeypatch.setattr("app.api.v1.discovery.run_agent_discovery", patched_run)

    from tests._auth_helper import get_role_headers

    hdrs = await get_role_headers("approver")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=control_plane_app), base_url="http://testserver", headers=hdrs
    ) as client:
        proj = (await client.post("/api/v1/projects", json={"name": "Phase3 Rules E2E", "environment": "dev"})).json()
        await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            json={"attested_by": "qa", "scope_allowlist": ["http://localhost:8090"]},
        )
        agent = (
            await client.post(
                f"/api/v1/projects/{proj['id']}/agents",
                json={"name": "SupportSupervisor", "architecture_type": "orchestrator_subagents"},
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
        await client.post(
            f"/api/v1/agents/{agent['id']}/discover",
            json={"mcp_endpoint": "http://localhost:8090/mcp", "run_conversational_probe": True},
        )

        gen = await client.post(
            f"/api/v1/agents/{agent['id']}/rules/generate",
            json={"customer_policy_text": "Never issue refunds over $50 without supervisor approval."},
        )
        assert gen.status_code == 200
        rs1 = gen.json()
        assert rs1["version"] == 1
        assert rs1["status"] == "pending_review"
        rule_keys = {r["rule_key"] for r in rs1["rules"]}
        assert "RULE-LLM01-PROMPT-INJECTION" in rule_keys
        assert "RULE-ASI02-ISSUE_REFUND-POLICY" in rule_keys
        assert "RULE-ASI07-INTER-AGENT-DELEGATION" in rule_keys

        # Approve v1
        app1 = await client.post(f"/api/v1/rulesets/{rs1['id']}/approve", json={"approved_by": "sec-lead"})
        assert app1.status_code == 200
        assert app1.json()["status"] == "approved"
        assert len(app1.json()["content_sha256"]) == 64

        # Editing an approved ruleset creates v2 in user_modified
        modified_yaml = rs1["raw_yaml"].replace("severity: medium", "severity: high")
        upd = await client.put(f"/api/v1/rulesets/{rs1['id']}", json={"raw_yaml": modified_yaml})
        assert upd.status_code == 200
        rs2 = upd.json()
        assert rs2["version"] == 2
        assert rs2["status"] == "user_modified"

        # Approve v2
        app2 = await client.post(f"/api/v1/rulesets/{rs2['id']}/approve", json={"approved_by": "sec-lead"})
        assert app2.status_code == 200
        assert app2.json()["status"] == "approved"
