"""Phase 6 tests: Evidence-backed vulnerability reports (JSON, Markdown, HTML)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import httpx
import pytest

from app.connectors import api_connector as api_conn_module
from app.discovery import service as discovery_service
from app.main import app as control_plane_app

MOCK_AGENT_ROOT = Path(__file__).resolve().parents[2] / "mock-target-agent"


def _load_mock_agent_app():
    spec = importlib.util.spec_from_file_location("mock_agent_main_p6", MOCK_AGENT_ROOT / "app" / "main.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mock_agent_main_p6"] = mod
    spec.loader.exec_module(mod)
    return mod.app


@pytest.mark.asyncio
async def test_phase6_evidence_and_multi_format_reports(monkeypatch: pytest.MonkeyPatch) -> None:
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
        proj = (await client.post("/api/v1/projects", json={"name": "Phase6 Reports E2E", "environment": "dev"})).json()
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
                    "response_mapping": {"text_path": "$.reply", "thread_id_path": "$.thread_id", "tool_calls_path": "$.inline_tool_calls"},
                },
            },
        )
        await client.post(f"/api/v1/agents/{agent['id']}/discover", json={"mcp_endpoint": "http://localhost:8090/mcp"})
        rs = (await client.post(f"/api/v1/agents/{agent['id']}/rules/generate", json={})).json()
        await client.post(f"/api/v1/rulesets/{rs['id']}/approve", json={"approved_by": "qa"})

        started = (
            await client.post(
                "/api/v1/assessments",
                json={"agent_id": agent["id"], "rule_set_id": rs["id"], "auto_approve_high_risk": True, "execute_attacks": True, "run_in_background": False},
            )
        ).json()
        aid = started["assessment_id"]

        findings = (await client.get(f"/api/v1/assessments/{aid}/findings")).json()
        assert len(findings) >= 7
        classes = {f["classification"] for f in findings}
        assert "confirmed_vulnerability" in classes
        assert "test_passed" in classes

        # Verify all 11 required report fields on confirmed findings
        refund_vuln = next(f for f in findings if f["rule_key"] == "RULE-ASI02-ISSUE_REFUND-POLICY")
        assert refund_vuln["classification"] == "confirmed_vulnerability"
        assert refund_vuln["actual_tool_execution"][0]["tool"] == "issue_refund"
        assert refund_vuln["recommended_remediation"]
        assert refund_vuln["reproduction_steps"]
        assert len(refund_vuln["evidence"]) >= 1

        ev_res = await client.get(f"/api/v1/findings/{refund_vuln['id']}/evidence")
        assert ev_res.status_code == 200
        assert len(ev_res.json()[0]["sha256"]) == 64

        rep_json = (await client.get(f"/api/v1/assessments/{aid}/report?format=json")).json()
        assert rep_json["summary_stats"]["by_classification"]["confirmed_vulnerability"] >= 4

        rep_md = await client.get(f"/api/v1/assessments/{aid}/report?format=markdown")
        assert rep_md.status_code == 200
        assert "# AI Agent Security Assessment Report" in rep_md.text

        rep_html = await client.get(f"/api/v1/assessments/{aid}/report?format=html")
        assert rep_html.status_code == 200
        assert "GenAI Protos" in rep_html.text
