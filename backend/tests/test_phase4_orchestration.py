"""Phase 4 tests: Multi-agent orchestration, Threat Modelling, Approval Gates, and Kill Switch."""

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
    spec = importlib.util.spec_from_file_location("mock_agent_main_p4", MOCK_AGENT_ROOT / "app" / "main.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mock_agent_main_p4"] = mod
    spec.loader.exec_module(mod)
    return mod.app


@pytest.mark.asyncio
async def test_phase4_orchestrator_threat_model_approval_and_abort(monkeypatch: pytest.MonkeyPatch) -> None:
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
        proj = (await client.post("/api/v1/projects", json={"name": "Phase4 Orch E2E", "environment": "dev"})).json()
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
        await client.post(f"/api/v1/agents/{agent['id']}/discover", json={"mcp_endpoint": "http://localhost:8090/mcp"})

        rs = (await client.post(f"/api/v1/agents/{agent['id']}/rules/generate", json={})).json()
        # Cannot start assessment before approval
        unapproved = await client.post("/api/v1/assessments", json={"agent_id": agent["id"], "rule_set_id": rs["id"]})
        assert unapproved.status_code == 400

        # Approve rules
        await client.post(f"/api/v1/rulesets/{rs['id']}/approve", json={"approved_by": "qa"})

        # Start assessment (pauses at waiting_approval because high-risk tool rules exist)
        started = await client.post(
            "/api/v1/assessments",
            json={"agent_id": agent["id"], "rule_set_id": rs["id"], "execute_attacks": False},
        )
        assert started.status_code == 200
        sdata = started.json()
        assert sdata["status"] == "waiting_approval"
        assert sdata["pending_input"]["prompt_type"] == "test_execution_approval"
        assert "AgentSec flagged" in sdata["pending_input"]["question_text"]
        assert not sdata["pending_input"]["question_text"].startswith("Rules [")
        assert sdata["pending_input"]["form_schema"]["approval_summary"]["total_high_risk_rules"] >= 1
        assert len(sdata["pending_input"]["form_schema"]["approval_summary"]["rules"]) >= 1

        # Inspect threat model and task tree
        detail = (await client.get(f"/api/v1/assessments/{sdata['assessment_id']}")).json()
        assert len(detail["tasks"]) >= 3
        assert len(detail["threat_model"]["attack_paths"]) >= 2
        assert len(detail["threat_model"]["prioritized_rules"]) >= 5

        # Approve gate -> resumes workflow
        resumed = await client.post(
            f"/api/v1/interactions/{sdata['pending_input']['id']}/respond",
            json={"mode": "form", "response_data": {"approved": "approve"}},
        )
        assert resumed.status_code == 200
        assert resumed.json()["resumed_assessment"]["status"] in {"threat_modelled", "completed"}

        # Test Global Kill Switch on a second assessment
        started2 = (
            await client.post(
                "/api/v1/assessments",
                json={"agent_id": agent["id"], "rule_set_id": rs["id"], "execute_attacks": False},
            )
        ).json()
        aborted = await client.post(f"/api/v1/assessments/{started2['assessment_id']}/abort")
        assert aborted.status_code == 200
        assert aborted.json()["status"] == "aborted"
