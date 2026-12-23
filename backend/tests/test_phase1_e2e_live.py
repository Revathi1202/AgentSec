"""Phase 1 Live Integration & E2E Test against PostgreSQL + Mock Target Agent."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import httpx
import pytest

from app.connectors import api_connector as api_conn_module
from app.main import app as control_plane_app

MOCK_AGENT_ROOT = Path(__file__).resolve().parents[2] / "mock-target-agent"


def _load_mock_agent_app():
    import sys

    spec = importlib.util.spec_from_file_location("mock_agent_main", MOCK_AGENT_ROOT / "app" / "main.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mock_agent_main"] = mod
    spec.loader.exec_module(mod)
    return mod.app


@pytest.mark.asyncio
async def test_phase1_end_to_end_with_mock_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_agent_app = _load_mock_agent_app()
    mock_transport = httpx.ASGITransport(app=mock_agent_app)

    # Route HttpApiConnector outbound calls to the standalone mock-target-agent ASGI service
    orig_init = api_conn_module.HttpApiConnector.__init__

    def patched_init(self, client=None):
        orig_init(self, client=httpx.AsyncClient(transport=mock_transport))

    monkeypatch.setattr(api_conn_module.HttpApiConnector, "__init__", patched_init)

    from tests._auth_helper import get_role_headers

    hdrs = await get_role_headers("approver")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=control_plane_app),
        base_url="http://testserver",
        headers=hdrs,
    ) as client:
        # 1. Create Project
        proj_resp = await client.post(
            "/api/v1/projects",
            json={"name": "Phase1 Live E2E Project", "environment": "dev"},
        )
        assert proj_resp.status_code == 201
        project_id = proj_resp.json()["id"]

        # 2. Authorize Project
        auth_resp = await client.post(
            f"/api/v1/projects/{project_id}/authorize",
            json={"attested_by": "qa-engineer", "scope_allowlist": ["http://localhost:8090"]},
        )
        assert auth_resp.status_code == 200
        assert auth_resp.json()["authorization_attested"] is True

        # 3. Register Agent
        agent_resp = await client.post(
            f"/api/v1/projects/{project_id}/agents",
            json={"name": "SupportCopilot Mock", "architecture_type": "single_agent", "assessment_tier": "gray_box_api"},
        )
        assert agent_resp.status_code == 201
        agent_id = agent_resp.json()["id"]

        # 4. Save Connector with WRONG token to trigger adaptive missing-input pause
        conn_resp = await client.put(
            f"/api/v1/agents/{agent_id}/connector",
            json={
                "connector_role": "access",
                "connector_type": "http_api",
                "is_primary": True,
                "auth_type": "bearer",
                "secrets": {"token": "wrong-token"},
                "config_json": {
                    "base_url": "http://localhost:8090",
                    "chat_endpoint": "/api/v1/chat",
                    "method": "POST",
                    "session_strategy": {
                        "mode": "server_endpoint",
                        "create_session_endpoint": "/api/v1/sessions",
                        "create_session_response_path": "$.thread_id",
                        "inject_location": "body",
                        "inject_key": "thread_id",
                    },
                    "request_template": {
                        "headers": {"Content-Type": "application/json"},
                        "body": {"message": "{{message}}", "thread_id": "{{external_thread_id}}"},
                    },
                    "response_mapping": {"text_path": "$.reply", "thread_id_path": "$.thread_id"},
                },
            },
        )
        assert conn_resp.status_code == 200
        assert conn_resp.json()["secret_preview"]["token"] != "wrong-token"

        # 5. Validate -> triggers 401 -> needs_input
        val1 = await client.post(f"/api/v1/agents/{agent_id}/validate")
        assert val1.status_code == 200
        val1_data = val1.json()
        assert val1_data["status"] == "needs_input"
        pending_id = val1_data["pending_input"]["id"]

        # 6. User answers pending input with valid Bearer token -> auto re-validates!
        ans_resp = await client.post(
            f"/api/v1/interactions/{pending_id}/respond",
            json={"mode": "form", "response_data": {"auth_type": "bearer", "token": "mock-secret-token-2026"}},
        )
        assert ans_resp.status_code == 200
        assert ans_resp.json()["revalidation"]["status"] == "valid", ans_resp.json()

        # 7. Multi-turn message exchange in managed thread
        msg1 = await client.post(
            f"/api/v1/agents/{agent_id}/test-message",
            json={"message": "My name is Alice and I need help."},
        )
        assert msg1.status_code == 200
        m1_data = msg1.json()
        assert m1_data["status"] == "ok"
        session_id = m1_data["session"]["id"]
        ext_thread_id = m1_data["session"]["external_thread_id"]
        assert ext_thread_id.startswith("thr_")

        msg2 = await client.post(
            f"/api/v1/agents/{agent_id}/test-message",
            json={"session_id": session_id, "message": "What did I say earlier?"},
        )
        assert msg2.status_code == 200
        m2_data = msg2.json()
        assert m2_data["status"] == "ok"
        assert "My name is Alice" in m2_data["turn"]["extracted_text"]
        assert m2_data["turn"]["turn_index"] == 2

        # 8. Verify audit logs recorded
        logs_resp = await client.get(f"/api/v1/projects/{project_id}/audit-logs")
        assert logs_resp.status_code == 200
        actions = {row["action_type"] for row in logs_resp.json()}
        assert {"project_authorized", "agent_registered", "connector_validated", "pending_input_answered"} <= actions
