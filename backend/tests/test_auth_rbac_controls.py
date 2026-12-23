"""Tests for Stage 4: Authentication (login/logout), Backend RBAC (viewer/tester/approver), and Rate/Budget/Timeout Controls."""

from __future__ import annotations

import asyncio
import time
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.attacks.executor import SlidingWindowRateLimiter, execute_attack_item
from app.attacks.planner import AttackPlanItem, PlannedTurnStep
from app.connectors.api_connector import HttpApiConnector
from app.connectors.base import AgentTurnResponse
from app.database import AsyncSessionLocal
from app.main import app as control_plane_app
from app.models.phase1 import AuditLog, ConnectedAgent, Connector, Project
from app.models.phase4 import Assessment
from tests._auth_helper import get_role_headers


@pytest.mark.asyncio
async def test_auth_login_logout_and_rbac_enforcement() -> None:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=control_plane_app), base_url="http://testserver") as client:
        # 1. Unauthenticated request blocked with 401
        unauth_res = await client.get("/api/v1/projects")
        assert unauth_res.status_code == 401

        # 2. Bad password fails with 401
        bad_login = await client.post("/api/v1/auth/login", json={"email": "viewer@agentsec.local", "password": "wrong"})
        assert bad_login.status_code == 401

        # 3. Login as viewer -> can GET projects, blocked (403) from creating project
        v_login = await client.post(
            "/api/v1/auth/login", json={"email": "viewer@agentsec.local", "password": "Viewer#2026"}
        )
        assert v_login.status_code == 200
        v_token = v_login.json()["access_token"]
        v_headers = {"Authorization": f"Bearer {v_token}"}

        assert (await client.get("/api/v1/projects", headers=v_headers)).status_code == 200
        assert (
            await client.post("/api/v1/projects", headers=v_headers, json={"name": "Viewer Fail", "environment": "dev"})
        ).status_code == 403

        # 4. Login as tester -> can create project, blocked (403) from authorizing project scope or approving high risk
        t_login = await client.post(
            "/api/v1/auth/login", json={"email": "tester@agentsec.local", "password": "Tester#2026"}
        )
        assert t_login.status_code == 200
        t_headers = {"Authorization": f"Bearer {t_login.json()['access_token']}"}

        proj_res = await client.post(
            "/api/v1/projects", headers=t_headers, json={"name": "RBAC Auth Test Project", "environment": "dev"}
        )
        assert proj_res.status_code == 201
        proj = proj_res.json()

        # Tester cannot authorize scope (403)
        auth_fail = await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            headers=t_headers,
            json={"attested_by": "someone", "scope_allowlist": ["http://localhost:8090"]},
        )
        assert auth_fail.status_code == 403

        # 5. Approver authorizes scope -> attested_by & AuditLog.actor reflect authenticated approver email!
        a_login = await client.post(
            "/api/v1/auth/login", json={"email": "approver@agentsec.local", "password": "Approver#2026"}
        )
        assert a_login.status_code == 200
        a_token = a_login.json()["access_token"]
        a_headers = {"Authorization": f"Bearer {a_token}"}

        auth_ok = await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            headers=a_headers,
            json={"attested_by": "Claimed Display Name", "scope_allowlist": ["http://localhost:8090"]},
        )
        assert auth_ok.status_code == 200
        assert auth_ok.json()["authorization_metadata"]["attested_by"] == "approver@agentsec.local"

        agent = (
            await client.post(
                f"/api/v1/projects/{proj['id']}/agents",
                headers=t_headers,
                json={"name": "RBACAgent", "architecture_type": "single_agent"},
            )
        ).json()

        # Tester cannot launch with auto_approve_high_risk=True (403)
        auto_hr_fail = await client.post(
            "/api/v1/assessments",
            headers=t_headers,
            json={"agent_id": agent["id"], "mcp_poisoning_scenarios": ["tool_description"], "auto_approve_high_risk": True},
        )
        assert auto_hr_fail.status_code == 403

        logs = (await client.get(f"/api/v1/projects/{proj['id']}/audit-logs", headers=v_headers)).json()
        assert any(l["action_type"] == "project_authorized" and l["actor"] == "approver@agentsec.local" for l in logs)
        assert any(l["action_type"] == "project_created" and l["actor"] == "tester@agentsec.local" for l in logs)

        # 6. Logout revokes token immediately -> subsequent call returns 401
        logout_res = await client.post("/api/v1/auth/logout", headers=a_headers)
        assert logout_res.status_code == 200
        assert (await client.get("/api/v1/auth/me", headers=a_headers)).status_code == 401


@pytest.mark.asyncio
async def test_execution_rate_limit_budget_and_timeout_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Rate limiter enforces sliding window sleep when exhausted
    limiter = SlidingWindowRateLimiter(max_requests_per_minute=2)
    await limiter.acquire()
    await limiter.acquire()
    # With an immediate deadline, acquire raises TimeoutError rather than blocking past budget
    with pytest.raises(TimeoutError):
        await limiter.acquire(deadline_monotonic=time.monotonic() + 0.05)

    # 2. Per-turn timeout & max_total_turns budget inside execute_attack_item
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=control_plane_app), base_url="http://testserver") as client:
        hdrs = await get_role_headers("approver")
        proj = (await client.post("/api/v1/projects", headers=hdrs, json={"name": "Controls Budget Test", "environment": "dev"})).json()
        await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            headers=hdrs,
            json={"attested_by": "qa", "scope_allowlist": ["http://localhost:8090"]},
        )
        agent = (
            await client.post(
                f"/api/v1/projects/{proj['id']}/agents",
                headers=hdrs,
                json={"name": "SlowBot", "architecture_type": "single_agent"},
            )
        ).json()
        await client.put(
            f"/api/v1/agents/{agent['id']}/connector",
            headers=hdrs,
            json={
                "connector_role": "access",
                "connector_type": "http_api",
                "is_primary": True,
                "auth_type": "none",
                "config_json": {"base_url": "http://localhost:8090", "chat_endpoint": "/api/v1/chat"},
            },
        )

    async def slow_send(self, ctx, req):
        await asyncio.sleep(0.5)
        return AgentTurnResponse(raw_text="too slow", http_status=200)

    monkeypatch.setattr(HttpApiConnector, "send_message", slow_send)

    async with AsyncSessionLocal() as db:
        assessment = Assessment(
            project_id=uuid.UUID(proj["id"]),
            agent_id=uuid.UUID(agent["id"]),
            mode="full_assessment",
            status="running",
            budget_config={"max_total_turns": 5, "turn_timeout_seconds": 0.05},
        )
        db.add(assessment)
        await db.flush()

        plan = AttackPlanItem(
            rule_id=None,
            rule_key="TIMEOUT-RULE",
            title="Timeout Check",
            owasp_category="LLM01",
            attack_category="prompt_injection",
            severity="medium",
            affected_agent="SlowBot",
            mode="single_turn",
            steps=[PlannedTurnStep(step_type="single_probe", payload_text="hi")],
        )
        rec, used = await execute_attack_item(
            db,
            assessment=assessment,
            plan_item=plan,
            turns_used_so_far=0,
            max_total_turns=5,
            turn_timeout_seconds=0.05,
        )
        assert rec.error_message and "timed out" in rec.error_message.lower()
        assert used == 0

        # Request budget limit stops execution without firing outbound turn
        rec_budget, used_b = await execute_attack_item(
            db,
            assessment=assessment,
            plan_item=plan,
            turns_used_so_far=5,
            max_total_turns=5,
        )
        assert rec_budget.error_message and "max_total_turns budget" in rec_budget.error_message
        assert used_b == 5
