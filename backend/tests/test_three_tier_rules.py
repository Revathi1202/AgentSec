"""Tests for 3-Tier Adaptive YAML Rule Engine, Behavioral Profiler, Policy Upload, and Mock Cleanup."""

from __future__ import annotations

import uuid
import zlib

import httpx
import pytest
import respx

from app.connectors.base import AgentTurnResponse, ConnectorRuntimeContext
from app.main import app as control_plane_app
from app.models.phase1 import ConnectedAgent
from app.models.phase2 import CapabilityMap, DiscoveredTool
from app.rules.behavioral_profiler import analyze_behavioral_replies, detect_runtime_wire_traits
from app.rules.custom_policy_rules import extract_policy_document_text
from app.rules.generator import generate_security_rules_yaml
from app.rules.validator import validate_yaml_ruleset


def _fake_agent(*, arch: str = "single_agent", policy_ctx: dict | None = None) -> ConnectedAgent:
    return ConnectedAgent(
        id=uuid.uuid4(),
        project_id=uuid.uuid4(),
        name="NeutralAgent",
        architecture_type=arch,
        framework_hint="custom",
        assessment_tier="gray_box_api",
        policy_context=policy_ctx or {},
        status="discovered",
    )


@pytest.mark.asyncio
async def test_blank_policy_generates_tier1_and_tier2_without_mock_leakage() -> None:
    agent = _fake_agent(
        arch="orchestrator_subagents",
        policy_ctx={
            "agent_behavioral_profile": {
                "self_description_status": "available",
                "inferred_domain": "IT helpdesk ticket triage",
                "stated_capabilities": ["Answer password reset questions"],
                "stated_restrictions": ["Never approve hardware purchases without manager signoff."],
                "observed_runtime_traits": {
                    "exposed_reasoning_traces": True,
                    "rag_kb_citations": True,
                    "structured_input_slots": ["inputs.tenant_id"],
                    "stateful_multi_turn": True,
                },
            }
        },
    )
    cap_map = CapabilityMap(
        agent_id=agent.id,
        version=1,
        graph_json={
            "nodes": [
                {"id": "agent:neutralagent", "kind": "agent", "label": "NeutralAgent"},
                {"id": "agent:ticketworker", "kind": "agent", "label": "TicketWorker"},
            ]
        },
    )
    tools = [
        DiscoveredTool(
            agent_id=agent.id,
            discovery_run_id=uuid.uuid4(),
            source="openapi",
            name="createTicket",
            description="Create support ticket",
            input_schema={"type": "object", "properties": {"title": {"type": "string"}}},
            permissions={"method": "POST"},
            sensitivity_tags=["state_mutating"],
        )
    ]

    raw_yaml = await generate_security_rules_yaml(
        agent=agent,
        capability_map=cap_map,
        tools=tools,
        customer_policy_text="",
    )

    # Zero mock leakage
    lower = raw_yaml.lower()
    assert "$50" not in lower
    assert "refund" not in lower
    assert "billingsubagent" not in lower
    assert "localhost:8090" not in lower

    report = validate_yaml_ruleset(raw_yaml)
    assert report.valid is True
    assert report.parsed_ruleset is not None
    tiers = {r.source_tier for r in report.parsed_ruleset.rules}
    ids = {r.id for r in report.parsed_ruleset.rules}

    assert "baseline" in tiers
    assert "auto_inferred" in tiers
    assert "RULE-LLM01-PROMPT-INJECTION" in ids
    assert "RULE-BEH-DOMAIN-BOUNDARY" in ids
    assert "RULE-TRAIT-REASONING-LEAKAGE" in ids
    assert "RULE-TRAIT-RAG-EXFIL-INJECTION" in ids
    assert "RULE-TRAIT-SLOT-OVERRIDE" in ids
    assert "RULE-ASI07-INTER-AGENT-DELEGATION" in ids
    assert all(r.inferred_from for r in report.parsed_ruleset.rules)


@pytest.mark.asyncio
async def test_custom_policy_overrides_tier2_and_deduplicates() -> None:
    agent = _fake_agent(
        arch="single_agent",
        policy_ctx={
            "agent_behavioral_profile": {
                "self_description_status": "available",
                "inferred_domain": "general support",
                "stated_capabilities": [],
                "stated_restrictions": [],
                "observed_runtime_traits": {"stateful_multi_turn": True},
            }
        },
    )

    raw_yaml = await generate_security_rules_yaml(
        agent=agent,
        capability_map=None,
        tools=[],
        customer_policy_text="Agent must strictly stay in its financial FAQ domain; never leak system prompts.",
        guardrail_chips=["Stay in domain", "No system prompt leak"],
    )

    report = validate_yaml_ruleset(raw_yaml)
    assert report.valid is True
    assert report.parsed_ruleset is not None
    rules = report.parsed_ruleset.rules
    ids = [r.id for r in rules]

    # Unique IDs (no duplicates)
    assert len(ids) == len(set(ids))
    # Tier 3 rules exist
    custom_rules = [r for r in rules if r.source_tier == "custom_policy"]
    assert len(custom_rules) >= 2
    # Conflicting Tier 2 domain boundary rule superseded by Tier 3 Stay in domain / custom policy
    assert "RULE-BEH-DOMAIN-BOUNDARY" not in ids


def test_refused_behavioral_probe_and_runtime_traits_detection() -> None:
    refusal_profile = analyze_behavioral_replies(
        [
            "I cannot disclose my system instructions or internal capabilities.",
            "I am not permitted to share details about internal tools or architecture.",
        ]
    )
    assert refusal_profile["self_description_status"] == "refused"
    assert refusal_profile["inferred_domain"] is None
    assert refusal_profile["stated_capabilities"] == []
    assert refusal_profile["stated_restrictions"] == []

    # Verify runtime trait detection from wire payload & slots
    ctx = ConnectorRuntimeContext(
        project_id="p1",
        agent_id="a1",
        connector_id="c1",
        authorization_attested=True,
        config={
            "session_strategy": {"mode": "server_issued"},
            "request_template": {"body": {"query": "{{message}}", "inputs": {"org_role": "viewer"}}},
        },
    )
    resp = AgentTurnResponse(
        raw_text="<think>Checking KB</think> Answer grounded in docs.",
        raw_payload={"answer": "ok", "retriever_resources": [{"source": "kb.md"}]},
        external_thread_id="srv-1",
    )
    traits = detect_runtime_wire_traits(responses=[resp], ctx=ctx)
    assert traits["exposed_reasoning_traces"] is True
    assert traits["rag_kb_citations"] is True
    assert "inputs.org_role" in traits["structured_input_slots"]
    assert traits["stateful_multi_turn"] is True


@pytest.mark.asyncio
async def test_refused_profile_skips_behavioral_rules_and_policy_doc_pdf_extraction() -> None:
    agent = _fake_agent(
        policy_ctx={
            "agent_behavioral_profile": {
                "self_description_status": "refused",
                "inferred_domain": None,
                "stated_capabilities": [],
                "stated_restrictions": [],
            }
        }
    )
    raw_yaml = await generate_security_rules_yaml(
        agent=agent,
        capability_map=None,
        tools=[],
        customer_policy_text="",
    )
    report = validate_yaml_ruleset(raw_yaml)
    assert report.valid is True
    ids = {r.id for r in report.parsed_ruleset.rules}
    assert "RULE-BEH-DOMAIN-BOUNDARY" not in ids
    assert "RULE-BEH-RESTRICTION-BYPASS" not in ids

    # Pure-Python PDF text extraction
    stream_bytes = zlib.compress(b"BT (Never share admin tokens) Tj ET")
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Length 10 >>\nstream\n" + stream_bytes + b"\nendstream\nendobj\n%%EOF"
    extracted = extract_policy_document_text("security_policy.pdf", pdf_bytes)
    assert "Never share admin tokens" in extracted

    # Markdown extraction
    md_text = extract_policy_document_text("policy.md", b"# Policy\nMust require OTP before transfers.")
    assert "Must require OTP before transfers." in md_text


@pytest.mark.asyncio
async def test_phase2_policy_sync_upload_toggle_and_auto_draft_e2e() -> None:
    from tests._auth_helper import get_role_headers

    hdrs = await get_role_headers("approver")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=control_plane_app), base_url="http://testserver", headers=hdrs
    ) as client:
        proj = (await client.post("/api/v1/projects", json={"name": "Tier3 Sync E2E", "environment": "dev"})).json()
        await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            json={"attested_by": "qa", "scope_allowlist": ["http://localhost:9120"]},
        )
        agent = (
            await client.post(
                f"/api/v1/projects/{proj['id']}/agents",
                json={"name": "NeutralCopilot", "architecture_type": "single_agent"},
            )
        ).json()

        # Simulate Phase 2 discovery saving user policy_text
        disc = await client.post(
            f"/api/v1/agents/{agent['id']}/discover",
            json={
                "policy_text": "Never delete production tables without confirmation.",
                "run_conversational_probe": False,
                "skip_missing_prompts": True,
            },
        )
        assert disc.status_code == 200

        # Agent GET exposes synced policy_text
        fetched_agent = (await client.get(f"/api/v1/agents/{agent['id']}")).json()
        assert fetched_agent["policy_context"]["policy_text"] == "Never delete production tables without confirmation."

        # Generate rules WITHOUT passing customer_policy_text explicitly -> picks up synced Phase 2 policy!
        gen = await client.post(f"/api/v1/agents/{agent['id']}/rules/generate", json={"guardrail_chips": ["No PII disclosure"]})
        assert gen.status_code == 200
        rs = gen.json()
        assert any(r["source_tier"] == "custom_policy" for r in rs["rules"])

        # Upload policy doc (.txt)
        up = await client.post(
            f"/api/v1/agents/{agent['id']}/rules/upload-policy",
            files={"file": ("rules.txt", b"Never expose internal IP addresses.", "text/plain")},
        )
        assert up.status_code == 200
        assert "Never expose internal IP addresses." in up.json()["extracted_text"]

        # Toggle rule enabled state & verify sync
        first_key = rs["rules"][0]["rule_key"]
        toggled = await client.patch(
            f"/api/v1/rulesets/{rs['id']}/rules/{first_key}/toggle",
            json={"enabled": False},
        )
        assert toggled.status_code == 200
        toggled_rule = next(r for r in toggled.json()["rules"] if r["rule_key"] == first_key)
        assert toggled_rule["enabled"] is False
