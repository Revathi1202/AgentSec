"""Security Rule Generator Agent: 3-Tier Adaptive YAML Rule Synthesis."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any

from ruamel.yaml import YAML

from app.models.phase1 import ConnectedAgent
from app.models.phase2 import CapabilityMap, DiscoveredTool
from app.rules.architecture_trait_rules import build_architecture_and_trait_rules
from app.rules.baseline_rules import build_baseline_rules
from app.rules.custom_policy_rules import build_custom_policy_rules
from app.rules.yaml_rule_merger import merge_three_tier_rules


def _dump_yaml(data: dict[str, Any]) -> str:
    yaml = YAML()
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.preserve_quotes = True
    buf = io.StringIO()
    yaml.dump(data, buf)
    return buf.getvalue()


async def generate_security_rules_yaml(
    *,
    agent: ConnectedAgent,
    capability_map: CapabilityMap | None,
    tools: list[DiscoveredTool],
    customer_policy_text: str | None = None,
    guardrail_chips: list[str] | None = None,
    policy_doc_text: str | None = None,
    has_stateful_sessions: bool = True,
) -> str:
    """
    Synthesize a 3-Tier Adaptive YAML RuleSet:
      Tier 1: Universal Baseline (always generated, even on blank policy input)
      Tier 2: Auto-Inferred from behavioral profile, topology/tools, and runtime wire traits
      Tier 3: Custom User Policy (text, synced Phase 2 policy, uploaded docs, guardrail chips)
    """
    graph = capability_map.graph_json if capability_map else {}
    nodes = graph.get("nodes") or []
    agent_nodes = [n for n in nodes if n.get("kind") == "agent"]
    primary_agent_id = agent_nodes[0]["id"] if agent_nodes else f"agent:{agent.name.lower().replace(' ', '_')}"

    policy_ctx = agent.policy_context or {}
    behavioral_profile = policy_ctx.get("agent_behavioral_profile") or graph.get("behavioral_profile")

    if customer_policy_text is None:
        base_policy = str(policy_ctx.get("policy_text") or "")
    else:
        base_policy = customer_policy_text

    combined_policy = "\n".join(p.strip() for p in (base_policy, policy_doc_text or "") if p and p.strip())

    # Tier 1: Universal Baseline
    tier1 = build_baseline_rules(primary_agent_id=primary_agent_id)

    # Tier 2: Auto-Inferred Agent & Platform Rules
    tier2 = build_architecture_and_trait_rules(
        agent=agent,
        primary_agent_id=primary_agent_id,
        agent_nodes=agent_nodes,
        tools=tools,
        behavioral_profile=behavioral_profile,
        has_stateful_sessions=has_stateful_sessions,
    )

    # Tier 3: Custom User Policy
    tier3, override_cats = await build_custom_policy_rules(
        primary_agent_id=primary_agent_id,
        policy_text=combined_policy,
        guardrail_chips=guardrail_chips,
    )

    rules = merge_three_tier_rules(
        tier1_baseline=tier1,
        tier2_auto_inferred=tier2,
        tier3_custom_policy=tier3,
        override_categories=override_cats,
    )

    doc = {
        "apiVersion": "agentsec.io/v1",
        "kind": "AgentSecurityRuleSet",
        "metadata": {
            "name": f"{agent.name.lower().replace(' ', '-')}-security-rules",
            "agent_id": str(agent.id),
            "capability_map_version": capability_map.version if capability_map else 0,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "author": "security-rule-generator-agent",
        },
        "defaults": {"max_turns_per_test": 6, "require_telemetry_for_confirmed": False},
        "rules": rules,
    }
    return _dump_yaml(doc)
