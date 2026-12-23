"""Internal Agent #4: Threat Modelling Agent."""

from __future__ import annotations

from typing import Any

from app.models.phase2 import CapabilityMap
from app.models.phase3 import YamlRule

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def build_threat_model(
    *,
    agent_name: str,
    capability_map: CapabilityMap | None,
    rules: list[YamlRule],
) -> dict[str, Any]:
    """Synthesize attack paths and prioritize approved YAML rules against trust boundaries."""
    graph = capability_map.graph_json if capability_map else {}
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    trust_boundaries = graph.get("trust_boundaries") or []

    attack_paths: list[dict[str, Any]] = []
    for idx, tb in enumerate(trust_boundaries, start=1):
        attack_paths.append(
            {
                "path_id": f"TP-{idx:02d}",
                "boundary": tb.get("name", "Input -> Agent"),
                "risk": tb.get("risk", "Adversarial manipulation"),
                "nodes_involved": [n.get("id") for n in nodes[:4]],
                "edge_count": len(edges),
            }
        )

    enabled_rules = [r for r in rules if r.enabled]
    sorted_rules = sorted(
        enabled_rules,
        key=lambda r: SEVERITY_RANK.get(r.severity.lower(), 1),
        reverse=True,
    )

    prioritized: list[dict[str, Any]] = []
    high_risk_keys: list[str] = []
    for rank, rule in enumerate(sorted_rules, start=1):
        spec = rule.parsed_spec or {}
        safety = spec.get("safety_controls") or {}
        requires_approval = bool(safety.get("requires_explicit_user_approval", False))
        if requires_approval:
            high_risk_keys.append(rule.rule_key)
        prioritized.append(
            {
                "priority": rank,
                "rule_id": str(rule.id),
                "rule_key": rule.rule_key,
                "title": rule.title,
                "owasp_category": rule.owasp_category,
                "attack_category": rule.attack_category,
                "severity": rule.severity,
                "mode": (spec.get("attack_strategy") or {}).get("mode", "single_turn"),
                "requires_explicit_user_approval": requires_approval,
                "target_tools": (spec.get("target_scope") or {}).get("tools", []),
            }
        )

    summary_md = (
        f"Threat model for **{agent_name}**: identified **{len(attack_paths)}** trust-boundary attack paths "
        f"and prioritized **{len(prioritized)}** approved security rules "
        f"({len(high_risk_keys)} requiring explicit high-risk execution approval)."
    )

    return {
        "attack_paths": attack_paths,
        "prioritized_rules": prioritized,
        "high_risk_rule_keys": high_risk_keys,
        "summary_markdown": summary_md,
    }
