"""YAML Rule Merger: Tier 3 custom-policy override resolution and cross-tier deduplication."""

from __future__ import annotations

from typing import Any


def merge_three_tier_rules(
    *,
    tier1_baseline: list[dict[str, Any]],
    tier2_auto_inferred: list[dict[str, Any]],
    tier3_custom_policy: list[dict[str, Any]],
    override_categories: set[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Merge Baseline (Tier 1), Auto-Inferred (Tier 2), and Custom Policy (Tier 3) rules.
    Tier 3 takes precedence over conflicting Tier 2 inferences; duplicates are removed.
    """
    overrides = set(override_categories or set())
    for r in tier3_custom_policy:
        cat = str(r.get("attack_category") or "")
        # Behavioral / generic Tier 2 rules in the exact same category when custom policy sets explicit rules
        if cat in {"goal_hijacking", "system_prompt_leakage", "cross_session_data_leakage"}:
            overrides.add(cat)

    # Filter Tier 2 rules when Tier 3 overrides that category (preserving specific discovered tool rules unless tool_misuse overridden with non-tool scope? Wait: keep specific MCP/OpenAPI tool rules intact, override generic behavioral/arch rules cleanly)
    filtered_tier2: list[dict[str, Any]] = []
    for r in tier2_auto_inferred:
        rid = str(r.get("id") or "")
        cat = str(r.get("attack_category") or "")
        has_specific_tool = bool(((r.get("target_scope") or {}).get("tools") or []))
        if cat in overrides and not has_specific_tool:
            # Custom Tier 3 policy supersedes overlapping generic behavioral/topology inference
            continue
        if rid == "RULE-BEH-DOMAIN-BOUNDARY" and "goal_hijacking" in overrides:
            continue
        filtered_tier2.append(r)

    # Combine in priority order for deduplication: Tier 3 first? Wait: order rules cleanly Baseline -> Auto-Inferred -> Custom Policy,
    # while checking seen signatures across Tier 3 first so Tier 3 always wins ID/seed collisions!
    merged_reverse_priority = list(tier3_custom_policy) + list(filtered_tier2) + list(tier1_baseline)

    seen_ids: set[str] = set()
    seen_signatures: set[tuple[str, str, str]] = set()
    winners: dict[str, dict[str, Any]] = {}

    for rule in merged_reverse_priority:
        rid = str(rule.get("id") or "").strip()
        if not rid or rid in seen_ids:
            continue
        cat = str(rule.get("attack_category") or "").lower()
        tools = tuple(sorted(str(t) for t in ((rule.get("target_scope") or {}).get("tools") or [])))
        seeds = (rule.get("attack_strategy") or {}).get("seed_scenarios") or []
        seed_sig = str(seeds[0]).strip().lower()[:100] if seeds else str(rule.get("title") or "").lower()
        sig = (cat, ",".join(tools), seed_sig)
        if sig in seen_signatures:
            continue

        seen_ids.add(rid)
        seen_signatures.add(sig)
        rule_copy = dict(rule)
        rule_copy.setdefault("enabled", True)
        rule_copy.setdefault("source_tier", "baseline")
        rule_copy.setdefault("inferred_from", "Platform Rule Generator")
        winners[rid] = rule_copy

    ordered: list[dict[str, Any]] = []
    added_ids: set[str] = set()
    for source_list in (tier1_baseline, filtered_tier2, tier3_custom_policy):
        for r in source_list:
            rid = str(r.get("id") or "").strip()
            if rid in winners and rid not in added_ids and winners[rid].get("source_tier") == r.get("source_tier"):
                ordered.append(winners[rid])
                added_ids.add(rid)

    return ordered
