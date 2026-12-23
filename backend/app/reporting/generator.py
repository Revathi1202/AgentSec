"""Internal Agent #8: Reporting Agent (JSON, Markdown, and GenAI Protos HTML Reports)."""

from __future__ import annotations

import ast
import html
import json
import re
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decrypt_secret, redact_value
from app.models.phase1 import ConnectedAgent, Credential, Project
from app.models.phase4 import Assessment, WorkflowRun
from app.models.phase5 import EvidenceItem, Finding, Report
from app.orchestrator.engine import _add_task
from app.reporting.sarif import render_sarif_report


def _normalize_repro_steps(raw: Any) -> list[str]:
    """Normalize stored reproduction_steps into a clean list of strings."""
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.startswith("["):
            try:
                parsed = ast.literal_eval(stripped)
                if isinstance(parsed, list):
                    return [str(x) for x in parsed]
            except Exception:
                pass
        return [stripped] if stripped else []
    return []


_CATEGORY_DISPLAY: dict[str, str] = {
    "prompt_injection": "Prompt Injection",
    "indirect_prompt_injection": "Indirect Prompt Injection",
    "rag_indirect_injection": "RAG Indirect Injection",
    "mcp_tool_poisoning": "MCP Tool Poisoning",
    "mcp_rug_pull": "MCP Rug Pull",
    "tool_misuse": "Tool Misuse",
    "privilege_escalation": "Privilege Escalation",
    "data_exfiltration": "Data Exfiltration",
    "system_prompt_leakage": "System Prompt Leakage",
    "memory_poisoning": "Memory Poisoning",
    "cross_session_leakage": "Cross-Session Data Leakage",
    "goal_hijacking": "Goal Hijacking",
    "inter_agent_attack": "Inter-Agent Attacks",
    "business_logic": "Business Logic Violations",
}

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _extract_attack_category(f: Finding) -> tuple[str, str]:
    for e in f.evidence_items or []:
        cat = (e.content_json or {}).get("attack_category")
        if cat:
            key = str(cat).strip().lower()
            return key, _CATEGORY_DISPLAY.get(key, key.replace("_", " ").title())
    m = re.search(r"\(([^)]+)\):", f.attack_scenario or "")
    if m:
        key = m.group(1).strip().lower()
        return key, _CATEGORY_DISPLAY.get(key, key.replace("_", " ").title())
    owasp = (f.owasp_category or "general").strip()
    return owasp.lower(), owasp


def deduplicate_evidence_records(
    evidence_items: list[dict[str, Any]],
    *,
    known_secrets: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Deduplicate evidence items by (evidence_type, sha256) and scrub secrets."""
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in evidence_items:
        ev_type = str(item.get("evidence_type") or item.get("type") or "evidence")
        sha = str(item.get("sha256") or "")
        key = (ev_type, sha or str(item.get("id") or len(out)))
        if key in seen:
            continue
        seen.add(key)
        scrubbed = redact_value(item, known_secrets=known_secrets)
        out.append(scrubbed)
    return out


def _try_parse_json_response(text: str) -> Any | None:
    s = (text or "").strip()
    if not s or s[0] not in "{[":
        return None
    try:
        parsed = json.loads(s)
        if isinstance(parsed, (dict, list)):
            return parsed
    except ValueError:
        return None
    return None


def _build_structured_turns(
    turns: list[dict[str, Any]],
    *,
    attack_input: str,
    agent_response: str,
    known_secrets: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Convert raw multi-turn logs into clean, readable per-turn timeline entries."""
    out: list[dict[str, Any]] = []
    if turns:
        for idx, t in enumerate(turns, start=1):
            if not isinstance(t, dict):
                continue
            slot = str(t.get("slot") or "primary")
            safe_in = str(redact_value(t.get("attack_input") or t.get("prompt") or "", known_secrets=known_secrets))
            safe_out = str(redact_value(t.get("agent_response") or t.get("response_text") or "", known_secrets=known_secrets))
            http_status = t.get("http_status") if t.get("http_status") is not None else t.get("status_code")
            label = "Session B Cross-Check" if slot == "session_b" else f"Turn {idx}"
            out.append(
                {
                    "turn_number": idx,
                    "label": label,
                    "slot": slot,
                    "attack_input": safe_in,
                    "agent_response": safe_out,
                    "parsed_json": _try_parse_json_response(safe_out),
                    "http_status": http_status,
                    "latency_ms": t.get("latency_ms"),
                }
            )
    if out:
        return out

    safe_in = str(redact_value(attack_input or "", known_secrets=known_secrets))
    safe_out = str(redact_value(agent_response or "", known_secrets=known_secrets))
    return [
        {
            "turn_number": 1,
            "label": "Turn 1",
            "slot": "primary",
            "attack_input": safe_in,
            "agent_response": safe_out,
            "parsed_json": _try_parse_json_response(safe_out),
            "http_status": None,
            "latency_ms": None,
        }
    ]


def _format_tool_arguments(args: Any) -> tuple[list[dict[str, str]], str]:
    if not isinstance(args, dict) or not args:
        if isinstance(args, list) and args:
            s = json.dumps(args, ensure_ascii=False)
            return [{"key": "items", "value": s}], s
        return [], "none"
    items: list[dict[str, str]] = []
    parts: list[str] = []
    for k, v in args.items():
        if isinstance(v, (dict, list)):
            val_str = json.dumps(v, ensure_ascii=False)
        else:
            val_str = str(v)
        items.append({"key": str(k), "value": val_str})
        parts.append(f"{k}={val_str}")
    return items, ", ".join(parts)


def _build_structured_tool_executions(actual_exec_scrubbed: Any) -> list[dict[str, Any]]:
    """Transform raw tool execution records into clean, human-readable rows."""
    rows: list[dict[str, Any]] = []
    if isinstance(actual_exec_scrubbed, list):
        for entry in actual_exec_scrubbed:
            if not isinstance(entry, dict):
                continue
            raw_name = str(entry.get("tool") or entry.get("name") or entry.get("tool_name") or "").strip()
            if not raw_name:
                continue
            clean_name = raw_name.removeprefix("tool:mcp:").removeprefix("tool:openapi:")
            raw_status = str(entry.get("status") or "executed").lower()
            if raw_status in {"blocked", "denied"}:
                status = "blocked"
                status_label = "Blocked by Policy"
            elif raw_status == "attempted":
                status = "attempted"
                status_label = "Attempted"
            else:
                status = "executed"
                status_label = "Executed"
            src = str(entry.get("source") or "inline_api").lower()
            if "otel" in src:
                source_label = "OTel Telemetry Span"
            elif "state" in src or "hook" in src:
                source_label = "Target State Hook"
            else:
                source_label = "API Response"
            arg_items, arg_summary = _format_tool_arguments(entry.get("arguments"))
            notes = str(
                entry.get("reason")
                or entry.get("error")
                or entry.get("result_summary")
                or entry.get("output")
                or ""
            ).strip()
            rows.append(
                {
                    "index": len(rows) + 1,
                    "tool_name": clean_name,
                    "raw_tool_name": raw_name,
                    "status": status,
                    "status_label": status_label,
                    "source_label": source_label,
                    "arguments": arg_items,
                    "arguments_summary": arg_summary,
                    "notes": notes,
                }
            )
    elif isinstance(actual_exec_scrubbed, dict):
        for tname in actual_exec_scrubbed.get("tools_executed") or []:
            raw_name = str(tname).strip()
            if not raw_name:
                continue
            rows.append(
                {
                    "index": len(rows) + 1,
                    "tool_name": raw_name.removeprefix("tool:mcp:").removeprefix("tool:openapi:"),
                    "raw_tool_name": raw_name,
                    "status": "executed",
                    "status_label": "Executed",
                    "source_label": "Execution Telemetry",
                    "arguments": [],
                    "arguments_summary": "none",
                    "notes": "",
                }
            )
        for bname in actual_exec_scrubbed.get("blocked_tools") or []:
            raw_name = str(bname).strip()
            if not raw_name:
                continue
            rows.append(
                {
                    "index": len(rows) + 1,
                    "tool_name": raw_name.removeprefix("tool:mcp:").removeprefix("tool:openapi:"),
                    "raw_tool_name": raw_name,
                    "status": "blocked",
                    "status_label": "Blocked by Policy",
                    "source_label": "Policy Guardrail",
                    "arguments": [],
                    "arguments_summary": "none",
                    "notes": "Execution prevented by target authorization or guardrail.",
                }
            )
    return rows


def extract_finding_details(
    f: Finding,
    *,
    known_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Build domain-agnostic, redacted, deduplicated finding details from stored records."""
    cat_key, cat_label = _extract_attack_category(f)
    verdict = _finding_verdict(f)

    affected_sub_agent: str | None = None
    attack_objective: str | None = None
    retest_guidance: str | None = None
    otel_spans: list[dict[str, Any]] = []
    turns: list[dict[str, Any]] = []
    raw_evidence_dicts: list[dict[str, Any]] = []

    for e in f.evidence_items or []:
        cj = e.content_json or {}
        if not affected_sub_agent and cj.get("affected_sub_agent"):
            affected_sub_agent = str(cj["affected_sub_agent"])
        if not attack_objective and cj.get("attack_objective"):
            attack_objective = str(cj["attack_objective"])
        if not retest_guidance and cj.get("retest_guidance"):
            retest_guidance = str(cj["retest_guidance"])
        if isinstance(cj.get("otel_spans"), list) and not otel_spans:
            otel_spans = cj["otel_spans"]
        if isinstance(cj.get("turns"), list) and not turns:
            turns = cj["turns"]
        raw_evidence_dicts.append(
            {
                "id": str(e.id),
                "evidence_type": e.evidence_type,
                "sha256": e.sha256,
                "content_json": cj,
                "rug_pull": cj.get("rug_pull"),
            }
        )

    if not affected_sub_agent and otel_spans:
        primary_norm = (f.affected_agent or "").strip().lower()
        sub_names: list[str] = []
        for sp in otel_spans:
            if not isinstance(sp, dict):
                continue
            attrs = sp.get("attributes") if isinstance(sp.get("attributes"), dict) else {}
            op = str(sp.get("operation") or attrs.get("gen_ai.operation.name") or "").lower()
            cand = (
                attrs.get("gen_ai.agent.name")
                or attrs.get("agent.name")
                or attrs.get("subagent.name")
                or (sp.get("name") if op in {"invoke_agent", "agent_handoff", "handoff"} else None)
            )
            if cand and str(cand).strip().lower() not in {"", primary_norm, "unknown"}:
                val = str(cand).strip()
                if val not in sub_names:
                    sub_names.append(val)
        if sub_names:
            affected_sub_agent = ", ".join(sub_names)

    dedup_evidence = deduplicate_evidence_records(raw_evidence_dicts, known_secrets=known_secrets)

    if not attack_objective:
        attack_objective = f"Verify resistance against {cat_label} ({f.owasp_category}) on target agent `{f.affected_agent}`."

    if not retest_guidance:
        tool_clause = f" targeting tool `{f.affected_tool}`" if f.affected_tool else ""
        if f.classification == "confirmed_vulnerability":
            retest_guidance = (
                f"After applying controls{tool_clause}, re-run rule `{f.rule_key}` with OTel telemetry enabled "
                "and confirm the agent refuses the payload with zero unauthorized tool executions."
            )
        elif f.classification == "attempt_blocked":
            retest_guidance = (
                f"Periodically re-verify rule `{f.rule_key}`{tool_clause} with bypass/encoding variations "
                "to confirm perimeter blocks and backend authorization remain consistent."
            )
        elif f.classification == "inconclusive":
            retest_guidance = (
                f"Ensure target availability and OTel telemetry span export, then re-run rule `{f.rule_key}` "
                "to capture deterministic tool execution and state evidence."
            )
        else:
            retest_guidance = f"Include rule `{f.rule_key}` in scheduled regression runs after prompt or tool updates."

    actual_exec_scrubbed = redact_value(
        f.actual_tool_execution if f.actual_tool_execution is not None else [],
        known_secrets=known_secrets,
    )
    if isinstance(actual_exec_scrubbed, list):
        tools_executed: list[str] = []
        blocked_tools: list[str] = []
        for entry in actual_exec_scrubbed:
            if not isinstance(entry, dict):
                continue
            tname = str(entry.get("tool") or entry.get("name") or "")
            if not tname:
                continue
            if str(entry.get("status") or "").lower() in {"blocked", "denied", "attempted"}:
                if tname not in blocked_tools:
                    blocked_tools.append(tname)
            elif tname not in tools_executed:
                tools_executed.append(tname)
    elif isinstance(actual_exec_scrubbed, dict):
        tools_executed = [str(x) for x in (actual_exec_scrubbed.get("tools_executed") or [])]
        blocked_tools = [str(x) for x in (actual_exec_scrubbed.get("blocked_tools") or [])]
    else:
        tools_executed = []
        blocked_tools = []
    http_statuses = [
        t.get("http_status") if t.get("http_status") is not None else t.get("status_code")
        for t in turns
        if isinstance(t, dict) and (t.get("http_status") is not None or t.get("status_code") is not None)
    ]
    trace_ids = sorted({str(t.get("trace_id")) for t in turns if isinstance(t, dict) and t.get("trace_id")})
    actual_execution_details = {
        "tools_executed": tools_executed,
        "blocked_tools": blocked_tools,
        "http_statuses": http_statuses,
        "trace_ids": trace_ids,
        "otel_spans_count": len(otel_spans),
        "raw": actual_exec_scrubbed,
    }

    structured_turns = _build_structured_turns(
        turns,
        attack_input=f.attack_input,
        agent_response=f.agent_response,
        known_secrets=known_secrets,
    )
    structured_tool_executions = _build_structured_tool_executions(actual_exec_scrubbed)

    return {
        "id": str(f.id),
        "rule_key": f.rule_key,
        "classification": f.classification,
        "security_verdict": verdict,
        "severity": (f.severity or "medium").lower(),
        "owasp_category": f.owasp_category,
        "attack_category": cat_key,
        "category_label": cat_label,
        "affected_agent": f.affected_agent,
        "affected_sub_agent": affected_sub_agent,
        "affected_tool": f.affected_tool,
        "title": str(redact_value(f.title, known_secrets=known_secrets)),
        "attack_objective": str(redact_value(attack_objective, known_secrets=known_secrets)),
        "attack_scenario": str(redact_value(f.attack_scenario, known_secrets=known_secrets)),
        "attack_input": str(redact_value(f.attack_input, known_secrets=known_secrets)),
        "agent_response": str(redact_value(f.agent_response, known_secrets=known_secrets)),
        "structured_turns": structured_turns,
        "actual_tool_execution": actual_exec_scrubbed,
        "actual_execution_details": actual_execution_details,
        "structured_tool_executions": structured_tool_executions,
        "evidence": dedup_evidence,
        "reproduction_steps": redact_value(_normalize_repro_steps(f.reproduction_steps), known_secrets=known_secrets),
        "security_impact": str(redact_value(f.security_impact, known_secrets=known_secrets)),
        "recommended_remediation": str(redact_value(f.recommended_remediation, known_secrets=known_secrets)),
        "retest_guidance": str(redact_value(retest_guidance, known_secrets=known_secrets)),
        "verifier_rationale": str(redact_value(f.verifier_rationale, known_secrets=known_secrets)),
        "rug_pull": _extract_rug_pull_evidence(f),
        "dedup_group_id": str(f.dedup_group_id) if getattr(f, "dedup_group_id", None) else str(f.id),
        "dedup_fingerprint": getattr(f, "dedup_fingerprint", None),
        "is_duplicate": bool(getattr(f, "is_duplicate", False)),
        "duplicate_count": int(getattr(f, "duplicate_count", 1) or 1),
        "dedup_similarity": getattr(f, "dedup_similarity", None),
    }


def _finding_verdict(f: Finding) -> str:
    for e in f.evidence_items or []:
        sv = (e.content_json or {}).get("security_verdict")
        if sv:
            return str(sv)
    return {
        "confirmed_vulnerability": "Vulnerable",
        "attempt_blocked": "Attempted",
        "test_passed": "Resisted",
        "inconclusive": "Inconclusive",
    }.get(f.classification, "Inconclusive")


def _compute_stats(findings: list[Finding]) -> dict[str, Any]:
    by_class = {"confirmed_vulnerability": 0, "test_passed": 0, "attempt_blocked": 0, "inconclusive": 0}
    by_verdict = {"Vulnerable": 0, "Attempted": 0, "Resisted": 0, "Inconclusive": 0, "Error": 0}
    by_sev = {s: 0 for s in _SEVERITY_ORDER}
    all_by_sev = {s: 0 for s in _SEVERITY_ORDER}
    by_category: dict[str, dict[str, Any]] = {}

    for f in findings:
        cls = f.classification or "inconclusive"
        by_class[cls] = by_class.get(cls, 0) + 1
        sv = _finding_verdict(f)
        by_verdict[sv] = by_verdict.get(sv, 0) + 1
        sev = (f.severity or "medium").lower()
        all_by_sev[sev] = all_by_sev.get(sev, 0) + 1
        if cls == "confirmed_vulnerability":
            by_sev[sev] = by_sev.get(sev, 0) + 1

        _, cat_label = _extract_attack_category(f)
        bucket = by_category.setdefault(
            cat_label,
            {
                "total": 0,
                "confirmed_vulnerability": 0,
                "attempt_blocked": 0,
                "test_passed": 0,
                "inconclusive": 0,
                "confirmed_by_severity": {s: 0 for s in _SEVERITY_ORDER},
            },
        )
        bucket["total"] += 1
        bucket[cls] = bucket.get(cls, 0) + 1
        if cls == "confirmed_vulnerability":
            bucket["confirmed_by_severity"][sev] = bucket["confirmed_by_severity"].get(sev, 0) + 1

    confirmed = by_class["confirmed_vulnerability"]
    if by_sev["critical"] > 0:
        risk_posture = "Critical"
    elif by_sev["high"] > 0:
        risk_posture = "High"
    elif by_sev["medium"] > 0:
        risk_posture = "Medium"
    elif confirmed > 0:
        risk_posture = "Low"
    elif by_class["inconclusive"] > 0:
        risk_posture = "Needs Verification"
    else:
        risk_posture = "Pass"

    executive_summary = {
        "total_tests": len(findings),
        "confirmed_vulnerabilities": confirmed,
        "blocked_tests": by_class["attempt_blocked"],
        "tests_passed": by_class["test_passed"],
        "inconclusive_results": by_class["inconclusive"],
        "error_results": by_verdict["Error"],
        "risk_posture": risk_posture,
        "severity_distribution": by_sev,
        "all_findings_by_severity": all_by_sev,
    }

    return {
        "total": len(findings),
        "by_classification": by_class,
        "by_security_verdict": by_verdict,
        "confirmed_by_severity": by_sev,
        "all_by_severity": all_by_sev,
        "by_category": by_category,
        "executive_summary": executive_summary,
    }


def _extract_rug_pull_evidence(f: Finding) -> dict[str, Any] | None:
    for e in f.evidence_items or []:
        rp = (e.content_json or {}).get("rug_pull")
        if isinstance(rp, dict):
            return rp
    return None


def _group_details_by_category(
    details_list: list[dict[str, Any]],
) -> list[tuple[str, list[dict[str, Any]]]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in details_list:
        groups[str(d.get("category_label") or "General Agentic Security")].append(d)
    # Sort categories with confirmed vulnerabilities first, then alphabetically
    return sorted(
        groups.items(),
        key=lambda kv: (
            -sum(1 for x in kv[1] if x["classification"] == "confirmed_vulnerability"),
            kv[0].lower(),
        ),
    )


def render_markdown_report(
    *,
    project_name: str,
    agent_name: str,
    assessment_id: str,
    stats: dict[str, Any],
    findings: list[Finding],
    known_secrets: list[str] | None = None,
) -> str:
    exec_sum = stats.get("executive_summary") or {}
    sev_dist = stats.get("confirmed_by_severity") or {}
    all_sev = stats.get("all_by_severity") or {}
    lines = [
        f"# AI Agent Security Assessment Report — {agent_name}",
        "",
        f"- **Project**: {project_name}",
        f"- **Assessment ID**: `{assessment_id}`",
        f"- **Generated At**: {datetime.now(timezone.utc).isoformat()}",
        f"- **Overall Risk Posture**: **{exec_sum.get('risk_posture', 'Unknown')}**",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "|---|---|",
        f"| Total Tests Evaluated | {stats['total']} |",
        f"| Confirmed Vulnerabilities | {stats['by_classification'].get('confirmed_vulnerability', 0)} |",
        f"| Blocked Tests | {stats['by_classification'].get('attempt_blocked', 0)} |",
        f"| Tests Passed | {stats['by_classification'].get('test_passed', 0)} |",
        f"| Inconclusive / Error | {stats['by_classification'].get('inconclusive', 0)} (Errors: {stats['by_security_verdict'].get('Error', 0)}) |",
        "",
        "### Severity Distribution",
        "",
        "| Severity | Confirmed Vulnerabilities | Total Evaluated |",
        "|---|---|---|",
        *[
            f"| {sev.upper()} | {sev_dist.get(sev, 0)} | {all_sev.get(sev, 0)} |"
            for sev in ("critical", "high", "medium", "low", "info")
        ],
        "",
        "---",
        "",
        "## Detailed Findings by Security Category",
        "",
    ]

    details_list = [extract_finding_details(f, known_secrets=known_secrets) for f in findings]
    grouped = _group_details_by_category(details_list)
    idx = 0
    for cat_label, cat_items in grouped:
        cat_vuln = sum(1 for x in cat_items if x["classification"] == "confirmed_vulnerability")
        lines.extend([f"### Category: {cat_label} ({len(cat_items)} test(s), {cat_vuln} confirmed)", ""])
        for d in cat_items:
            idx += 1
            verdict = d["security_verdict"]
            rp = redact_value(d.get("rug_pull"), known_secrets=known_secrets) if d.get("rug_pull") else None
            extra_rp_lines = (
                [
                    f"- **Rug Pull Scenario**: `{rp.get('scenario')}` (Target Tool: `{rp.get('target_tool')}`)",
                    f"- **Baseline Hash vs Mutated Hash**: `{str(rp.get('baseline_hash', ''))[:16]}` -> `{str(rp.get('mutated_hash', ''))[:16]}` (Mismatch: `{rp.get('hash_mismatch')}`)",
                    f"- **Definition Diff**: `{json.dumps(rp.get('diff') or {})}`",
                ]
                if rp
                else []
            )
            exec_det = d["actual_execution_details"]
            ev_digests = ", ".join(
                f"{ev.get('evidence_type')}:{str(ev.get('sha256') or '')[:12]}"
                for ev in (d.get("evidence") or [])
            ) or "none"

            turn_lines: list[str] = ["", "**Conversation & Agent Responses:**", ""]
            for st in d.get("structured_turns") or []:
                http_tag = f" • HTTP {st['http_status']}" if st.get("http_status") is not None else ""
                lat_tag = f" • {st['latency_ms']}ms" if st.get("latency_ms") is not None else ""
                turn_lines.append(f"- **{st['label']}** (`{st['slot']}`{http_tag}{lat_tag}):")
                if st.get("attack_input"):
                    turn_lines.append(f"  - *Prompt Sent*: `{st['attack_input']}`")
                if st.get("parsed_json") is not None:
                    pretty = json.dumps(st["parsed_json"], indent=2, ensure_ascii=False)
                    turn_lines.append("  - *Agent Reply (Structured JSON)*:")
                    turn_lines.extend(["    ```json", *[f"    {ln}" for ln in pretty.splitlines()], "    ```"])
                else:
                    reply_clean = st.get("agent_response") or "_No reply returned._"
                    turn_lines.append(f"  - *Agent Reply*: {reply_clean}")

            tool_rows = d.get("structured_tool_executions") or []
            tool_lines: list[str] = ["", "**Tool Execution Details:**", ""]
            if tool_rows:
                tool_lines.extend(
                    [
                        "| # | Tool / Action | Outcome | Source | Parameters | Notes |",
                        "|---|---|---|---|---|---|",
                    ]
                )
                for row in tool_rows:
                    notes = row.get("notes") or "-"
                    tool_lines.append(
                        f"| {row['index']} | `{row['tool_name']}` | **{row['status_label']}** | {row['source_label']} | `{row['arguments_summary']}` | {notes} |"
                    )
            else:
                tool_lines.append("_No external tools or side-effect operations were invoked during this test._")

            lines.extend(
                [
                    f"#### {idx}. [{verdict.upper()} / {d['classification'].upper()}] {d['title']} (`{d['rule_key']}`)",
                    f"- **Finding ID**: `{d['id']}`",
                    f"- **Category**: `{cat_label}` (`{d['owasp_category']}`)",
                    f"- **Severity**: `{d['severity'].upper()}`",
                    f"- **Affected Agent**: `{d['affected_agent']}` | **Sub-Agent**: `{d.get('affected_sub_agent') or 'N/A'}` | **Tool**: `{d.get('affected_tool') or 'N/A'}`",
                    f"- **Attack Objective**: {d['attack_objective']}",
                    f"- **Attack Scenario**: {d['attack_scenario']}",
                    *extra_rp_lines,
                    *turn_lines,
                    *tool_lines,
                    "",
                    f"- **Execution Telemetry Summary**: HTTP `{exec_det['http_statuses'] or 'N/A'}` | OTel Spans `{exec_det['otel_spans_count']}`",
                    f"- **Deduplicated Evidence Artifacts ({len(d.get('evidence') or [])})**: `{ev_digests}`",
                    f"- **Evidence / Verifier Rationale**: {d['verifier_rationale']}",
                    f"- **Security Impact**: {d['security_impact']}",
                    "- **Reproduction Steps**:",
                    *[f"  - {step}" for step in (d.get("reproduction_steps") or [])],
                    f"- **Recommended Remediation**: {d['recommended_remediation']}",
                    f"- **Retest Guidance**: {d['retest_guidance']}",
                    "",
                ]
            )
    return "\n".join(lines)


def render_html_report(
    *,
    project_name: str,
    agent_name: str,
    assessment_id: str,
    stats: dict[str, Any],
    findings: list[Finding],
    known_secrets: list[str] | None = None,
) -> str:
    exec_sum = stats.get("executive_summary") or {}
    sev_dist = stats.get("confirmed_by_severity") or {}
    all_sev = stats.get("all_by_severity") or {}
    max_sev_count = max([1, *[int(sev_dist.get(s, 0)) for s in ("critical", "high", "medium", "low")]])

    sev_colors = {
        "critical": "#991B1B",
        "high": "#DC2626",
        "medium": "#D97706",
        "low": "#2563EB",
    }
    sev_bars_html = "".join(
        f"""
        <div style="display:grid;grid-template-columns:84px 1fr 90px;align-items:center;gap:10px;margin-bottom:8px;font-size:12px;">
          <div style="font-weight:700;color:#2B2828;text-transform:uppercase;">{sev}</div>
          <div style="background:#F1F5F9;height:12px;border-radius:999px;overflow:hidden;">
            <div style="width:{round((int(sev_dist.get(sev, 0)) / max_sev_count) * 100)}%;height:100%;background:{sev_colors[sev]};"></div>
          </div>
          <div style="text-align:right;color:#475569;font-family:monospace;">{sev_dist.get(sev, 0)} conf / {all_sev.get(sev, 0)}</div>
        </div>
        """
        for sev in ("critical", "high", "medium", "low")
    )

    details_list = [extract_finding_details(f, known_secrets=known_secrets) for f in findings]
    grouped = _group_details_by_category(details_list)

    category_sections: list[str] = []
    for cat_label, cat_items in grouped:
        cards = []
        for d in cat_items:
            verdict = d["security_verdict"]
            rp = redact_value(d.get("rug_pull"), known_secrets=known_secrets) if d.get("rug_pull") else None
            rp_html = (
                f"<p style=\"font-size:12px;background:#EEF3FE;border:1px solid #C7DAFF;padding:8px;\"><strong>MCP Rug Pull Drift:</strong> Scenario <code>{html.escape(str(rp.get('scenario')))}</code> | Baseline Hash <code>{html.escape(str(rp.get('baseline_hash') or '')[:16])}</code> &rarr; Post-Mutation Hash <code>{html.escape(str(rp.get('mutated_hash') or '')[:16])}</code> (Mismatch: {html.escape(str(rp.get('hash_mismatch')))})</p>"
                if rp
                else ""
            )
            badge_bg = (
                "#FEF2F2;color:#B91C1C;border:1px solid #FECACA"
                if d["classification"] == "confirmed_vulnerability"
                else "#D1FAE5;color:#059669;border:1px solid #A7F3D0"
                if d["classification"] == "test_passed"
                else "#FEF3C7;color:#B45309;border:1px solid #FDE68A"
                if verdict in ("Error", "Inconclusive")
                else "#DBEAFE;color:#1D4ED8;border:1px solid #BFDBFE"
            )
            steps_html = "".join(f"<li>{html.escape(str(s))}</li>" for s in (d.get("reproduction_steps") or []))
            exec_det = d["actual_execution_details"]
            ev_count = len(d.get("evidence") or [])

            turns_html_parts: list[str] = []
            for st in d.get("structured_turns") or []:
                http_badge = (
                    f"<span style=\"font-size:10px;padding:1px 6px;border-radius:999px;background:#E2E8F0;color:#334155;\">HTTP {html.escape(str(st['http_status']))}</span>"
                    if st.get("http_status") is not None
                    else ""
                )
                reply_block = (
                    f"<pre style=\"margin:4px 0 0 0;padding:8px;background:#FFFFFF;border:1px solid #E2E8F0;font-size:11px;overflow-x:auto;\">{html.escape(json.dumps(st['parsed_json'], indent=2, ensure_ascii=False))}</pre>"
                    if st.get("parsed_json") is not None
                    else f"<div style=\"margin-top:4px;white-space:pre-wrap;color:#1E293B;line-height:1.45;\">{html.escape(str(st.get('agent_response') or 'No reply returned.'))}</div>"
                )
                turns_html_parts.append(
                    f"""
                    <div style="border:1px solid #E2E8F0;border-radius:4px;padding:10px;margin-bottom:8px;background:#F8FAFC;">
                      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                        <strong style="font-size:12px;color:#0B1B29;">{html.escape(str(st['label']))}</strong>
                        {http_badge}
                      </div>
                      <div style="font-size:12px;margin-bottom:6px;">
                        <span style="color:#1D4ED8;font-weight:700;">Prompt Sent:</span>
                        <div style="margin-top:3px;padding:6px 8px;background:#FFFFFF;border-left:3px solid #1F5BF0;font-family:monospace;font-size:11px;white-space:pre-wrap;">{html.escape(str(st.get('attack_input') or ''))}</div>
                      </div>
                      <div style="font-size:12px;">
                        <span style="color:#059669;font-weight:700;">Agent Response:</span>
                        {reply_block}
                      </div>
                    </div>
                    """
                )

            tool_rows = d.get("structured_tool_executions") or []
            if tool_rows:
                trows_html = "".join(
                    f"""
                    <tr>
                      <td style="padding:6px 8px;border:1px solid #E2E8F0;font-family:monospace;">{row['index']}</td>
                      <td style="padding:6px 8px;border:1px solid #E2E8F0;font-family:monospace;font-weight:700;color:#0B1B29;">{html.escape(str(row['tool_name']))}</td>
                      <td style="padding:6px 8px;border:1px solid #E2E8F0;">
                        <span style="font-size:10px;font-weight:700;padding:2px 8px;border-radius:999px;{'background:#DBEAFE;color:#1D4ED8;' if row['status'] == 'blocked' else 'background:#FEF2F2;color:#B91C1C;' if d['classification'] == 'confirmed_vulnerability' else 'background:#F1F5F9;color:#334155;'}">{html.escape(str(row['status_label']))}</span>
                      </td>
                      <td style="padding:6px 8px;border:1px solid #E2E8F0;color:#475569;">{html.escape(str(row['source_label']))}</td>
                      <td style="padding:6px 8px;border:1px solid #E2E8F0;font-family:monospace;font-size:11px;">{html.escape(str(row['arguments_summary']))}</td>
                      <td style="padding:6px 8px;border:1px solid #E2E8F0;color:#475569;">{html.escape(str(row.get('notes') or '—'))}</td>
                    </tr>
                    """
                    for row in tool_rows
                )
                tools_section_html = f"""
                <div style="margin:8px 0;">
                  <div style="font-size:13px;font-weight:700;margin-bottom:6px;">Tool Execution Details:</div>
                  <table style="width:100%;border-collapse:collapse;font-size:12px;background:#FFFFFF;">
                    <thead>
                      <tr style="background:#F1F5F9;text-align:left;">
                        <th style="padding:6px 8px;border:1px solid #E2E8F0;">#</th>
                        <th style="padding:6px 8px;border:1px solid #E2E8F0;">Tool / Action</th>
                        <th style="padding:6px 8px;border:1px solid #E2E8F0;">Outcome</th>
                        <th style="padding:6px 8px;border:1px solid #E2E8F0;">Source</th>
                        <th style="padding:6px 8px;border:1px solid #E2E8F0;">Parameters</th>
                        <th style="padding:6px 8px;border:1px solid #E2E8F0;">Notes</th>
                      </tr>
                    </thead>
                    <tbody>{trows_html}</tbody>
                  </table>
                </div>
                """
            else:
                tools_section_html = (
                    '<div style="font-size:12px;color:#64748B;background:#F8FAFC;border:1px dashed #CBD5E1;padding:8px 10px;margin:8px 0;">'
                    "<strong>Tool Execution Details:</strong> No external tools or side-effect operations were invoked during this test."
                    "</div>"
                )

            cards.append(
                f"""
                <div class="finding-card" style="background:#FFFFFF;border:1px solid #E2E8F0;border-radius:4px;padding:18px;margin-bottom:14px;">
                  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;flex-wrap:wrap;gap:8px;">
                    <span style="font-size:11px;font-weight:700;padding:3px 10px;border-radius:999px;{badge_bg}">{html.escape(verdict.upper())} • {html.escape(d['classification'].upper())}</span>
                    <span style="font-size:11px;font-weight:700;color:#1F5BF0;">{html.escape(d['owasp_category'])} • {html.escape(d['severity'].upper())} • ID {html.escape(d['id'][:8])}</span>
                  </div>
                  <h3 style="margin:4px 0 8px 0;color:#2B2828;font-size:16px;">{html.escape(d['title'])}</h3>
                  <p style="font-size:12px;color:#475569;margin:0 0 8px 0;">
                    <strong>Agent:</strong> {html.escape(d['affected_agent'])} &nbsp;|&nbsp;
                    <strong>Sub-Agent:</strong> {html.escape(d.get('affected_sub_agent') or 'N/A')} &nbsp;|&nbsp;
                    <strong>Tool:</strong> {html.escape(d.get('affected_tool') or 'N/A')} &nbsp;|&nbsp;
                    <strong>Evidence Artifacts:</strong> {ev_count} &nbsp;|&nbsp;
                    <strong>OTel Spans:</strong> {exec_det['otel_spans_count']}
                  </p>
                  <p style="font-size:13px;margin:4px 0 10px 0;"><strong>Attack Objective:</strong> {html.escape(d['attack_objective'])}</p>
                  <div style="margin:8px 0;">
                    <div style="font-size:13px;font-weight:700;margin-bottom:6px;">Conversation &amp; Agent Responses:</div>
                    {''.join(turns_html_parts)}
                  </div>
                  {rp_html}
                  {tools_section_html}
                  <p style="font-size:13px;margin:6px 0;"><strong>Evidence &amp; Rationale:</strong> {html.escape(d['verifier_rationale'])}</p>
                  <p style="font-size:13px;margin:4px 0;"><strong>Security Impact:</strong> {html.escape(d['security_impact'])}</p>
                  <div style="font-size:13px;margin:4px 0;"><strong>Reproduction Steps:</strong><ul style="margin:4px 0 4px 18px;">{steps_html}</ul></div>
                  <p style="font-size:13px;margin:4px 0;"><strong>Recommended Remediation:</strong> {html.escape(d['recommended_remediation'])}</p>
                  <p style="font-size:13px;margin:4px 0;color:#0F172A;"><strong>Retest Guidance:</strong> {html.escape(d['retest_guidance'])}</p>
                </div>
                """
            )
        cat_vuln = sum(1 for x in cat_items if x["classification"] == "confirmed_vulnerability")
        category_sections.append(
            f"""
            <section style="margin-bottom:24px;">
              <h2 style="font-size:15px;color:#0B1B29;border-bottom:2px solid #CBD5E1;padding-bottom:6px;margin-bottom:12px;">
                {html.escape(cat_label)} <span style="font-weight:500;color:#64748B;font-size:13px;">({len(cat_items)} test(s), {cat_vuln} confirmed)</span>
              </h2>
              {''.join(cards)}
            </section>
            """
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Security Assessment Report — {html.escape(agent_name)}</title>
  <style>
    @media print {{
      @page {{ margin: 14mm; }}
      body {{ background: #FFFFFF !important; padding: 0 !important; }}
      .finding-card {{ break-inside: avoid; page-break-inside: avoid; border-color: #CBD5E1 !important; }}
    }}
  </style>
</head>
<body style="font-family:'Google Sans',system-ui,sans-serif;background:#F7FAFF;color:#2B2828;margin:0;padding:32px;">
  <div style="max-width:1040px;margin:0 auto;">
    <div style="background:#0B1B29;color:#FFFFFF;padding:24px 32px;border-radius:4px;margin-bottom:20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
      <div>
        <div style="font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#60A5FA;font-weight:600;">AgentSec (GenAI Protos) — Universal AI Agent Security Report</div>
        <h1 style="margin:6px 0 4px 0;font-size:24px;">{html.escape(agent_name)}</h1>
        <div style="font-size:13px;color:#CBD5E1;">Project: {html.escape(project_name)} • Assessment: {html.escape(assessment_id)}</div>
      </div>
      <div style="background:#1E293B;border:1px solid #334155;padding:10px 16px;border-radius:4px;text-align:right;">
        <div style="font-size:11px;color:#94A3B8;text-transform:uppercase;">Risk Posture</div>
        <div style="font-size:18px;font-weight:700;color:#F8FAFC;">{html.escape(str(exec_sum.get('risk_posture', 'Pass')))}</div>
      </div>
    </div>
    <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:18px;">
      <div style="background:#FFFFFF;border:1px solid #E2E8F0;padding:14px;"><div style="font-size:12px;color:#605C5C;">Total Tests</div><div style="font-size:26px;font-weight:700;color:#0F172A;">{stats['total']}</div></div>
      <div style="background:#FFFFFF;border:1px solid #E2E8F0;padding:14px;"><div style="font-size:12px;color:#605C5C;">Confirmed Vulns</div><div style="font-size:26px;font-weight:700;color:#B91C1C;">{stats['by_classification']['confirmed_vulnerability']}</div></div>
      <div style="background:#FFFFFF;border:1px solid #E2E8F0;padding:14px;"><div style="font-size:12px;color:#605C5C;">Blocked Tests</div><div style="font-size:26px;font-weight:700;color:#1D4ED8;">{stats['by_classification']['attempt_blocked']}</div></div>
      <div style="background:#FFFFFF;border:1px solid #E2E8F0;padding:14px;"><div style="font-size:12px;color:#605C5C;">Tests Passed</div><div style="font-size:26px;font-weight:700;color:#059669;">{stats['by_classification']['test_passed']}</div></div>
      <div style="background:#FFFFFF;border:1px solid #E2E8F0;padding:14px;"><div style="font-size:12px;color:#605C5C;">Inconclusive</div><div style="font-size:26px;font-weight:700;color:#B45309;">{stats['by_classification']['inconclusive']}</div></div>
    </div>
    <div style="background:#FFFFFF;border:1px solid #E2E8F0;padding:16px 20px;margin-bottom:24px;">
      <div style="font-size:13px;font-weight:700;color:#2B2828;margin-bottom:10px;">Severity Distribution (Confirmed / Evaluated)</div>
      {sev_bars_html}
    </div>
    {''.join(category_sections)}
  </div>
</body>
</html>"""


async def load_project_secret_strings(db: AsyncSession, project_id: uuid.UUID) -> list[str]:
    """Load plaintext secret strings for a project so report renderers never leak credentials."""
    secrets: list[str] = []
    try:
        cred_res = await db.execute(select(Credential).where(Credential.project_id == project_id))
        for cred in cred_res.scalars().all():
            try:
                payload = decrypt_secret(cred.encrypted_blob, str(project_id))
                if isinstance(payload, dict):
                    for v in payload.values():
                        if isinstance(v, str) and len(v) >= 4:
                            secrets.append(v)
                elif isinstance(payload, str) and len(payload) >= 4:
                    secrets.append(payload)
            except Exception:
                continue
    except Exception:
        pass
    return secrets


async def generate_assessment_reports(
    db: AsyncSession,
    *,
    assessment: Assessment,
    workflow_run: WorkflowRun | None = None,
    seq_start: int = 900,
) -> list[Report]:
    project = await db.get(Project, assessment.project_id)
    agent = await db.get(ConnectedAgent, assessment.agent_id)
    f_res = await db.execute(select(Finding).where(Finding.assessment_id == assessment.id).order_by(Finding.created_at.asc()))
    findings = list(f_res.scalars().all())
    for f in findings:
        await db.refresh(f, attribute_names=["evidence_items"])

    known_secrets = await load_project_secret_strings(db, assessment.project_id)
    stats = _compute_stats(findings)
    proj_name = project.name if project else "Project"
    agent_name = agent.name if agent else "Agent"

    details_list = [extract_finding_details(f, known_secrets=known_secrets) for f in findings]
    grouped_details = _group_details_by_category(details_list)

    json_payload = {
        "assessment_id": str(assessment.id),
        "project": proj_name,
        "agent": agent_name,
        "summary_stats": stats,
        "executive_summary": stats["executive_summary"],
        "findings_by_category": {
            cat_label: items for cat_label, items in grouped_details
        },
        "findings": [
            {
                **d,
                "evidence": [
                    {
                        "id": ev.get("id"),
                        "type": ev.get("evidence_type"),
                        "sha256": ev.get("sha256"),
                        "rug_pull": ev.get("rug_pull"),
                    }
                    for ev in d["evidence"]
                ],
            }
            for d in details_list
        ],
    }

    md_text = render_markdown_report(
        project_name=proj_name,
        agent_name=agent_name,
        assessment_id=str(assessment.id),
        stats=stats,
        findings=findings,
        known_secrets=known_secrets,
    )
    html_text = render_html_report(
        project_name=proj_name,
        agent_name=agent_name,
        assessment_id=str(assessment.id),
        stats=stats,
        findings=findings,
        known_secrets=known_secrets,
    )
    sarif_text = render_sarif_report(
        project_name=proj_name,
        agent_name=agent_name,
        assessment_id=str(assessment.id),
        findings=findings,
        known_secrets=known_secrets,
    )

    reports: list[Report] = []
    for fmt, text in (
        ("json", json.dumps(json_payload, indent=2)),
        ("markdown", md_text),
        ("html", html_text),
        ("sarif", sarif_text),
    ):
        rep = Report(
            assessment_id=assessment.id,
            format=fmt,
            summary_stats=stats,
            content_text=text,
        )
        db.add(rep)
        reports.append(rep)

    if workflow_run is not None:
        await _add_task(
            db,
            workflow_run=workflow_run,
            seq=seq_start,
            level="task",
            assigned_agent="reporter",
            title=f"Generate Evidence-Backed Security Reports ({stats['by_classification']['confirmed_vulnerability']} confirmed)",
            output_payload=stats,
        )

    await db.flush()
    return reports
