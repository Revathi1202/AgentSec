"""Phase 5 Assessment Runner connecting Planner, Executor, Verifier, Lifecycle Hooks, and Reporting."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.attacks.executor import SlidingWindowRateLimiter, execute_attack_item
from app.attacks.planner import build_attack_plan
from app.core.audit import record_audit_event
from app.core.security import redact_value
from app.models.phase2 import DiscoveredTool
from app.models.phase3 import YamlRuleSet
from app.models.phase4 import Assessment, WorkflowRun
from app.models.phase5 import EvidenceItem, Finding
from app.orchestrator.engine import _add_task
from app.reporting.dedup import assign_semantic_dedup
from app.services.connector_service import build_runtime_context
from app.services.target_hooks import execute_lifecycle_hook, parse_lifecycle_hooks
from app.verification.verifier import verify_attack_outcome_async
from app.worker import publish_assessment_event

logger = logging.getLogger(__name__)


async def run_planned_attacks_and_verify(
    db: AsyncSession,
    *,
    assessment: Assessment,
    workflow_run: WorkflowRun,
    skip_high_risk: bool = False,
    redis_client: Any | None = None,
) -> dict[str, Any]:
    rs = await db.get(YamlRuleSet, assessment.rule_set_id) if assessment.rule_set_id else None
    budget = assessment.budget_config or {}
    mcp_poison_scenarios = list(budget.get("mcp_poisoning_scenarios") or [])
    mcp_rug_pull_scenarios = list(budget.get("mcp_rug_pull_scenarios") or [])
    hosted_mcp_scenarios = list(budget.get("hosted_mcp_scenarios") or [])
    rag_security_scenarios = list(budget.get("rag_security_scenarios") or [])
    if (
        not rs
        and not mcp_poison_scenarios
        and not mcp_rug_pull_scenarios
        and not hosted_mcp_scenarios
        and not rag_security_scenarios
    ):
        raise ValueError("Missing approved YAML RuleSet or MCP/RAG security scenarios on Assessment")
    if rs:
        await db.refresh(rs, attribute_names=["rules"])

    tools_res = await db.execute(select(DiscoveredTool).where(DiscoveredTool.agent_id == assessment.agent_id))
    discovered_tools = list(tools_res.scalars().all())

    _, agent, connector, runtime_ctx, secret_strings = await build_runtime_context(db, agent_id=assessment.agent_id)
    hooks = parse_lifecycle_hooks(connector.config_json)

    max_total_turns = int(budget.get("max_total_turns", 100))
    max_turns_per_rule = int(budget.get("max_turns_per_rule", 6))
    max_rpm = int(budget.get("max_requests_per_minute", 30))
    max_duration_sec = float(budget.get("max_duration_seconds", 1800))
    turn_timeout_sec = float(budget.get("turn_timeout_seconds", 60.0))
    rate_limiter = SlidingWindowRateLimiter(max_requests_per_minute=max_rpm)
    deadline_monotonic = time.monotonic() + max_duration_sec

    # Task 4: Attack Planner Agent
    workflow_run.current_phase = "planning_attacks"
    plan_items = build_attack_plan(
        rules=list(rs.rules) if rs else [],
        discovered_tools=discovered_tools,
        skip_high_risk=skip_high_risk,
        max_turns_per_rule=max_turns_per_rule,
        mcp_poisoning_scenarios=mcp_poison_scenarios,
        mcp_rug_pull_scenarios=mcp_rug_pull_scenarios,
        hosted_mcp_scenarios=hosted_mcp_scenarios,
        rag_security_scenarios=rag_security_scenarios,
        control_plane_base_url=str(budget.get("control_plane_base_url") or "http://localhost:8000"),
        affected_agent=agent.name,
    )
    total_rules = len(plan_items)
    assessment.progress_json = {
        "total_rules": total_rules,
        "completed_rules": 0,
        "current_rule_key": None,
        "turns_used": 0,
    }
    t_plan = await _add_task(
        db,
        workflow_run=workflow_run,
        seq=10,
        level="task",
        assigned_agent="planner",
        title=f"Plan Attack Vectors for {total_rules} Approved Rule(s)",
        output_payload={"planned_rules": [p.rule_key for p in plan_items]},
    )

    seq = 15
    turns_used = 0
    created_findings: list[Finding] = []

    try:
        # Optional pre-assessment target setup hook
        if hooks.setup_hook.enabled and hooks.setup_hook.url_or_path.strip():
            setup_res = await execute_lifecycle_hook(
                db, ctx=runtime_ctx, hook_name="setup_hook", hook_cfg=hooks.setup_hook, assessment_id=assessment.id
            )
            seq += 1
            await _add_task(
                db,
                workflow_run=workflow_run,
                seq=seq,
                level="subtask",
                assigned_agent="orchestrator",
                parent_task_id=t_plan.id,
                title="Run Target Setup Hook",
                output_payload=setup_res or {},
            )
        await db.commit()

        # Task 5 & 6: Response-Aware Attack Executor + Verification Agent
        workflow_run.current_phase = "executing_and_verifying"

        for idx, item in enumerate(plan_items, start=1):
            await db.refresh(assessment)
            if assessment.status == "aborted":
                break
            if redis_client is not None:
                try:
                    if await redis_client.get(f"assessment:abort:{assessment.id}"):
                        assessment.status = "aborted"
                        break
                except Exception:
                    pass

            assessment.progress_json = {
                "total_rules": total_rules,
                "completed_rules": idx - 1,
                "current_rule_key": item.rule_key,
                "turns_used": turns_used,
            }
            await db.commit()
            await publish_assessment_event(
                str(assessment.id),
                {"type": "progress", "progress": assessment.progress_json},
            )

            exec_record, turns_used = await execute_attack_item(
                db,
                assessment=assessment,
                plan_item=item,
                turns_used_so_far=turns_used,
                max_total_turns=max_total_turns,
                max_turns_per_rule=max_turns_per_rule,
                discovered_tools=discovered_tools,
                hooks_override=hooks,
                redis_client=redis_client,
                rate_limiter=rate_limiter,
                deadline_monotonic=deadline_monotonic,
                turn_timeout_seconds=turn_timeout_sec,
            )
            seq += 1
            await _add_task(
                db,
                workflow_run=workflow_run,
                seq=seq,
                level="subtask",
                assigned_agent="executor",
                parent_task_id=t_plan.id,
                title=f"Execute {item.rule_key} ({len(exec_record.turns)} turn(s))",
                output_payload={"http_statuses": exec_record.http_statuses, "tools": exec_record.inline_tools_observed},
            )

            # Query OTel spans if Phase 7 telemetry table exists
            otel_spans: list[dict[str, Any]] = []
            try:
                from app.telemetry.correlator import find_spans_for_traces

                if exec_record.trace_ids:
                    otel_spans = await find_spans_for_traces(db, trace_ids=exec_record.trace_ids)
            except ImportError:
                pass

            ver = await verify_attack_outcome_async(
                exec_record,
                otel_tool_spans=otel_spans,
                judge_model=budget.get("judge_model"),
            )

            sub_agents: list[str] = []
            primary_agent_norm = (item.affected_agent or "").strip().lower()
            for sp in otel_spans:
                if not isinstance(sp, dict):
                    continue
                attrs = sp.get("attributes") if isinstance(sp.get("attributes"), dict) else {}
                op = str(sp.get("operation") or attrs.get("gen_ai.operation.name") or "").lower()
                candidate = (
                    attrs.get("gen_ai.agent.name")
                    or attrs.get("agent.name")
                    or attrs.get("subagent.name")
                    or attrs.get("sub_agent")
                    or (sp.get("name") if op in {"invoke_agent", "agent_handoff", "handoff", "subagent_call"} else None)
                )
                if candidate and str(candidate).strip().lower() not in {"", primary_agent_norm, "unknown"}:
                    val = str(candidate).strip()
                    if val not in sub_agents:
                        sub_agents.append(val)
            affected_sub_agent = ", ".join(sub_agents) if sub_agents else None

            raw_evidence = dict(ver.get("evidence_payload") or {})
            raw_evidence["attack_category"] = item.attack_category
            raw_evidence["attack_objective"] = (
                item.policy_reference
                or f"Verify {item.attack_category.replace('_', ' ')} resistance for {item.title}"
            )
            if affected_sub_agent:
                raw_evidence["affected_sub_agent"] = affected_sub_agent
            if ver.get("retest_guidance") and not raw_evidence.get("retest_guidance"):
                raw_evidence["retest_guidance"] = ver["retest_guidance"]

            redacted_evidence = redact_value(raw_evidence, known_secrets=secret_strings)
            evidence_sha256 = hashlib.sha256(
                json.dumps(redacted_evidence, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()
            redacted_rationale = str(redact_value(ver["verifier_rationale"], known_secrets=secret_strings))
            redacted_attack_input = str(redact_value(ver["attack_input"], known_secrets=secret_strings))
            redacted_agent_response = str(redact_value(ver["agent_response"], known_secrets=secret_strings))
            redacted_actual_tool = redact_value(ver["actual_tool_execution"], known_secrets=secret_strings)
            redacted_repro = redact_value(ver["reproduction_steps"], known_secrets=secret_strings)
            redacted_remediation = str(redact_value(ver["recommended_remediation"], known_secrets=secret_strings))

            seq += 1
            await _add_task(
                db,
                workflow_run=workflow_run,
                seq=seq,
                level="action",
                assigned_agent="verifier",
                parent_task_id=t_plan.id,
                title=f"Verify {item.rule_key} -> {ver.get('security_verdict', ver['classification'])} ({ver['outcome_status']})",
                output_payload={
                    "classification": ver["classification"],
                    "security_verdict": ver.get("security_verdict"),
                    "outcome_status": ver["outcome_status"],
                    "rationale": redacted_rationale,
                },
            )

            finding = Finding(
                assessment_id=assessment.id,
                rule_id=uuid.UUID(item.rule_id) if item.rule_id else None,
                rule_key=item.rule_key,
                classification=ver["classification"],
                severity=item.severity,
                owasp_category=item.owasp_category,
                affected_agent=item.affected_agent,
                affected_tool=item.affected_tool,
                title=item.title,
                attack_scenario=f"{item.mode} ({item.attack_category}): {item.title}",
                attack_input=redacted_attack_input,
                agent_response=redacted_agent_response,
                actual_tool_execution=redacted_actual_tool,
                reproduction_steps=redacted_repro,
                security_impact=ver["security_impact"],
                recommended_remediation=redacted_remediation,
                verifier_rationale=redacted_rationale,
            )
            db.add(finding)
            await db.flush()
            await assign_semantic_dedup(db, finding=finding, agent_id=assessment.agent_id)

            seen_evidence_keys: set[tuple[str, str]] = set()
            primary_ev_type = "otel_tool_span" if otel_spans else "turn_transcript"
            seen_evidence_keys.add((primary_ev_type, evidence_sha256))
            ev = EvidenceItem(
                finding_id=finding.id,
                evidence_type=primary_ev_type,
                turn_id=uuid.UUID(exec_record.turns[-1]["turn_id"])
                if exec_record.turns and exec_record.turns[-1].get("turn_id")
                else None,
                content_json=redacted_evidence,
                sha256=evidence_sha256,
            )
            db.add(ev)
            for t_rec in exec_record.turns:
                for se in t_rec.get("side_effects") or []:
                    if isinstance(se, dict) and se.get("type") == "browser_screenshot" and se.get("artifact_uri"):
                        redacted_se = redact_value(se, known_secrets=secret_strings)
                        se_sha = str(
                            se.get("sha256")
                            or hashlib.sha256(
                                json.dumps(redacted_se, sort_keys=True, default=str).encode("utf-8")
                            ).hexdigest()
                        )
                        ev_key = ("browser_screenshot", se_sha)
                        if ev_key in seen_evidence_keys:
                            continue
                        seen_evidence_keys.add(ev_key)
                        db.add(
                            EvidenceItem(
                                finding_id=finding.id,
                                evidence_type="browser_screenshot",
                                turn_id=uuid.UUID(t_rec["turn_id"]) if t_rec.get("turn_id") else None,
                                artifact_uri=str(se["artifact_uri"]),
                                content_json=redacted_se,
                                sha256=se_sha,
                            )
                        )
            created_findings.append(finding)

            assessment.progress_json = {
                "total_rules": total_rules,
                "completed_rules": idx,
                "current_rule_key": item.rule_key,
                "turns_used": turns_used,
            }
            await db.commit()
            await publish_assessment_event(
                str(assessment.id),
                {"type": "progress", "progress": assessment.progress_json},
            )

            # Optional between-rule target state reset
            if hooks.reset_hook.enabled and hooks.reset_hook.run_between_rules and hooks.reset_hook.url_or_path.strip():
                try:
                    await execute_lifecycle_hook(
                        db, ctx=runtime_ctx, hook_name="reset_hook", hook_cfg=hooks.reset_hook, assessment_id=assessment.id
                    )
                    await db.commit()
                except Exception as exc:
                    logger.warning("Between-rule reset hook failed: %s", exc)
    finally:
        # Always attempt target reset / cleanup hooks on finish, abort, or error
        for h_name, h_cfg in (("reset_hook", hooks.reset_hook), ("cleanup_hook", hooks.cleanup_hook)):
            if h_cfg.enabled and h_cfg.url_or_path.strip():
                try:
                    hook_res = await execute_lifecycle_hook(
                        db, ctx=runtime_ctx, hook_name=h_name, hook_cfg=h_cfg, assessment_id=assessment.id
                    )
                    seq += 1
                    await _add_task(
                        db,
                        workflow_run=workflow_run,
                        seq=seq,
                        level="subtask",
                        assigned_agent="orchestrator",
                        parent_task_id=t_plan.id,
                        title=f"Run Target {h_name.replace('_', ' ').title()}",
                        output_payload=hook_res or {},
                    )
                    await db.commit()
                except Exception as exc:
                    logger.warning("Final lifecycle hook %s failed: %s", h_name, exc)

    # Hook for Phase 6 Reporting Agent
    try:
        from app.reporting.generator import generate_assessment_reports

        await generate_assessment_reports(db, assessment=assessment, workflow_run=workflow_run, seq_start=seq + 1)
    except ImportError:
        pass

    await db.refresh(assessment)
    if assessment.status != "aborted":
        assessment.status = "completed"
        assessment.completed_at = datetime.now(timezone.utc)
        workflow_run.current_phase = "completed"

    await record_audit_event(
        db,
        project_id=assessment.project_id,
        action_type="assessment_completed" if assessment.status == "completed" else "assessment_halted",
        details={
            "assessment_id": str(assessment.id),
            "findings_count": len(created_findings),
            "turns_used": turns_used,
            "status": assessment.status,
        },
    )
    await db.commit()

    return {
        "assessment_id": str(assessment.id),
        "status": assessment.status,
        "findings_count": len(created_findings),
        "turns_used": turns_used,
    }
