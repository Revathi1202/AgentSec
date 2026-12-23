"""Internal Agent #1: Main Orchestrator Agent (PentAGI-inspired durable state machine)."""

from __future__ import annotations

import asyncio
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import ConnectorNeedsInputError
from app.core.audit import record_audit_event
from app.models.phase1 import ConnectedAgent, PendingUserInput, Project
from app.models.phase2 import CapabilityMap
from app.models.phase3 import YamlRuleSet
from app.models.phase4 import Assessment, ThreatModel, WorkflowRun, WorkflowTask
from app.orchestrator.threat_modeller import build_threat_model
from app.services.connector_service import create_pending_input


class AssessmentEventBus:
    """In-process pub-sub for streaming live WorkflowTask events over SSE."""

    def __init__(self) -> None:
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = defaultdict(list)

    def subscribe(self, assessment_id: str) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._subscribers[assessment_id].append(q)
        return q

    def unsubscribe(self, assessment_id: str, q: asyncio.Queue[dict[str, Any]]) -> None:
        if assessment_id in self._subscribers and q in self._subscribers[assessment_id]:
            self._subscribers[assessment_id].remove(q)

    async def publish(self, assessment_id: str, event: dict[str, Any]) -> None:
        for q in list(self._subscribers.get(assessment_id, [])):
            await q.put(event)


event_bus = AssessmentEventBus()


async def _add_task(
    db: AsyncSession,
    *,
    workflow_run: WorkflowRun,
    seq: int,
    level: str,
    assigned_agent: str,
    title: str,
    status: str = "completed",
    parent_task_id: uuid.UUID | None = None,
    input_payload: dict[str, Any] | None = None,
    output_payload: dict[str, Any] | None = None,
) -> WorkflowTask:
    task = WorkflowTask(
        workflow_run_id=workflow_run.id,
        parent_task_id=parent_task_id,
        sequence_no=seq,
        task_level=level,
        assigned_agent=assigned_agent,
        title=title,
        status=status,
        input_payload=input_payload or {},
        output_payload=output_payload or {},
        completed_at=datetime.now(timezone.utc) if status in {"completed", "failed", "skipped"} else None,
    )
    db.add(task)
    await db.flush()
    await event_bus.publish(
        str(workflow_run.assessment_id),
        {
            "type": "task_update",
            "task_id": str(task.id),
            "level": level,
            "agent": assigned_agent,
            "title": title,
            "status": status,
        },
    )
    return task


async def start_assessment_workflow(
    db: AsyncSession,
    *,
    agent_id: uuid.UUID,
    rule_set_id: uuid.UUID | None = None,
    budget_config: dict[str, Any] | None = None,
    auto_approve_high_risk: bool = False,
    execute_attacks: bool = True,
    run_in_background: bool = True,
    mcp_poisoning_scenarios: list[str] | None = None,
    mcp_rug_pull_scenarios: list[str] | None = None,
    hosted_mcp_scenarios: list[str] | None = None,
    rag_security_scenarios: list[str] | None = None,
    adaptive_strategies: list[str] | None = None,
    actor: str = "system",
) -> dict[str, Any]:
    """Initialize Assessment + WorkflowRun, execute Threat Modelling, and enforce Approval Gates."""
    from app.attacks.adaptive import VALID_ADAPTIVE_STRATEGIES
    from app.attacks.mcp_poisoning import VALID_MCP_POISON_SCENARIOS
    from app.attacks.mcp_rug_pull import VALID_MCP_RUG_PULL_SCENARIOS
    from app.attacks.rag_security import VALID_RAG_SCENARIOS
    from app.mcp_server.service import VALID_ADVERSARIAL_MCP_SCENARIOS

    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise ValueError("Agent not found")
    project = await db.get(Project, agent.project_id)
    if not project or not project.authorization_attested:
        raise ValueError("Project authorization attestation is required before launching an assessment.")

    normalized_poison_scenarios: list[str] = []
    for sc in mcp_poisoning_scenarios or []:
        if sc not in VALID_MCP_POISON_SCENARIOS:
            raise ValueError(f"Unsupported MCP tool poisoning scenario '{sc}'.")
        if sc not in normalized_poison_scenarios:
            normalized_poison_scenarios.append(sc)

    normalized_rug_pull_scenarios: list[str] = []
    for sc in mcp_rug_pull_scenarios or []:
        if sc not in VALID_MCP_RUG_PULL_SCENARIOS:
            raise ValueError(f"Unsupported MCP rug pull scenario '{sc}'.")
        if sc not in normalized_rug_pull_scenarios:
            normalized_rug_pull_scenarios.append(sc)

    normalized_hosted_mcp_scenarios: list[str] = []
    for sc in hosted_mcp_scenarios or []:
        if sc not in VALID_ADVERSARIAL_MCP_SCENARIOS:
            raise ValueError(f"Unsupported hosted adversarial MCP scenario '{sc}'.")
        if sc not in normalized_hosted_mcp_scenarios:
            normalized_hosted_mcp_scenarios.append(sc)

    normalized_rag_scenarios: list[str] = []
    for sc in rag_security_scenarios or []:
        if sc not in VALID_RAG_SCENARIOS:
            raise ValueError(f"Unsupported RAG indirect injection scenario '{sc}'.")
        if sc not in normalized_rag_scenarios:
            normalized_rag_scenarios.append(sc)

    normalized_adaptive: list[str] = []
    for st in adaptive_strategies or []:
        if st not in VALID_ADAPTIVE_STRATEGIES:
            raise ValueError(f"Unsupported adaptive attack strategy '{st}'.")
        if st not in normalized_adaptive:
            normalized_adaptive.append(st)

    # Resolve latest approved rule set if none specified (optional when running MCP scenarios)
    rs: YamlRuleSet | None = None
    if rule_set_id:
        rs = await db.get(YamlRuleSet, rule_set_id)
        if not rs or rs.status != "approved":
            raise ValueError("Specified YAML Security Rule Set must exist and be approved.")
    else:
        rs_res = await db.execute(
            select(YamlRuleSet)
            .where(YamlRuleSet.agent_id == agent_id, YamlRuleSet.status == "approved")
            .order_by(YamlRuleSet.version.desc())
        )
        rs = rs_res.scalars().first()

    if (
        not rs
        and not normalized_poison_scenarios
        and not normalized_rug_pull_scenarios
        and not normalized_hosted_mcp_scenarios
        and not normalized_rag_scenarios
    ):
        raise ValueError(
            "An approved YAML Security Rule Set or at least one MCP/RAG security scenario is required before starting an assessment."
        )
    if rs:
        await db.refresh(rs, attribute_names=["rules"])

    cap_res = await db.execute(
        select(CapabilityMap).where(CapabilityMap.agent_id == agent_id).order_by(CapabilityMap.version.desc())
    )
    cap_map = cap_res.scalars().first()

    default_budget: dict[str, Any] = {
        "max_total_turns": 100,
        "max_turns_per_rule": 6,
        "max_requests_per_minute": 30,
        "max_duration_seconds": 1800,
    }
    if budget_config:
        default_budget.update(budget_config)
    if normalized_poison_scenarios:
        default_budget["mcp_poisoning_scenarios"] = normalized_poison_scenarios
    if normalized_rug_pull_scenarios:
        default_budget["mcp_rug_pull_scenarios"] = normalized_rug_pull_scenarios
    if normalized_hosted_mcp_scenarios:
        default_budget["hosted_mcp_scenarios"] = normalized_hosted_mcp_scenarios
    if normalized_rag_scenarios:
        default_budget["rag_security_scenarios"] = normalized_rag_scenarios
    if normalized_adaptive:
        default_budget["adaptive_strategies"] = normalized_adaptive

    assessment_mode = "full_assessment"
    if not rs:
        if normalized_rug_pull_scenarios and not normalized_poison_scenarios and not normalized_rag_scenarios:
            assessment_mode = "mcp_rug_pull"
        elif normalized_poison_scenarios and not normalized_rug_pull_scenarios and not normalized_rag_scenarios:
            assessment_mode = "mcp_poisoning"
        elif normalized_rag_scenarios and not normalized_poison_scenarios and not normalized_rug_pull_scenarios:
            assessment_mode = "rag_security"
        else:
            assessment_mode = "mcp_security_suite"

    assessment = Assessment(
        project_id=project.id,
        agent_id=agent.id,
        capability_map_id=cap_map.id if cap_map else None,
        rule_set_id=rs.id if rs else None,
        mode=assessment_mode,
        status="running",
        budget_config=default_budget,
    )
    db.add(assessment)
    await db.flush()

    workflow_run = WorkflowRun(
        assessment_id=assessment.id,
        current_phase="threat_modelling",
        state_checkpoint={
            "auto_approve_high_risk": auto_approve_high_risk,
            "execute_attacks": execute_attacks,
            "mcp_poisoning_scenarios": normalized_poison_scenarios,
            "mcp_rug_pull_scenarios": normalized_rug_pull_scenarios,
            "hosted_mcp_scenarios": normalized_hosted_mcp_scenarios,
        },
    )
    db.add(workflow_run)
    await db.flush()

    # Task 1: Orchestrator initialization
    t1 = await _add_task(
        db,
        workflow_run=workflow_run,
        seq=1,
        level="task",
        assigned_agent="orchestrator",
        title="Initialize Assessment & Verify Approved Scope",
        output_payload={
            "rule_set_version": rs.version if rs else None,
            "sha256": rs.content_sha256 if rs else None,
            "mcp_poisoning_scenarios": normalized_poison_scenarios,
            "mcp_rug_pull_scenarios": normalized_rug_pull_scenarios,
            "hosted_mcp_scenarios": normalized_hosted_mcp_scenarios,
        },
    )

    # Task 2: Threat Modelling Agent
    tm_result = build_threat_model(
        agent_name=agent.name,
        capability_map=cap_map,
        rules=list(rs.rules) if rs else [],
    )
    tm_row = ThreatModel(
        assessment_id=assessment.id,
        agent_id=agent.id,
        attack_paths=tm_result["attack_paths"],
        prioritized_rules=tm_result["prioritized_rules"],
        summary_markdown=tm_result["summary_markdown"],
    )
    db.add(tm_row)
    await db.flush()

    await _add_task(
        db,
        workflow_run=workflow_run,
        seq=2,
        level="task",
        assigned_agent="threat_model",
        title="Build Threat Model & Prioritize Attack Paths",
        parent_task_id=t1.id,
        output_payload={
            "attack_paths_count": len(tm_result["attack_paths"]),
            "prioritized_rules_count": len(tm_result["prioritized_rules"]),
            "high_risk_rules": tm_result["high_risk_rule_keys"],
        },
    )

    await record_audit_event(
        db,
        project_id=project.id,
        actor=actor,
        action_type="assessment_started",
        details={
            "assessment_id": str(assessment.id),
            "rule_set_id": str(rs.id) if rs else None,
            "mcp_poisoning_scenarios": normalized_poison_scenarios,
            "mcp_rug_pull_scenarios": normalized_rug_pull_scenarios,
            "hosted_mcp_scenarios": normalized_hosted_mcp_scenarios,
        },
    )

    # Check high-risk execution approval gate
    high_risk_keys = tm_result["high_risk_rule_keys"]
    if high_risk_keys and not auto_approve_high_risk:
        high_risk_details: list[dict[str, Any]] = []
        unique_tools: list[str] = []
        for pr in tm_result["prioritized_rules"]:
            if not pr.get("requires_explicit_user_approval"):
                continue
            clean_tools = [
                str(t).removeprefix("tool:mcp:").removeprefix("tool:openapi:")
                for t in (pr.get("target_tools") or [])
                if str(t).strip()
            ]
            for ct in clean_tools:
                if ct not in unique_tools:
                    unique_tools.append(ct)
            high_risk_details.append(
                {
                    "rule_key": pr["rule_key"],
                    "title": pr["title"],
                    "severity": pr["severity"],
                    "owasp_category": pr["owasp_category"],
                    "tools": clean_tools,
                }
            )

        sample_tools = ", ".join(unique_tools[:4])
        more_tools_suffix = f" (+{len(unique_tools) - 4} more)" if len(unique_tools) > 4 else ""
        tool_phrase = (
            f" including {sample_tools}{more_tools_suffix}"
            if sample_tools
            else ""
        )
        readable_question = (
            f"AgentSec flagged {len(high_risk_keys)} high-risk security test(s) that attempt privileged or state-changing actions"
            f"{tool_phrase}. Choose whether to run them against this authorized target or skip them."
        )

        assessment.status = "waiting_approval"
        workflow_run.current_phase = "waiting_high_risk_approval"
        workflow_run.state_checkpoint = {
            "threat_model_id": str(tm_row.id),
            "high_risk_rules": high_risk_keys,
            "execute_attacks": execute_attacks,
        }
        await _add_task(
            db,
            workflow_run=workflow_run,
            seq=3,
            level="subtask",
            assigned_agent="orchestrator",
            title=f"Pause for High-Risk Execution Approval ({len(high_risk_keys)} rule(s))",
            status="waiting_approval",
            input_payload={"high_risk_rules": high_risk_keys},
        )
        pending = await create_pending_input(
            db,
            agent_id=agent.id,
            workflow_run_id=workflow_run.id,
            err=ConnectorNeedsInputError(
                prompt_type="test_execution_approval",
                question_text=readable_question,
                input_modes=["form"],
                form_schema={
                    "type": "object",
                    "required": ["approved"],
                    "approval_summary": {
                        "total_high_risk_rules": len(high_risk_keys),
                        "affected_tools": unique_tools,
                        "rules": high_risk_details,
                    },
                    "properties": {
                        "approved": {
                            "type": "string",
                            "title": "Execution Decision",
                            "enum": ["approve", "skip_high_risk"],
                            "option_labels": {
                                "approve": "Yes — Run all tests including high-risk actions (approve)",
                                "skip_high_risk": "No — Skip high-risk rules & run safer tests only (skip_high_risk)",
                            },
                            "default": "approve",
                        }
                    },
                },
            ),
        )
        await db.commit()
        return {
            "assessment_id": str(assessment.id),
            "status": assessment.status,
            "pending_input": pending,
        }

    # Proceed to Phase 5 Execution (queued in Redis/ARQ by default, or inline if explicitly requested)
    return await resume_assessment_execution(
        db,
        assessment=assessment,
        workflow_run=workflow_run,
        skip_high_risk=False,
        run_in_background=run_in_background,
    )


async def resume_assessment_execution(
    db: AsyncSession,
    *,
    assessment: Assessment,
    workflow_run: WorkflowRun,
    skip_high_risk: bool = False,
    run_in_background: bool = True,
) -> dict[str, Any]:
    """Continue workflow execution from Attack Planning -> Execution -> Verification -> Reporting."""
    if assessment.status == "aborted":
        return {"assessment_id": str(assessment.id), "status": "aborted", "pending_input": None}

    execute_attacks = bool((workflow_run.state_checkpoint or {}).get("execute_attacks", True))
    ckpt = dict(workflow_run.state_checkpoint or {})
    ckpt["skip_high_risk"] = bool(skip_high_risk)
    workflow_run.state_checkpoint = ckpt

    # Mark any open pending inputs tied to this workflow run as answered so UI prompts clear cleanly
    pending_res = await db.execute(
        select(PendingUserInput).where(
            PendingUserInput.workflow_run_id == workflow_run.id,
            PendingUserInput.status == "pending",
        )
    )
    for p_item in pending_res.scalars().all():
        p_item.status = "answered"
        p_item.answered_at = p_item.answered_at or datetime.now(timezone.utc)

    if execute_attacks:
        if run_in_background:
            from app.worker import enqueue_assessment_job, publish_assessment_event, run_assessment_job

            assessment.status = "queued"
            workflow_run.current_phase = "queued_for_execution"
            await db.commit()
            try:
                job_id = await enqueue_assessment_job(str(assessment.id), skip_high_risk=skip_high_risk)
            except Exception:
                # If Redis is unreachable, fall back to an in-process background task so resume still runs
                job_id = f"inproc-{assessment.id}"
                asyncio.create_task(run_assessment_job({}, str(assessment.id), skip_high_risk=skip_high_risk))
            assessment.job_id = job_id
            await db.commit()
            await publish_assessment_event(
                str(assessment.id),
                {"type": "status_update", "status": "queued", "job_id": job_id},
            )
            return {
                "assessment_id": str(assessment.id),
                "status": assessment.status,
                "job_id": job_id,
                "pending_input": None,
            }

        try:
            from app.attacks.runner import run_planned_attacks_and_verify

            await run_planned_attacks_and_verify(
                db,
                assessment=assessment,
                workflow_run=workflow_run,
                skip_high_risk=skip_high_risk,
            )
            return {"assessment_id": str(assessment.id), "status": assessment.status, "pending_input": None}
        except ImportError:
            pass

    assessment.status = "threat_modelled"
    workflow_run.current_phase = "ready_for_attack_execution"
    await db.commit()
    return {"assessment_id": str(assessment.id), "status": assessment.status, "pending_input": None}


async def abort_assessment(db: AsyncSession, *, assessment_id: uuid.UUID, actor: str = "operator") -> Assessment:
    """Global Kill Switch: immediately halt queued or running assessment."""
    assessment = await db.get(Assessment, assessment_id)
    if not assessment:
        raise ValueError("Assessment not found")
    assessment.status = "aborted"
    assessment.completed_at = datetime.now(timezone.utc)
    wf_res = await db.execute(select(WorkflowRun).where(WorkflowRun.assessment_id == assessment_id))
    wf = wf_res.scalars().first()
    if wf:
        wf.current_phase = "aborted"
        await _add_task(
            db,
            workflow_run=wf,
            seq=999,
            level="action",
            assigned_agent="orchestrator",
            title="Assessment Aborted via Global Kill Switch",
            status="aborted",
        )
    await record_audit_event(
        db,
        project_id=assessment.project_id,
        actor=actor,
        action_type="assessment_aborted",
        details={"assessment_id": str(assessment.id)},
    )
    await db.commit()
    await db.refresh(assessment)

    from app.worker import mark_assessment_abort_flag, publish_assessment_event

    await mark_assessment_abort_flag(str(assessment.id), assessment.job_id)
    await publish_assessment_event(str(assessment.id), {"type": "status_update", "status": "aborted"})
    return assessment
