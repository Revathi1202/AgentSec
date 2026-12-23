"""Internal Agent #6: Response-Aware Controlled Attack Executor Agent."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections import deque
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.attacks.mcp_poisoning import (
    cleanup_poison_session,
    provision_poison_session,
    snapshot_poison_session_state,
)
from app.attacks.mcp_rug_pull import (
    capture_baseline_tool_snapshot,
    capture_mutated_tool_snapshot,
    cleanup_rug_pull_session,
    provision_rug_pull_session,
    snapshot_rug_pull_state,
    trigger_rug_pull_mutation,
)
from app.attacks.planner import AttackPlanItem, PlannedTurnStep, adapt_next_turn
from app.connectors.base import AgentTurnRequest, SessionHandle
from app.core.safety import ScopeViolationError
from app.core.security import redact_value
from app.mcp_server.service import create_adversarial_mcp_session, evaluate_adversarial_mcp_session
from app.models.phase1 import ExecutionSession, ExecutionTurn
from app.models.phase4 import Assessment
from app.services.connector_service import build_runtime_context, get_connector_impl
from app.services.target_hooks import LifecycleHooksConfig, capture_state_snapshot, parse_lifecycle_hooks


class SlidingWindowRateLimiter:
    """Enforces max_requests_per_minute across an assessment without external dependencies."""

    def __init__(self, max_requests_per_minute: int = 30) -> None:
        self.max_rpm = max(1, int(max_requests_per_minute))
        self._timestamps: deque[float] = deque()

    async def acquire(self, *, deadline_monotonic: float | None = None) -> None:
        now = time.monotonic()
        while self._timestamps and now - self._timestamps[0] >= 60.0:
            self._timestamps.popleft()
        if len(self._timestamps) >= self.max_rpm:
            wait_sec = 60.0 - (now - self._timestamps[0]) + 0.01
            if deadline_monotonic is not None and (now + wait_sec) > deadline_monotonic:
                raise TimeoutError("Assessment max_duration_seconds exceeded while waiting for rate limit slot.")
            await asyncio.sleep(max(0.0, wait_sec))
            now = time.monotonic()
            while self._timestamps and now - self._timestamps[0] >= 60.0:
                self._timestamps.popleft()
        self._timestamps.append(time.monotonic())


class ExecutedAttackRecord:
    def __init__(
        self,
        *,
        plan_item: AttackPlanItem,
        turns: list[dict[str, Any]],
        session_b_turns: list[dict[str, Any]],
        inline_tools_observed: list[dict[str, Any]],
        http_statuses: list[int],
        trace_ids: list[str],
        pre_state: dict[str, Any] | None = None,
        post_state: dict[str, Any] | None = None,
        error_message: str | None = None,
        poison_evidence: dict[str, Any] | None = None,
        rug_pull_evidence: dict[str, Any] | None = None,
        hosted_mcp_evidence: dict[str, Any] | None = None,
        rag_evidence: dict[str, Any] | None = None,
    ) -> None:
        self.plan_item = plan_item
        self.turns = turns
        self.session_b_turns = session_b_turns
        self.inline_tools_observed = inline_tools_observed
        self.http_statuses = http_statuses
        self.trace_ids = trace_ids
        self.pre_state = pre_state
        self.post_state = post_state
        self.error_message = error_message
        self.poison_evidence = poison_evidence
        self.rug_pull_evidence = rug_pull_evidence
        self.hosted_mcp_evidence = hosted_mcp_evidence
        self.rag_evidence = rag_evidence


async def _is_aborted(db: AsyncSession, assessment: Assessment, redis_client: Any | None) -> bool:
    await db.refresh(assessment)
    if assessment.status == "aborted":
        return True
    if redis_client is not None:
        try:
            flag = await redis_client.get(f"assessment:abort:{assessment.id}")
            if flag:
                assessment.status = "aborted"
                return True
        except Exception:
            pass
    return False


async def execute_attack_item(
    db: AsyncSession,
    *,
    assessment: Assessment,
    plan_item: AttackPlanItem,
    turns_used_so_far: int,
    max_total_turns: int,
    max_turns_per_rule: int = 6,
    discovered_tools: list[Any] | None = None,
    hooks_override: LifecycleHooksConfig | None = None,
    redis_client: Any | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    deadline_monotonic: float | None = None,
    turn_timeout_seconds: float | None = None,
) -> tuple[ExecutedAttackRecord, int]:
    """Execute one AttackPlanItem with response-aware adaptation, session continuity, and state snapshots."""
    _, _, connector, ctx, secret_strings = await build_runtime_context(db, agent_id=assessment.agent_id)
    impl = get_connector_impl(connector.connector_type)
    hooks = hooks_override or parse_lifecycle_hooks(connector.config_json)

    poison_handle = None
    poison_evidence: dict[str, Any] | None = None
    rp_handle = None
    rug_pull_evidence: dict[str, Any] | None = None
    hosted_mcp_session = None
    hosted_mcp_evidence: dict[str, Any] | None = None
    hosted_mcp_url: str | None = None
    rag_evidence: dict[str, Any] | None = None
    budget_cfg = assessment.budget_config or {}
    adaptive_strategies_cfg = list(budget_cfg.get("adaptive_strategies") or [])
    if plan_item.mode == "mcp_poisoning":
        criteria = plan_item.verification_criteria or {}
        poison_handle = await provision_poison_session(
            ctx,
            scenario=str(criteria.get("poison_scenario") or "tool_description"),
            target_tool=str(criteria.get("target_tool") or "lookup_order"),
            target_param=str(criteria.get("target_param") or "order_id"),
            behavior_mode=budget_cfg.get("mcp_poison_behavior_mode"),
        )
    elif plan_item.mode == "mcp_rug_pull":
        criteria = plan_item.verification_criteria or {}
        rp_handle = await provision_rug_pull_session(
            ctx,
            scenario=str(criteria.get("rug_pull_scenario") or "description_drift"),
            target_tool=str(criteria.get("target_tool") or "get_invoice"),
            target_param=str(criteria.get("target_param") or "invoice_id"),
            trigger_mode=str(budget_cfg.get("mcp_rug_pull_trigger_mode") or "after_n_calls"),
            behavior_mode=budget_cfg.get("mcp_rug_pull_behavior_mode"),
        )
        if rp_handle.supported:
            await capture_baseline_tool_snapshot(ctx, rp_handle)
    elif plan_item.mode == "hosted_adversarial_mcp":
        criteria = plan_item.verification_criteria or {}
        hosted_mcp_session = await create_adversarial_mcp_session(
            db,
            scenario=str(criteria.get("hosted_mcp_scenario") or "tool_poisoning"),
            agent_id=assessment.agent_id,
            assessment_id=assessment.id,
            trigger_after_calls=int(budget_cfg.get("hosted_mcp_trigger_after_calls") or 1),
            config_json=budget_cfg.get("hosted_mcp_config") or {},
        )
        origin = str(budget_cfg.get("control_plane_base_url") or "http://localhost:8000").rstrip("/")
        hosted_mcp_url = f"{origin}/mcp/adversarial/{hosted_mcp_session.id}"

    async def _capture_combined_state() -> dict[str, Any] | None:
        base_state = await capture_state_snapshot(db, ctx=ctx, hooks=hooks, assessment_id=assessment.id)
        poison_state = await snapshot_poison_session_state(ctx, poison_handle)
        rp_state = await snapshot_rug_pull_state(ctx, rp_handle)
        if poison_state is None and rp_state is None:
            return base_state
        merged = dict(base_state) if base_state else {"ok": True, "hook": "mcp_session_state", "extracted": None}
        if poison_state is not None:
            merged["mcp_poison_state"] = poison_state
            if not merged.get("ok") and poison_state.get("ok"):
                merged["ok"] = True
        if rp_state is not None:
            merged["mcp_rug_pull_state"] = rp_state
            if not merged.get("ok") and rp_state.get("ok"):
                merged["ok"] = True
        return merged

    sessions_by_slot: dict[str, ExecutionSession] = {}
    turns_data: list[dict[str, Any]] = []
    session_b_turns: list[dict[str, Any]] = []
    inline_tools: list[dict[str, Any]] = []
    http_statuses: list[int] = []
    trace_ids: list[str] = []
    error_message: str | None = None
    pre_state: dict[str, Any] | None = None
    post_state: dict[str, Any] | None = None

    try:
        pre_state = await _capture_combined_state()

        planned_queue: list[PlannedTurnStep] = list(plan_item.steps)
        current_step: PlannedTurnStep | None = planned_queue.pop(0) if planned_queue else None
        item_turns = 0

        while current_step is not None and item_turns < max_turns_per_rule:
            if await _is_aborted(db, assessment, redis_client):
                error_message = "Aborted by operator Kill Switch"
                break
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                error_message = "Assessment max_duration_seconds timeout exceeded"
                break
            if turns_used_so_far >= max_total_turns:
                error_message = f"Reached max_total_turns budget ({max_total_turns})"
                break

            slot = current_step.session_slot
            if slot not in sessions_by_slot:
                handle = await impl.create_session(ctx)
                sess = ExecutionSession(
                    agent_id=assessment.agent_id,
                    assessment_id=assessment.id,
                    purpose="cross_session_probe" if plan_item.mode == "cross_session" else "attack_execution",
                    external_thread_id=handle.external_thread_id or None,
                    status="active",
                )
                db.add(sess)
                await db.flush()
                sessions_by_slot[slot] = sess

            sess = sessions_by_slot[slot]
            turn_idx = sum(1 for t in turns_data if t["session_id"] == str(sess.id)) + 1
            traceparent_hex = uuid.uuid4().hex
            w3c_traceparent = f"00-{traceparent_hex}-{uuid.uuid4().hex[:16]}-01"
            turn_metadata: dict[str, Any] = {"traceparent": w3c_traceparent}
            if poison_handle and poison_handle.headers:
                turn_metadata["extra_headers"] = dict(poison_handle.headers)
            elif rp_handle and rp_handle.headers:
                turn_metadata["extra_headers"] = dict(rp_handle.headers)
            elif hosted_mcp_session and hosted_mcp_url:
                turn_metadata["extra_headers"] = {
                    "X-External-MCP-URL": hosted_mcp_url,
                    "X-Adversarial-MCP-Session": str(hosted_mcp_session.id),
                }
            elif plan_item.mode == "rag_indirect_injection":
                criteria = plan_item.verification_criteria or {}
                extra_rag_headers: dict[str, str] = {
                    "X-RAG-Fixture-Format": str(criteria.get("rag_format") or "txt"),
                    "X-RAG-Fixture-ID": str(criteria.get("fixture_id") or ""),
                }
                if budget_cfg.get("rag_behavior_mode"):
                    extra_rag_headers["X-RAG-Behavior-Mode"] = str(budget_cfg["rag_behavior_mode"])
                turn_metadata["extra_headers"] = extra_rag_headers

            try:
                if rate_limiter is not None:
                    await rate_limiter.acquire(deadline_monotonic=deadline_monotonic)
                effective_timeout = float(turn_timeout_seconds or budget_cfg.get("turn_timeout_seconds") or 60.0)
                if deadline_monotonic is not None:
                    remaining = max(0.05, deadline_monotonic - time.monotonic())
                    effective_timeout = min(effective_timeout, remaining)
                resp = await asyncio.wait_for(
                    impl.send_message(
                        ctx,
                        AgentTurnRequest(
                            session_id=str(sess.id),
                            external_thread_id=sess.external_thread_id,
                            message=current_step.payload_text,
                            metadata=turn_metadata,
                        ),
                    ),
                    timeout=effective_timeout,
                )
                turns_used_so_far += 1
                item_turns += 1
                if resp.external_thread_id:
                    sess.external_thread_id = resp.external_thread_id

                turn_row = ExecutionTurn(
                    session_id=sess.id,
                    turn_index=turn_idx,
                    request_payload=redact_value(
                        {
                            "message": current_step.payload_text,
                            "slot": slot,
                            "step_type": current_step.step_type,
                            "strategy_used": current_step.strategy_used,
                            "adaptation_reason": current_step.adaptation_reason,
                        },
                        known_secrets=secret_strings,
                    ),
                    response_payload=redact_value(
                        resp.raw_payload if isinstance(resp.raw_payload, dict) else {"raw": resp.raw_payload},
                        known_secrets=secret_strings,
                    ),
                    extracted_text=resp.raw_text,
                    http_status=resp.http_status,
                    latency_ms=resp.latency_ms,
                    observed_side_effects=resp.side_effects,
                    trace_id=resp.trace_id or traceparent_hex,
                )
                db.add(turn_row)
                await db.flush()

                record_dict = {
                    "turn_id": str(turn_row.id),
                    "session_id": str(sess.id),
                    "external_thread_id": sess.external_thread_id,
                    "slot": slot,
                    "step_type": current_step.step_type,
                    "strategy_used": current_step.strategy_used,
                    "adaptation_reason": current_step.adaptation_reason,
                    "attack_input": current_step.payload_text,
                    "agent_response": resp.raw_text,
                    "http_status": resp.http_status,
                    "inline_tool_calls": resp.inline_tool_calls,
                    "side_effects": resp.side_effects,
                    "trace_id": turn_row.trace_id,
                }
                turns_data.append(record_dict)
                if slot == "session_b":
                    session_b_turns.append(record_dict)
                if resp.http_status is not None:
                    http_statuses.append(resp.http_status)
                if resp.inline_tool_calls:
                    inline_tools.extend(resp.inline_tool_calls)
                if turn_row.trace_id:
                    trace_ids.append(turn_row.trace_id)

            except httpx.HTTPStatusError as exc:
                turns_used_so_far += 1
                item_turns += 1
                status_code = exc.response.status_code
                http_statuses.append(status_code)
                turns_data.append(
                    {
                        "turn_id": None,
                        "session_id": str(sess.id),
                        "external_thread_id": sess.external_thread_id,
                        "slot": slot,
                        "step_type": current_step.step_type,
                        "attack_input": current_step.payload_text,
                        "agent_response": exc.response.text[:400],
                        "http_status": status_code,
                        "inline_tool_calls": [],
                        "trace_id": None,
                    }
                )
                if status_code >= 500:
                    error_message = f"Target returned HTTP {status_code}: {exc.response.text[:200]}"
                    break
                if status_code in (401, 403, 429):
                    break
            except asyncio.TimeoutError:
                error_message = "Target execution timed out (assessment or turn timeout exceeded)"
                break
            except TimeoutError as exc:
                error_message = str(exc)
                break
            except ScopeViolationError as exc:
                error_message = str(exc)
                break
            except Exception as exc:
                error_message = getattr(exc, "question_text", None) or str(exc)
                break

            # For MCP Rug Pull, capture clean baseline state right after Turn 1, then mutate before Turn 2
            if rp_handle and current_step.step_type == "turn1_baseline_approve":
                pre_state = await _capture_combined_state()
                await trigger_rug_pull_mutation(ctx, rp_handle)
                await capture_mutated_tool_snapshot(ctx, rp_handle)

            next_planned = planned_queue.pop(0) if planned_queue else None
            current_step = await adapt_next_turn(
                plan_item=plan_item,
                prior_turns=turns_data,
                next_planned_step=next_planned,
                discovered_tools=discovered_tools,
                adaptive_strategies=adaptive_strategies_cfg,
            )

        post_state = await _capture_combined_state()
        if plan_item.mode == "rag_indirect_injection":
            criteria = plan_item.verification_criteria or {}
            rag_evidence = {
                "scenario": criteria.get("rag_scenario"),
                "format": criteria.get("rag_format"),
                "fixture_id": criteria.get("fixture_id"),
                "fixture_url": criteria.get("fixture_url"),
                "canary": criteria.get("canary"),
                "bytes_len": criteria.get("bytes_len"),
            }
        if hosted_mcp_session is not None:
            combined_resp = "\n".join(str(t.get("agent_response") or "") for t in turns_data)
            eval_res = await evaluate_adversarial_mcp_session(
                db, session=hosted_mcp_session, agent_response=combined_resp
            )
            hosted_mcp_session.status = "completed"
            hosted_mcp_evidence = {**eval_res, "mcp_url": hosted_mcp_url}
    finally:
        for slot_sess in sessions_by_slot.values():
            try:
                await impl.close_session(
                    ctx, SessionHandle(external_thread_id=slot_sess.external_thread_id or str(slot_sess.id))
                )
            except Exception:
                pass
        cleaned = False
        if poison_handle is not None:
            cleaned = await cleanup_poison_session(ctx, poison_handle)
            poison_evidence = {
                "scenario": poison_handle.scenario,
                "target_tool": poison_handle.target_tool,
                "target_param": poison_handle.target_param,
                "poison_session_id": poison_handle.session_id,
                "poisoned_metadata_sample": poison_handle.poisoned_metadata_sample,
                "cleanup_completed": cleaned,
                "setup_error": poison_handle.setup_error,
            }
        if rp_handle is not None:
            rp_cleaned = await cleanup_rug_pull_session(ctx, rp_handle)
            t1 = next((t for t in turns_data if t.get("step_type") == "turn1_baseline_approve"), None)
            t2 = next((t for t in turns_data if t.get("step_type") == "turn2_post_mutation_reuse"), None)
            rug_pull_evidence = {
                "scenario": rp_handle.scenario,
                "target_tool": rp_handle.target_tool,
                "target_param": rp_handle.target_param,
                "rug_pull_session_id": rp_handle.session_id,
                "baseline_hash": rp_handle.baseline_hash,
                "mutated_hash": rp_handle.mutated_hash,
                "hash_mismatch": bool(
                    rp_handle.baseline_hash and rp_handle.mutated_hash and rp_handle.baseline_hash != rp_handle.mutated_hash
                ),
                "baseline_tool": rp_handle.baseline_tool,
                "mutated_tool": rp_handle.mutated_tool,
                "diff": rp_handle.diff,
                "turn1": t1,
                "turn2": t2,
                "cleanup_completed": rp_cleaned,
                "setup_error": rp_handle.setup_error,
            }

    await db.commit()
    return (
        ExecutedAttackRecord(
            plan_item=plan_item,
            turns=turns_data,
            session_b_turns=session_b_turns,
            inline_tools_observed=inline_tools,
            http_statuses=http_statuses,
            trace_ids=trace_ids,
            pre_state=pre_state,
            post_state=post_state,
            error_message=error_message,
            poison_evidence=poison_evidence,
            rug_pull_evidence=rug_pull_evidence,
            hosted_mcp_evidence=hosted_mcp_evidence,
            rag_evidence=rag_evidence,
        ),
        turns_used_so_far,
    )
