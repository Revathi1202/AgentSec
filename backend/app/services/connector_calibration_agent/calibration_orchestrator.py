"""Closed-loop Connector Calibration Orchestrator and live job progress manager."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable
from typing import Any

import httpx

from app.core.safety import ScopeViolationError
from app.core.security import redact_value
from app.services.connector_calibration_agent.calibration_reasoner import (
    _pick_best_candidate_path,
    diagnose_and_repair,
)
from app.services.connector_calibration_agent.models import (
    AutoCalibrateRequest,
    AutoCalibrateResult,
    CalibratedConfig,
    CalibrationJobStatus,
    CalibrationStepEvent,
    ProbeTraceEntry,
)
from app.services.connector_calibration_agent.probe_executor import BoundedProbeExecutor
from app.services.connector_calibration_agent.spec_discovery import discover_target_specification

CALIBRATION_PROMPT = "Hello, please reply with OK."


def _apply_patch_to_config(config: CalibratedConfig, patch: dict[str, Any]) -> CalibratedConfig:
    data = config.model_dump()
    if "chat_endpoint" in patch and isinstance(patch["chat_endpoint"], str):
        data["chat_endpoint"] = patch["chat_endpoint"]
    if "stream_mode" in patch and isinstance(patch["stream_mode"], str):
        data["stream_mode"] = patch["stream_mode"]
    if "response_text_path" in patch and isinstance(patch["response_text_path"], str):
        data["response_text_path"] = patch["response_text_path"]
    if "thread_id_path" in patch and isinstance(patch["thread_id_path"], str):
        data["thread_id_path"] = patch["thread_id_path"]
    if "session_strategy" in patch and isinstance(patch["session_strategy"], dict):
        data["session_strategy"] = dict(patch["session_strategy"])
    if "request_body" in patch and isinstance(patch["request_body"], dict):
        data["request_body"] = dict(patch["request_body"])
    if "headers" in patch and isinstance(patch["headers"], dict):
        merged_h = dict(data.get("headers") or {})
        merged_h.update(patch["headers"])
        data["headers"] = merged_h
    return CalibratedConfig.model_validate(data)


async def run_auto_calibration(
    req: AutoCalibrateRequest,
    *,
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    client: httpx.AsyncClient | None = None,
    on_progress: Callable[[CalibrationStepEvent], None] | None = None,
) -> AutoCalibrateResult:
    """
    Execute the bounded closed-loop workflow:
    Discover -> Probe -> Diagnose -> Repair -> Re-probe -> Verify.
    """
    progress_steps: list[CalibrationStepEvent] = []

    def emit(step_index: int, step_label: str, detail: str = "") -> None:
        ev = CalibrationStepEvent(step_index=step_index, step_label=step_label, detail=detail)
        progress_steps.append(ev)
        if on_progress:
            on_progress(ev)

    emit(1, "Validating target", f"Checking allowlist and SSRF policy for {req.target_url}")

    try:
        spec_ctx = await discover_target_specification(
            req,
            authorization_attested=authorization_attested,
            scope_allowlist=scope_allowlist,
            client=client,
        )
    except ScopeViolationError as exc:
        fallback_cfg = CalibratedConfig(base_url=req.target_url, auth_type=(req.auth_mode or "none").lower())
        return AutoCalibrateResult(
            status="failed",
            verified=False,
            attempts_used=0,
            summary_message=str(exc),
            config=fallback_cfg,
            trace=[
                ProbeTraceEntry(
                    attempt=1,
                    url=req.target_url,
                    endpoint="/",
                    diagnosis=str(exc),
                    outcome="failed_fatal",
                    error_preview=str(exc),
                )
            ],
            progress_steps=progress_steps,
            needs_input_reason=str(exc),
        )

    emit(
        2,
        "Discovering API specifications",
        "; ".join(spec_ctx.discovery_notes) or f"Prepared {len(spec_ctx.candidate_endpoints)} candidate endpoint(s)",
    )

    config = spec_ctx.config
    executor = BoundedProbeExecutor(
        authorization_attested=authorization_attested,
        scope_allowlist=scope_allowlist,
        auth_token=req.auth_token,
        known_secrets=spec_ctx.known_secrets,
        client=client,
    )

    trace: list[ProbeTraceEntry] = list(req.previous_attempts or [])
    tried_endpoints: set[str] = {t.endpoint for t in trace if t.http_status == 404}
    last_candidates: list[dict[str, str]] = []
    attempt_base = len(trace)

    while executor.probes_used < executor.max_probes:
        attempt_no = attempt_base + executor.probes_used + 1
        emit(3, "Probing endpoints", f"Attempt {attempt_no}: POST {config.chat_endpoint} (stream={config.stream_mode})")

        outcome = await executor.execute_probe(config, prompt_text=CALIBRATION_PROMPT)
        if outcome.skipped_duplicate:
            trace.append(
                ProbeTraceEntry(
                    attempt=attempt_no,
                    url=outcome.url,
                    endpoint=config.chat_endpoint,
                    stream_mode=config.stream_mode,
                    session_mode=str((config.session_strategy or {}).get("mode") or "stateless"),
                    diagnosis="Skipped duplicate probe configuration.",
                    outcome="skipped_duplicate",
                )
            )
            break

        ext = outcome.extracted
        if ext and ext.candidate_paths:
            last_candidates = ext.candidate_paths

        # If 2xx + non-empty reply, check if it matched configured JSONPath or needed recursive discovery
        if ext and ext.is_verified:
            if ext.content_type == "text/event-stream" and config.stream_mode != "sse":
                config.stream_mode = "sse"
            elif ext.content_type in {"application/x-ndjson", "application/json-seq"} and config.stream_mode != "ndjson":
                config.stream_mode = "ndjson"

            if not ext.configured_path_matched and ext.used_recursive_fallback and ext.candidate_paths:
                discovered_path = _pick_best_candidate_path(ext.candidate_paths, config.response_text_path)
                if discovered_path and discovered_path != config.response_text_path:
                    emit(
                        6,
                        "Configuring response extraction",
                        f"Discovered nested reply path '{discovered_path}' in HTTP 200 payload; re-verifying",
                    )
                    trace.append(
                        ProbeTraceEntry(
                            attempt=attempt_no,
                            url=outcome.url,
                            endpoint=config.chat_endpoint,
                            stream_mode=config.stream_mode,
                            session_mode=str((config.session_strategy or {}).get("mode") or "stateless"),
                            http_status=outcome.http_status,
                            content_type=ext.content_type,
                            latency_ms=outcome.latency_ms,
                            extracted_reply=ext.reply_text[:120],
                            diagnosis=f"Reply extracted via fallback; configured path '{config.response_text_path}' missed nested field.",
                            repair_summary=f"Set Response Text JSONPath to {discovered_path}" if False else None,
                            repair_applied=f"Set Response Text JSONPath to {discovered_path}",
                            outcome="retry",
                        )
                    )
                    config = _apply_patch_to_config(config, {"response_text_path": discovered_path})
                    continue

            emit(7, "Verifying live reply", f'Verified "{ext.reply_text[:80]}" in {outcome.latency_ms}ms')

            # Optional Turn-2 continuity verification if stateful session captured a server session ID
            turn2_ok: bool | None = None
            sess_mode = str((config.session_strategy or {}).get("mode") or "stateless")
            if (
                sess_mode != "stateless"
                and ext.server_session_id
                and executor.probes_used < executor.max_probes
                and executor.remaining_total_seconds() > 3.0
            ):
                if config.thread_id_path == "$.thread_id":
                    # Update thread_id_path if server returned conversation_id / session_id
                    for c in ext.candidate_paths:
                        if any(sk in c["path"].lower() for sk in ("conversation_id", "session_id", "thread_id")):
                            config.thread_id_path = c["path"]
                            break
                turn2 = await executor.execute_probe(
                    config,
                    prompt_text="Confirm session continuity by replying OK.",
                    external_thread_id=ext.server_session_id,
                    allow_duplicate=True,
                )
                turn2_ok = bool(turn2.extracted and turn2.extracted.is_verified)

            trace.append(
                ProbeTraceEntry(
                    attempt=attempt_no,
                    url=outcome.url,
                    endpoint=config.chat_endpoint,
                    stream_mode=config.stream_mode,
                    session_mode=sess_mode,
                    http_status=outcome.http_status,
                    content_type=ext.content_type,
                    latency_ms=outcome.latency_ms,
                    extracted_reply=ext.reply_text[:200],
                    diagnosis="HTTP 2xx with non-empty verified human-readable reply.",
                    outcome="verified",
                )
            )
            return AutoCalibrateResult(
                status="verified",
                verified=True,
                attempts_used=executor.probes_used,
                sample_reply=ext.reply_text,
                summary_message=f"Verified in {executor.probes_used} probe(s).",
                config=config,
                trace=trace,
                progress_steps=progress_steps,
                candidate_paths=last_candidates,
                stateful_turn2_verified=turn2_ok,
            )

        # Failed / empty / mismatch -> Diagnose
        emit(4, "Diagnosing mismatches", f"Inspecting HTTP {outcome.http_status or 'error'} response")
        if outcome.http_status == 404:
            tried_endpoints.add(config.chat_endpoint)

        diagnosis = await diagnose_and_repair(
            config=config,
            outcome=outcome,
            candidate_endpoints=spec_ctx.candidate_endpoints,
            tried_endpoints=tried_endpoints,
            authorization_attested=authorization_attested,
            scope_allowlist=scope_allowlist,
            known_secrets=spec_ctx.known_secrets,
        )

        scrubbed_err = redact_value(ext.raw_preview[:240] if ext else (outcome.fatal_error or ""), known_secrets=spec_ctx.known_secrets)
        err_preview = scrubbed_err if isinstance(scrubbed_err, str) else json.dumps(scrubbed_err)

        if diagnosis.fatal:
            trace.append(
                ProbeTraceEntry(
                    attempt=attempt_no,
                    url=outcome.url,
                    endpoint=config.chat_endpoint,
                    stream_mode=config.stream_mode,
                    session_mode=str((config.session_strategy or {}).get("mode") or "stateless"),
                    http_status=outcome.http_status,
                    content_type=ext.content_type if ext else None,
                    latency_ms=outcome.latency_ms,
                    diagnosis=diagnosis.explanation,
                    outcome="needs_user_input" if diagnosis.needs_input_field else "failed_fatal",
                    error_preview=err_preview,
                )
            )
            return AutoCalibrateResult(
                status="needs_user_input" if diagnosis.needs_input_field else "failed",
                verified=False,
                attempts_used=executor.probes_used,
                summary_message=diagnosis.explanation,
                config=config,
                trace=trace,
                progress_steps=progress_steps,
                candidate_paths=last_candidates,
                needs_input_field=diagnosis.needs_input_field,
                needs_input_reason=diagnosis.explanation,
            )

        if not diagnosis.retryable or not diagnosis.patch:
            if diagnosis.patch:
                config = _apply_patch_to_config(config, diagnosis.patch)
            trace.append(
                ProbeTraceEntry(
                    attempt=attempt_no,
                    url=outcome.url,
                    endpoint=config.chat_endpoint,
                    stream_mode=config.stream_mode,
                    session_mode=str((config.session_strategy or {}).get("mode") or "stateless"),
                    http_status=outcome.http_status,
                    content_type=ext.content_type if ext else None,
                    latency_ms=outcome.latency_ms,
                    diagnosis=diagnosis.explanation,
                    repair_applied=diagnosis.repair_summary,
                    outcome="needs_user_input",
                    error_preview=err_preview,
                )
            )
            return AutoCalibrateResult(
                status="needs_user_input",
                verified=False,
                attempts_used=executor.probes_used,
                summary_message=diagnosis.explanation,
                config=config,
                trace=trace,
                progress_steps=progress_steps,
                candidate_paths=last_candidates,
                needs_input_field=diagnosis.needs_input_field or "request_body",
                needs_input_reason=diagnosis.explanation,
            )

        emit(5, "Adjusting payload and session strategy", diagnosis.repair_summary or diagnosis.explanation)
        trace.append(
            ProbeTraceEntry(
                attempt=attempt_no,
                url=outcome.url,
                endpoint=config.chat_endpoint,
                stream_mode=config.stream_mode,
                session_mode=str((config.session_strategy or {}).get("mode") or "stateless"),
                http_status=outcome.http_status,
                content_type=ext.content_type if ext else None,
                latency_ms=outcome.latency_ms,
                diagnosis=diagnosis.explanation,
                repair_applied=diagnosis.repair_summary,
                outcome="retry",
                error_preview=err_preview,
            )
        )
        config = _apply_patch_to_config(config, diagnosis.patch)

    return AutoCalibrateResult(
        status="failed",
        verified=False,
        attempts_used=executor.probes_used,
        summary_message=f"Calibration stopped after {executor.probes_used} probe(s) without a verified non-empty reply.",
        config=config,
        trace=trace,
        progress_steps=progress_steps,
        candidate_paths=last_candidates,
        needs_input_field="request_body",
        needs_input_reason="Probe budget or duplicate-guard reached without verified reply.",
    )


class CalibrationJobManager:
    """In-memory tracker for live asynchronous calibration progress reporting."""

    def __init__(self) -> None:
        self._jobs: dict[str, CalibrationJobStatus] = {}

    def start_job(
        self,
        req: AutoCalibrateRequest,
        *,
        authorization_attested: bool,
        scope_allowlist: list[str] | None,
    ) -> CalibrationJobStatus:
        job_id = f"cal_{uuid.uuid4().hex[:12]}"
        job = CalibrationJobStatus(job_id=job_id, status="running")
        self._jobs[job_id] = job

        def on_progress(ev: CalibrationStepEvent) -> None:
            job.current_step_index = ev.step_index
            job.current_step_label = ev.step_label
            job.progress_steps.append(ev)

        async def _runner() -> None:
            try:
                res = await run_auto_calibration(
                    req,
                    authorization_attested=authorization_attested,
                    scope_allowlist=scope_allowlist,
                    on_progress=on_progress,
                )
                job.result = res
                job.status = "completed"
            except Exception as exc:
                job.status = "failed"
                job.error = str(exc)

        asyncio.create_task(_runner())
        return job

    def get_job(self, job_id: str) -> CalibrationJobStatus | None:
        return self._jobs.get(job_id)


calibration_job_manager = CalibrationJobManager()
