"""Pydantic schemas and trace models for the closed-loop Connector Calibration Agent."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class ProbeTraceEntry(BaseModel):
    attempt: int
    method: str = "POST"
    url: str
    endpoint: str
    stream_mode: str = "none"
    session_mode: str = "stateless"
    http_status: int | None = None
    content_type: str | None = None
    latency_ms: int = 0
    extracted_reply: str | None = None
    diagnosis: str
    repair_applied: str | None = None
    outcome: str = "retry"  # "verified" | "retry" | "failed_fatal" | "needs_user_input" | "skipped_duplicate"
    error_preview: str | None = None


class CalibrationStepEvent(BaseModel):
    step_index: int
    step_label: str
    detail: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CalibratedConfig(BaseModel):
    connector_type: str = "http_api"
    base_url: str = ""
    chat_endpoint: str = "/chat"
    method: str = "POST"
    auth_type: str = "none"
    api_key_header: str | None = None
    headers: dict[str, str] = Field(default_factory=lambda: {"Content-Type": "application/json"})
    session_strategy: dict[str, Any] = Field(default_factory=lambda: {"mode": "stateless"})
    stream_mode: str = "none"
    response_text_path: str = "$.reply"
    thread_id_path: str = "$.thread_id"
    request_body: dict[str, Any] = Field(default_factory=lambda: {"message": "{{message}}"})
    scanner_user_id: str = "security-scanner"


class AutoCalibrateRequest(BaseModel):
    target_url: str = Field(..., min_length=1)
    auth_mode: str = "none"
    auth_token: str | None = None
    api_key_header: str | None = None
    custom_headers: dict[str, str] = Field(default_factory=dict)
    optional_sample_curl: str | None = None
    current_draft_config: dict[str, Any] = Field(default_factory=dict)
    resume_patch: dict[str, Any] | None = None
    previous_attempts: list[ProbeTraceEntry] = Field(default_factory=list)


class AutoCalibrateResult(BaseModel):
    status: str  # "verified" | "needs_user_input" | "failed"
    verified: bool = False
    attempts_used: int = 0
    sample_reply: str | None = None
    summary_message: str
    config: CalibratedConfig
    trace: list[ProbeTraceEntry] = Field(default_factory=list)
    progress_steps: list[CalibrationStepEvent] = Field(default_factory=list)
    candidate_paths: list[dict[str, str]] = Field(default_factory=list)
    needs_input_field: str | None = None
    needs_input_reason: str | None = None
    stateful_turn2_verified: bool | None = None


class CalibrationJobStatus(BaseModel):
    job_id: str
    status: str = "running"  # "running" | "completed" | "failed"
    current_step_index: int = 1
    current_step_label: str = "Validating target"
    progress_steps: list[CalibrationStepEvent] = Field(default_factory=list)
    result: AutoCalibrateResult | None = None
    error: str | None = None
