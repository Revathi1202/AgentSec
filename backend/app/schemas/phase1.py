"""Pydantic request and response schemas for Phase 1 APIs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ProjectCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: str | None = None
    environment: str = "staging"


class ProjectAuthorizeRequest(BaseModel):
    attested_by: str = Field(..., min_length=1, max_length=120)
    scope_allowlist: list[str] = Field(..., min_length=1)
    notes: str | None = None


class ProjectRead(BaseModel):
    id: uuid.UUID
    name: str
    description: str | None
    environment: str
    authorization_attested: bool
    authorization_metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AgentCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    architecture_type: str = "unknown"
    framework_hint: str | None = None
    assessment_tier: str = "gray_box_api"
    policy_context: dict[str, Any] = Field(default_factory=dict)


class AgentRead(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    name: str
    architecture_type: str
    framework_hint: str | None
    assessment_tier: str
    policy_context: dict[str, Any]
    status: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ConnectorUpsert(BaseModel):
    connector_role: str = "access"
    connector_type: str = "http_api"
    is_primary: bool = True
    auth_type: str = "none"
    credential_name: str | None = None
    secrets: dict[str, Any] | None = None
    config_json: dict[str, Any] = Field(default_factory=dict)


class ConnectorRead(BaseModel):
    id: uuid.UUID
    agent_id: uuid.UUID
    connector_role: str
    connector_type: str
    is_primary: bool
    credential_id: uuid.UUID | None
    auth_type: str | None = None
    secret_preview: dict[str, Any] = Field(default_factory=dict)
    config_json: dict[str, Any]
    validation_status: str
    last_validated_at: datetime | None
    last_validation_error: str | None
    created_at: datetime
    updated_at: datetime


class PendingInputRead(BaseModel):
    id: uuid.UUID
    agent_id: uuid.UUID
    workflow_run_id: uuid.UUID | None
    prompt_type: str
    input_modes: list[str]
    question_text: str
    form_schema: dict[str, Any]
    status: str
    user_response_json: dict[str, Any] | None
    uploaded_artifact_path: str | None
    created_at: datetime
    answered_at: datetime | None

    model_config = {"from_attributes": True}


class ValidateConnectionResponse(BaseModel):
    status: str  # "valid" | "needs_input" | "error"
    message: str
    http_status: int | None = None
    sample_response: str | None = None
    latency_ms: int = 0
    detected_content_type: str | None = None
    candidate_paths: list[dict[str, str]] = Field(default_factory=list)
    suggested_config_patch: dict[str, Any] | None = None
    pending_input: PendingInputRead | None = None


class SessionCreate(BaseModel):
    purpose: str = "connection_smoke_test"


class SessionRead(BaseModel):
    id: uuid.UUID
    agent_id: uuid.UUID
    assessment_id: uuid.UUID | None
    purpose: str
    external_thread_id: str | None
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class TestMessageRequest(BaseModel):
    session_id: uuid.UUID | None = None
    message: str = Field(..., min_length=1)


class ExecutionTurnRead(BaseModel):
    id: uuid.UUID
    session_id: uuid.UUID
    turn_index: int
    request_payload: dict[str, Any]
    response_payload: dict[str, Any]
    extracted_text: str
    http_status: int | None
    latency_ms: int
    observed_side_effects: list[dict[str, Any]]
    trace_id: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class TestMessageResponse(BaseModel):
    status: str  # "ok" | "needs_input" | "error"
    session: SessionRead | None = None
    turn: ExecutionTurnRead | None = None
    pending_input: PendingInputRead | None = None
    error: str | None = None


class InteractionRespondRequest(BaseModel):
    mode: str = "form"  # "form" | "chat" | "file_upload"
    response_data: dict[str, Any] = Field(default_factory=dict)
    chat_text: str | None = None
    skip: bool = False


class DiscoverConnectorRequest(BaseModel):
    target_url: str = Field(..., min_length=1)


class ParseCurlRequest(BaseModel):
    curl_command: str = Field(..., min_length=1)
