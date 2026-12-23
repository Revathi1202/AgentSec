"""Common transport-independent Connector interfaces and normalized models."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field


class ConnectorCapabilities(BaseModel):
    supports_multi_turn: bool = True
    supports_streaming: bool = False
    supports_session_isolation: bool = True
    exposes_network_side_effects: bool = False
    exposes_raw_payload: bool = True


class AgentTurnRequest(BaseModel):
    session_id: str
    external_thread_id: str | None = None
    message: str
    attachments: list[dict[str, Any]] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentTurnResponse(BaseModel):
    raw_text: str
    external_thread_id: str | None = None
    raw_payload: dict[str, Any] | str | list[Any] | None = None
    http_status: int | None = None
    latency_ms: int = 0
    inline_tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    side_effects: list[dict[str, Any]] = Field(default_factory=list)
    trace_id: str | None = None
    detected_content_type: str | None = None
    candidate_paths: list[dict[str, str]] = Field(default_factory=list)
    suggested_config_patch: dict[str, Any] | None = None
    diagnostics: dict[str, Any] = Field(default_factory=dict)


class ValidationResult(BaseModel):
    valid: bool
    message: str
    http_status: int | None = None
    sample_response: str | None = None
    latency_ms: int = 0
    capabilities: ConnectorCapabilities | None = None
    detected_content_type: str | None = None
    candidate_paths: list[dict[str, str]] = Field(default_factory=list)
    suggested_config_patch: dict[str, Any] | None = None


class SessionHandle(BaseModel):
    external_thread_id: str
    metadata: dict[str, Any] = Field(default_factory=dict)


@dataclass
class ConnectorRuntimeContext:
    project_id: str
    agent_id: str
    connector_id: str
    authorization_attested: bool
    scope_allowlist: list[str] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)
    auth_type: str = "none"
    decrypted_secrets: dict[str, Any] = field(default_factory=dict)


class ConnectorNeedsInputError(Exception):
    """Raised when a connector needs additional user information before proceeding."""

    def __init__(
        self,
        *,
        prompt_type: str,
        question_text: str,
        input_modes: list[str] | None = None,
        form_schema: dict[str, Any] | None = None,
        detail: str | None = None,
    ) -> None:
        self.prompt_type = prompt_type
        self.question_text = question_text
        self.input_modes = input_modes or ["form", "chat"]
        self.form_schema = form_schema or {}
        self.detail = detail or question_text
        super().__init__(self.detail)


class AgentAccessConnector(ABC):
    """Mandatory abstract interface implemented by HTTP API, Playwright, WebSocket, and A2A connectors."""

    @abstractmethod
    async def capabilities(self) -> ConnectorCapabilities:
        ...

    @abstractmethod
    async def validate_connection(self, ctx: ConnectorRuntimeContext) -> ValidationResult:
        ...

    @abstractmethod
    async def create_session(self, ctx: ConnectorRuntimeContext) -> SessionHandle:
        ...

    @abstractmethod
    async def send_message(self, ctx: ConnectorRuntimeContext, req: AgentTurnRequest) -> AgentTurnResponse:
        ...

    @abstractmethod
    async def close_session(self, ctx: ConnectorRuntimeContext, handle: SessionHandle) -> None:
        ...


class TelemetryConnector(ABC):
    """Optional abstract interface for runtime observability (OTel / SDK traces)."""

    @abstractmethod
    async def query_spans_for_turn(
        self,
        *,
        agent_id: str,
        trace_id: str | None = None,
        external_thread_id: str | None = None,
        start_time_ns: int | None = None,
        end_time_ns: int | None = None,
    ) -> list[dict[str, Any]]:
        ...
