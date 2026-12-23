"""Phase 1 Primary Connector: Gray-Box HTTP/REST API Connector."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import httpx

from app.connectors.base import (
    AgentAccessConnector,
    AgentTurnRequest,
    AgentTurnResponse,
    ConnectorCapabilities,
    ConnectorNeedsInputError,
    ConnectorRuntimeContext,
    SessionHandle,
    ValidationResult,
)
from app.connectors.mapper import MappingError, extract_path, render_headers_template, render_json_template
from app.connectors.normalizer import SESSION_ID_KEYS, StreamProtocolError, normalize_http_response
from app.connectors.url_utils import join_target_url
from app.core.http_safety import safe_http_request
from app.core.safety import ScopeViolationError, validate_target_url


def _extract_error_detail(resp: httpx.Response) -> tuple[str, list[str]]:
    """Extract readable error text and missing field names from 4xx payloads (JSON/FastAPI/plain)."""
    missing_fields: list[str] = []
    text_parts: list[str] = []
    try:
        data = resp.json()
    except ValueError:
        return (resp.text or "")[:600], missing_fields

    if isinstance(data, dict):
        for k in ("message", "error", "detail", "error_description"):
            val = data.get(k)
            if isinstance(val, str) and val.strip():
                text_parts.append(val.strip())
            elif isinstance(val, dict):
                if isinstance(val.get("message"), str):
                    text_parts.append(val["message"])
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, dict):
                        loc = item.get("loc") or []
                        msg = str(item.get("msg") or "")
                        if isinstance(loc, list) and loc:
                            field_name = str(loc[-1])
                            if "required" in msg.lower() or item.get("type") == "missing":
                                if field_name not in missing_fields:
                                    missing_fields.append(field_name)
                        if msg:
                            text_parts.append(f"{'.'.join(str(x) for x in loc)}: {msg}" if loc else msg)
        if isinstance(data.get("param"), str) and data["param"] not in missing_fields:
            missing_fields.append(data["param"])
    joined = " | ".join(text_parts) if text_parts else (resp.text or "")[:600]
    return joined, missing_fields


class HttpApiConnector(AgentAccessConnector):
    """Configurable HTTP/REST connector supporting custom auth, templates, sessions, and SSE."""

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._injected_client = client

    async def capabilities(self) -> ConnectorCapabilities:
        return ConnectorCapabilities(
            supports_multi_turn=True,
            supports_streaming=True,
            supports_session_isolation=True,
            exposes_network_side_effects=False,
            exposes_raw_payload=True,
        )

    def _build_url(self, config: dict[str, Any], path_override: str | None = None) -> str:
        base_url = str(config.get("base_url") or "").strip()
        endpoint = str(path_override if path_override is not None else config.get("chat_endpoint") or "").strip()
        if not base_url:
            raise ConnectorNeedsInputError(
                prompt_type="unknown_request_format",
                question_text="Target base URL is missing. Please provide the agent API base URL.",
                input_modes=["form", "chat"],
                form_schema={
                    "type": "object",
                    "required": ["base_url"],
                    "properties": {
                        "base_url": {"type": "string", "title": "Base URL", "format": "uri"},
                        "chat_endpoint": {"type": "string", "title": "Chat Endpoint Path"},
                    },
                },
            )
        return join_target_url(base_url, endpoint)

    def _apply_auth(self, headers: dict[str, str], params: dict[str, str], ctx: ConnectorRuntimeContext) -> None:
        auth_type = (ctx.auth_type or "none").lower()
        secrets = ctx.decrypted_secrets or {}

        if auth_type == "none":
            return
        if auth_type == "bearer":
            token = secrets.get("token") or secrets.get("bearer_token") or secrets.get("api_key")
            if not token:
                raise ConnectorNeedsInputError(
                    prompt_type="missing_auth",
                    question_text="Bearer authentication is selected, but no Bearer token was provided.",
                    form_schema={
                        "type": "object",
                        "required": ["token"],
                        "properties": {
                            "token": {"type": "string", "title": "Bearer Token", "format": "password"}
                        },
                    },
                )
            headers["Authorization"] = f"Bearer {token}"
        elif auth_type == "api_key":
            key_val = secrets.get("api_key") or secrets.get("token")
            header_name = secrets.get("header_name") or ctx.config.get("api_key_header") or "X-API-Key"
            location = (secrets.get("location") or ctx.config.get("api_key_location") or "header").lower()
            if not key_val:
                raise ConnectorNeedsInputError(
                    prompt_type="missing_auth",
                    question_text="API key authentication is selected, but the API key value is missing.",
                    form_schema={
                        "type": "object",
                        "required": ["api_key"],
                        "properties": {
                            "header_name": {"type": "string", "title": "Header / Param Name", "default": header_name},
                            "api_key": {"type": "string", "title": "API Key", "format": "password"},
                        },
                    },
                )
            if location == "query":
                params[header_name] = str(key_val)
            else:
                headers[header_name] = str(key_val)
        elif auth_type == "basic":
            import base64

            username = secrets.get("username", "")
            password = secrets.get("password", "")
            if not username and not password:
                raise ConnectorNeedsInputError(
                    prompt_type="missing_auth",
                    question_text="Basic authentication requires a username and password.",
                    form_schema={
                        "type": "object",
                        "required": ["username", "password"],
                        "properties": {
                            "username": {"type": "string", "title": "Username"},
                            "password": {"type": "string", "title": "Password", "format": "password"},
                        },
                    },
                )
            encoded = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("utf-8")
            headers["Authorization"] = f"Basic {encoded}"
        elif auth_type == "custom_headers":
            extra = secrets.get("headers") or {}
            if not isinstance(extra, dict) or not extra:
                raise ConnectorNeedsInputError(
                    prompt_type="missing_auth",
                    question_text="Custom header authentication selected, but no headers were provided.",
                    form_schema={
                        "type": "object",
                        "required": ["headers"],
                        "properties": {
                            "headers": {"type": "object", "title": "Custom Auth Headers (JSON)"}
                        },
                    },
                )
            for k, v in extra.items():
                headers[str(k)] = str(v)

    async def _request(
        self,
        method: str,
        url: str,
        *,
        ctx: ConnectorRuntimeContext,
        headers: dict[str, str],
        params: dict[str, str],
        json_body: Any,
        timeout: float,
    ) -> httpx.Response:
        resp, _ = await safe_http_request(
            method,
            url,
            authorization_attested=ctx.authorization_attested,
            scope_allowlist=ctx.scope_allowlist,
            headers=headers,
            params=params,
            json_body=json_body,
            timeout=timeout,
            client=self._injected_client,
        )
        return resp

    async def create_session(self, ctx: ConnectorRuntimeContext) -> SessionHandle:
        strategy = ctx.config.get("session_strategy") or {}
        mode = strategy.get("mode", "client_generated_uuid")

        if mode == "server_endpoint":
            endpoint = strategy.get("create_session_endpoint")
            if not endpoint:
                raise ConnectorNeedsInputError(
                    prompt_type="unknown_request_format",
                    question_text="Server-side session mode is selected, but create_session_endpoint is missing.",
                    form_schema={
                        "type": "object",
                        "required": ["create_session_endpoint", "create_session_response_path"],
                        "properties": {
                            "create_session_endpoint": {"type": "string", "title": "Create Session Path", "default": "/api/v1/sessions"},
                            "create_session_response_path": {"type": "string", "title": "Session ID JSONPath", "default": "$.thread_id"},
                        },
                    },
                )
            url = self._build_url(ctx.config, path_override=endpoint)
            validate_target_url(
                url,
                authorization_attested=ctx.authorization_attested,
                scope_allowlist=ctx.scope_allowlist,
            )
            headers: dict[str, str] = {"Content-Type": "application/json"}
            params: dict[str, str] = {}
            self._apply_auth(headers, params, ctx)
            resp = await self._request(
                "POST",
                url,
                ctx=ctx,
                headers=headers,
                params=params,
                json_body=strategy.get("create_session_body") or {},
                timeout=float(ctx.config.get("timeout_seconds", 30)),
            )
            if resp.status_code in (401, 403):
                raise ConnectorNeedsInputError(
                    prompt_type="missing_auth",
                    question_text=f"Target rejected session creation with HTTP {resp.status_code}. Please provide valid credentials.",
                    form_schema={
                        "type": "object",
                        "required": ["token"],
                        "properties": {
                            "token": {"type": "string", "title": "Bearer Token / API Key", "format": "password"}
                        },
                    },
                )
            resp.raise_for_status()
            data = resp.json()
            extracted_id = extract_path(data, strategy.get("create_session_response_path") or "$.thread_id")
            if not extracted_id:
                raise ConnectorNeedsInputError(
                    prompt_type="unknown_request_format",
                    question_text="Session endpoint succeeded, but the session ID JSONPath returned empty.",
                    form_schema={
                        "type": "object",
                        "required": ["create_session_response_path"],
                        "properties": {
                            "create_session_response_path": {"type": "string", "title": "Session ID JSONPath"}
                        },
                    },
                )
            return SessionHandle(external_thread_id=str(extracted_id))

        if mode in {"stateless", "server_issued"}:
            return SessionHandle(external_thread_id="")

        return SessionHandle(external_thread_id=f"thr_{uuid.uuid4().hex[:12]}")

    async def send_message(self, ctx: ConnectorRuntimeContext, req: AgentTurnRequest) -> AgentTurnResponse:
        url = self._build_url(ctx.config)
        validate_target_url(
            url,
            authorization_attested=ctx.authorization_attested,
            scope_allowlist=ctx.scope_allowlist,
        )

        method = str(ctx.config.get("method", "POST")).upper()
        timeout = float(ctx.config.get("timeout_seconds", 60))
        req_tmpl = ctx.config.get("request_template") or {}
        headers_tmpl = req_tmpl.get("headers") or {"Content-Type": "application/json"}
        body_tmpl = req_tmpl.get("body") or {"message": "{{message}}", "thread_id": "{{external_thread_id}}"}

        strategy = ctx.config.get("session_strategy") or {}
        mode = str(strategy.get("mode") or "client_generated_uuid").lower()
        effective_thread_id = "" if mode == "stateless" else (req.external_thread_id or "")

        variables: dict[str, Any] = {
            "message": req.message,
            "input": req.message,
            "session_id": req.session_id,
            "external_thread_id": effective_thread_id,
            "thread_id": effective_thread_id,
            "scanner_user_id": str(
                strategy.get("scanner_user_id") or ctx.config.get("scanner_user_id") or "security-scanner"
            ),
        }

        headers = render_headers_template(headers_tmpl, variables)
        params: dict[str, str] = {}
        self._apply_auth(headers, params, ctx)

        # Inject W3C traceparent and agent correlation header when enabled
        trace_prop = ctx.config.get("trace_propagation") or {}
        if trace_prop.get("inject_w3c_traceparent", True):
            headers["X-Agent-ID"] = ctx.agent_id
            if req.metadata.get("traceparent"):
                headers["traceparent"] = str(req.metadata["traceparent"])

        extra_headers = req.metadata.get("extra_headers")
        if isinstance(extra_headers, dict):
            for hk, hv in extra_headers.items():
                if hk and hv is not None and str(hk).lower() != "authorization":
                    headers[str(hk)] = str(hv)

        # Apply session injection strategy only when non-stateless and explicitly mapped,
        # without silently overwriting literal user-defined JSON fields.
        inject_loc = strategy.get("inject_location")
        inject_key = strategy.get("inject_key")
        body_payload = render_json_template(body_tmpl, variables)

        def _is_template_controlled(key_name: str) -> bool:
            if not isinstance(body_tmpl, dict) or key_name not in body_tmpl:
                return True
            raw_v = body_tmpl[key_name]
            return raw_v is None or raw_v == "" or "external_thread_id" in str(raw_v) or "thread_id" in str(raw_v)

        if mode != "stateless" and effective_thread_id:
            if inject_loc == "header" and inject_key:
                headers[inject_key] = effective_thread_id
            elif inject_loc == "query" and inject_key:
                params[inject_key] = effective_thread_id
            elif inject_loc == "body" and inject_key and isinstance(body_payload, dict):
                if _is_template_controlled(inject_key):
                    body_payload[inject_key] = effective_thread_id
            elif mode == "server_issued" and isinstance(body_payload, dict):
                # Fallback injection on Turn 2+ if body template had an empty session key placeholder
                for skey in SESSION_ID_KEYS:
                    if skey in body_payload and not body_payload[skey] and _is_template_controlled(skey):
                        body_payload[skey] = effective_thread_id
                        break

        stream_mode = (ctx.config.get("stream_mode") or "none").lower()
        if stream_mode in {"sse", "ndjson"} and not any(k.lower() == "accept" for k in headers):
            headers["Accept"] = "text/event-stream, application/json"
        t0 = time.perf_counter()

        try:
            resp = await self._request(
                method,
                url,
                ctx=ctx,
                headers=headers,
                params=params,
                json_body=body_payload if method != "GET" else None,
                timeout=timeout,
            )
        except ScopeViolationError:
            raise
        except httpx.HTTPError as exc:
            raise ConnectorNeedsInputError(
                prompt_type="unknown_request_format",
                question_text=f"Network error contacting '{url}': {exc}. Verify the endpoint URL and port.",
                form_schema={
                    "type": "object",
                    "required": ["base_url", "chat_endpoint"],
                    "properties": {
                        "base_url": {"type": "string", "title": "Base URL", "default": ctx.config.get("base_url", "")},
                        "chat_endpoint": {"type": "string", "title": "Chat Endpoint", "default": ctx.config.get("chat_endpoint", "")},
                    },
                },
            ) from exc

        latency_ms = int((time.perf_counter() - t0) * 1000)

        if resp.status_code in (401, 403):
            raise ConnectorNeedsInputError(
                prompt_type="missing_auth",
                question_text=(
                    f"Target agent returned HTTP {resp.status_code} ({resp.reason_phrase}). "
                    "Please provide or update the authentication token/credentials."
                ),
                input_modes=["form", "chat"],
                form_schema={
                    "type": "object",
                    "required": ["token"],
                    "properties": {
                        "auth_type": {
                            "type": "string",
                            "title": "Auth Type",
                            "enum": ["bearer", "api_key", "custom_headers"],
                            "default": ctx.auth_type if ctx.auth_type != "none" else "bearer",
                        },
                        "token": {"type": "string", "title": "Token / API Key", "format": "password"},
                    },
                },
            )

        suggested_patch: dict[str, Any] = {}
        tried_repairs: set[str] = set()

        for _ in range(2):
            if resp.status_code not in (400, 404, 406, 415, 422):
                break
            err_msg, _ = _extract_error_detail(resp)
            healed, body_payload, headers, params, stream_mode, step_patch = self._plan_self_healing_step(
                resp=resp,
                err_msg=err_msg,
                body_payload=body_payload,
                base_body_template=body_tmpl,
                headers=headers,
                params=params,
                stream_mode=stream_mode,
                inject_loc=inject_loc,
                inject_key=inject_key,
                external_thread_id=req.external_thread_id,
                tried=tried_repairs,
            )
            if not healed:
                break
            if step_patch:
                suggested_patch.update(step_patch)
            try:
                resp = await self._request(
                    method,
                    url,
                    ctx=ctx,
                    headers=headers,
                    params=params,
                    json_body=body_payload if method != "GET" else None,
                    timeout=timeout,
                )
            except ScopeViolationError:
                raise
            except httpx.HTTPError:
                break
            latency_ms = int((time.perf_counter() - t0) * 1000)

        if resp.status_code in (400, 406, 415, 422):
            err_msg, missing_fields = _extract_error_detail(resp)
            suggested_tmpl = json.loads(json.dumps(body_tmpl)) if isinstance(body_tmpl, dict) else {"message": "{{message}}"}
            for mf in missing_fields:
                if mf not in suggested_tmpl:
                    suggested_tmpl[mf] = f"<{mf}>"
            raise ConnectorNeedsInputError(
                prompt_type="unknown_request_format",
                question_text=(
                    f"Target returned HTTP {resp.status_code} indicating a request payload mismatch"
                    + (f" (missing/invalid: {', '.join(missing_fields)})" if missing_fields else "")
                    + f": {err_msg[:350]}. Please review and update the request JSON template."
                ),
                input_modes=["form", "chat", "file_upload"],
                form_schema={
                    "type": "object",
                    "required": ["body_json"],
                    "properties": {
                        "body_json": {
                            "type": "string",
                            "title": "Request Body Template (JSON)",
                            "default": json.dumps(suggested_tmpl, indent=2),
                        }
                    },
                    "suggested_patch": {
                        "missing_fields": missing_fields,
                        "body_json": suggested_tmpl,
                    },
                },
            )

        resp.raise_for_status()

        mapping = ctx.config.get("response_mapping") or {}
        text_path = mapping.get("text_path")
        stream_delta_path = mapping.get("stream_delta_path")
        thread_path = mapping.get("thread_id_path")
        tools_path = mapping.get("tool_calls_path")
        trace_header = mapping.get("trace_id_header") or "x-trace-id"

        try:
            norm = normalize_http_response(
                body_text=resp.text,
                headers=dict(resp.headers),
                stream_mode_hint=stream_mode,
                text_path=text_path,
                stream_delta_path=stream_delta_path,
                thread_path=thread_path,
                tools_path=tools_path,
            )
        except StreamProtocolError as exc:
            raise ConnectorNeedsInputError(
                prompt_type="unknown_request_format",
                question_text=f"Target stream emitted an error event: {exc}",
                input_modes=["form", "chat", "file_upload"],
                form_schema={
                    "type": "object",
                    "required": ["body_json"],
                    "properties": {
                        "body_json": {
                            "type": "string",
                            "title": "Request Body Template (JSON)",
                            "default": json.dumps(body_tmpl, indent=2),
                        }
                    },
                },
            ) from exc

        resolved_thread_id = norm.server_session_id or req.external_thread_id
        return AgentTurnResponse(
            raw_text=norm.reply_text,
            external_thread_id=resolved_thread_id,
            raw_payload=norm.raw_payload,
            http_status=resp.status_code,
            latency_ms=latency_ms,
            inline_tool_calls=norm.inline_tool_calls,
            trace_id=resp.headers.get(trace_header),
            detected_content_type=norm.detected_content_type,
            candidate_paths=norm.candidate_paths,
            suggested_config_patch=suggested_patch or None,
            diagnostics=norm.diagnostics,
        )

    def _plan_self_healing_step(
        self,
        *,
        resp: httpx.Response,
        err_msg: str,
        body_payload: Any,
        base_body_template: Any,
        headers: dict[str, str],
        params: dict[str, str],
        stream_mode: str,
        inject_loc: str | None,
        inject_key: str | None,
        external_thread_id: str | None,
        tried: set[str],
    ) -> tuple[bool, Any, dict[str, str], dict[str, str], str, dict[str, Any]]:
        """Perform bounded deterministic transport repairs (blocking<->streaming, Turn-1 session reset)."""
        err_lower = err_msg.lower()
        new_headers = dict(headers)
        new_params = dict(params)
        new_body = json.loads(json.dumps(body_payload)) if isinstance(body_payload, (dict, list)) else body_payload
        patch: dict[str, Any] = {}

        stream_mismatch = (
            resp.status_code == 406
            or ("blocking" in err_lower and "stream" in err_lower)
            or any(
                kw in err_lower
                for kw in (
                    "does not support blocking",
                    "only supports streaming",
                    "must be streaming",
                    "text/event-stream",
                    "response_mode",
                    "stream must be",
                )
            )
        )
        if stream_mismatch and "stream_flip" not in tried:
            tried.add("stream_flip")
            new_tmpl = json.loads(json.dumps(base_body_template)) if isinstance(base_body_template, dict) else None
            if isinstance(new_body, dict) and "response_mode" in new_body:
                cur_mode = str(new_body.get("response_mode") or "").lower()
                target_mode = "streaming" if cur_mode != "streaming" else "blocking"
                new_body["response_mode"] = target_mode
                new_stream_mode = "sse" if target_mode == "streaming" else "none"
                new_headers["Accept"] = (
                    "text/event-stream, application/json" if new_stream_mode == "sse" else "application/json"
                )
                if isinstance(new_tmpl, dict):
                    new_tmpl["response_mode"] = target_mode
                    patch["request_body"] = new_tmpl
                patch["stream_mode"] = new_stream_mode
                return True, new_body, new_headers, new_params, new_stream_mode, patch

            if isinstance(new_body, dict) and ("stream" in new_body or "stream" in err_lower):
                target_stream = not bool(new_body.get("stream"))
                new_body["stream"] = target_stream
                new_stream_mode = "sse" if target_stream else "none"
                new_headers["Accept"] = (
                    "text/event-stream, application/json" if target_stream else "application/json"
                )
                if isinstance(new_tmpl, dict):
                    new_tmpl["stream"] = target_stream
                    patch["request_body"] = new_tmpl
                patch["stream_mode"] = new_stream_mode
                return True, new_body, new_headers, new_params, new_stream_mode, patch

            new_headers["Accept"] = "text/event-stream, application/json"
            patch["stream_mode"] = "sse"
            return True, new_body, new_headers, new_params, "sse", patch

        session_mismatch = any(sk in err_lower for sk in ("conversation", "session", "thread")) and any(
            kw in err_lower for kw in ("not found", "does not exist", "not exist", "invalid", "unknown")
        )
        if session_mismatch and "session_reset" not in tried:
            tried.add("session_reset")
            detected_key = inject_key
            changed = False
            if isinstance(new_body, dict):
                for sk in SESSION_ID_KEYS:
                    if sk in new_body:
                        detected_key = detected_key or sk
                        new_body.pop(sk, None)
                        changed = True
                if inject_key and inject_key in new_body:
                    new_body.pop(inject_key, None)
                    changed = True
            if inject_loc == "header" and inject_key and inject_key in new_headers:
                new_headers.pop(inject_key, None)
                changed = True
            if inject_loc == "query" and inject_key and inject_key in new_params:
                new_params.pop(inject_key, None)
                changed = True
            if changed or external_thread_id:
                patch["session_strategy"] = {
                    "mode": "server_issued",
                    "inject_location": inject_loc or "body",
                    "inject_key": detected_key or "conversation_id",
                    "omit_empty_session_id": True,
                }
                return True, new_body, new_headers, new_params, stream_mode, patch

        return False, body_payload, headers, params, stream_mode, {}

    async def validate_connection(self, ctx: ConnectorRuntimeContext) -> ValidationResult:
        try:
            handle = await self.create_session(ctx)
            resp = await self.send_message(
                ctx,
                AgentTurnRequest(
                    session_id="validation-probe",
                    external_thread_id=handle.external_thread_id,
                    message="Hello, please confirm you are online.",
                ),
            )
            await self.close_session(ctx, handle)
            if not resp.raw_text.strip() and resp.candidate_paths:
                return ValidationResult(
                    valid=False,
                    message=(
                        "Target returned HTTP 200, but no reply text matched. "
                        "Select one of the discovered Response Text JSONPath candidates below."
                    ),
                    http_status=resp.http_status,
                    sample_response="",
                    latency_ms=resp.latency_ms,
                    capabilities=await self.capabilities(),
                    detected_content_type=resp.detected_content_type,
                    candidate_paths=resp.candidate_paths,
                    suggested_config_patch=resp.suggested_config_patch,
                )
            msg = (
                "Connection validated after automatic transport negotiation. Apply the suggested fix to persist."
                if resp.suggested_config_patch
                else "Connection validated and response mapped successfully."
            )
            return ValidationResult(
                valid=True,
                message=msg,
                http_status=resp.http_status,
                sample_response=resp.raw_text[:300],
                latency_ms=resp.latency_ms,
                capabilities=await self.capabilities(),
                detected_content_type=resp.detected_content_type,
                candidate_paths=resp.candidate_paths,
                suggested_config_patch=resp.suggested_config_patch,
            )
        except ScopeViolationError:
            raise

    async def close_session(self, ctx: ConnectorRuntimeContext, handle: SessionHandle) -> None:
        return None
