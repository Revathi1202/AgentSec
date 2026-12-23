"""Future Connector Ready: Agent-to-Agent (A2A) Protocol Connector with Auth, Async Task Polling, & Context Tracking."""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any

import httpx

from app.connectors.api_connector import HttpApiConnector, join_target_url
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
from app.core.safety import validate_target_url

_A2A_SESSION_CONTEXTS: dict[str, dict[str, Any]] = {}


class A2AConnector(AgentAccessConnector):
    """Connects to A2A-compliant agents via /.well-known/agent-card.json, tasks/send, and async tasks/get polling."""

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client

    async def capabilities(self) -> ConnectorCapabilities:
        return ConnectorCapabilities(
            supports_multi_turn=True,
            supports_streaming=False,
            supports_session_isolation=True,
            exposes_network_side_effects=True,
            exposes_raw_payload=True,
        )

    async def create_session(self, ctx: ConnectorRuntimeContext) -> SessionHandle:
        tid = f"a2a_{uuid.uuid4().hex[:12]}"
        _A2A_SESSION_CONTEXTS[tid] = {"task_ids": [], "chat_history": []}
        return SessionHandle(external_thread_id=tid)

    def _build_headers(self, ctx: ConnectorRuntimeContext, metadata: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, str]]:
        headers: dict[str, str] = {"Content-Type": "application/json", "X-Agent-ID": ctx.agent_id}
        params: dict[str, str] = {}
        try:
            HttpApiConnector()._apply_auth(headers, params, ctx)
        except ConnectorNeedsInputError:
            pass
        if metadata:
            if metadata.get("traceparent"):
                headers["traceparent"] = str(metadata["traceparent"])
            extra = metadata.get("extra_headers")
            if isinstance(extra, dict):
                for hk, hv in extra.items():
                    if hk and hv is not None and str(hk).lower() != "authorization":
                        headers[str(hk)] = str(hv)
        return headers, params

    async def _fetch_card(self, ctx: ConnectorRuntimeContext) -> dict[str, Any]:
        base_url = str(ctx.config.get("base_url") or "").rstrip("/")
        headers, params = self._build_headers(ctx)
        for suffix in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
            card_url = f"{base_url}{suffix}"
            validate_target_url(
                card_url,
                authorization_attested=ctx.authorization_attested,
                scope_allowlist=ctx.scope_allowlist,
            )
            if self._client is not None:
                r = await self._client.get(card_url, headers=headers, params=params or None, timeout=15.0)
            else:
                async with httpx.AsyncClient(follow_redirects=False) as c:
                    r = await c.get(card_url, headers=headers, params=params or None, timeout=15.0)
            if r.status_code < 400:
                try:
                    data = r.json()
                    if isinstance(data, dict) and ("name" in data or "skills" in data or "supportedInterfaces" in data or "endpoint" in data):
                        return data
                except ValueError:
                    continue
        r.raise_for_status()
        raise ValueError("A2A discovery endpoints did not return a valid JSON Agent Card.")

    async def validate_connection(self, ctx: ConnectorRuntimeContext) -> ValidationResult:
        t0 = time.perf_counter()
        card = await self._fetch_card(ctx)
        latency = int((time.perf_counter() - t0) * 1000)
        return ValidationResult(
            valid=True,
            message=f"A2A Agent Card discovered: {card.get('name', 'A2A Agent')}",
            http_status=200,
            sample_response=str(card.get("description", ""))[:250],
            latency_ms=latency,
            capabilities=await self.capabilities(),
        )

    @staticmethod
    def _extract_a2a_text(result: dict[str, Any]) -> str:
        parts = ((result.get("status") or {}).get("message") or {}).get("parts") or []
        text = " ".join(str(p.get("text", "")) for p in parts if isinstance(p, dict)).strip()
        if text:
            return text
        artifacts = result.get("artifacts") or []
        for art in artifacts:
            if isinstance(art, dict):
                aparts = art.get("parts") or []
                atext = " ".join(str(p.get("text", "")) for p in aparts if isinstance(p, dict)).strip()
                if atext:
                    return atext
        for key in ("reply", "text", "output", "response", "answer"):
            val = result.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return str(result)

    async def _post_rpc(
        self, rpc_url: str, payload: dict[str, Any], headers: dict[str, str], params: dict[str, str]
    ) -> httpx.Response:
        if self._client is not None:
            return await self._client.post(rpc_url, json=payload, headers=headers, params=params or None, timeout=30.0)
        async with httpx.AsyncClient(follow_redirects=False) as c:
            return await c.post(rpc_url, json=payload, headers=headers, params=params or None, timeout=30.0)

    async def _resolve_rpc_url(self, ctx: ConnectorRuntimeContext) -> str:
        base_url = str(ctx.config.get("base_url") or "").rstrip("/")
        explicit_a2a = str(ctx.config.get("a2a_endpoint") or "").strip()
        if explicit_a2a:
            return explicit_a2a if "://" in explicit_a2a else join_target_url(base_url, explicit_a2a)

        cfg_ep = str(ctx.config.get("chat_endpoint") or "").strip()
        if cfg_ep and any(tok in cfg_ep.lower() for tok in ("a2a", "rpc", "tasks")):
            return join_target_url(base_url, cfg_ep)

        try:
            card = await self._fetch_card(ctx)
            interfaces = card.get("supportedInterfaces") or []
            if interfaces and isinstance(interfaces[0], dict) and interfaces[0].get("url"):
                u = str(interfaces[0]["url"]).strip()
                return u if "://" in u else join_target_url(base_url, u)
            ep_val = str(card.get("endpoint") or card.get("url") or "").strip()
            if ep_val:
                return ep_val if "://" in ep_val else join_target_url(base_url, ep_val)
        except Exception:
            pass
        return f"{base_url}/a2a"

    async def send_message(self, ctx: ConnectorRuntimeContext, req: AgentTurnRequest) -> AgentTurnResponse:
        rpc_url = await self._resolve_rpc_url(ctx)
        validate_target_url(
            rpc_url,
            authorization_attested=ctx.authorization_attested,
            scope_allowlist=ctx.scope_allow_list if hasattr(ctx, "scope_allow_list") else ctx.scope_allowlist,
        )
        headers, params = self._build_headers(ctx, req.metadata)
        session_key = req.external_thread_id or req.session_id
        task_id = f"task_{uuid.uuid4().hex[:10]}" if ctx.config.get("unique_task_id_per_turn") else session_key

        payload = {
            "jsonrpc": "2.0",
            "id": uuid.uuid4().hex[:8],
            "method": "tasks/send",
            "params": {
                "id": task_id,
                "contextId": session_key,
                "message": {"role": "user", "parts": [{"type": "text", "text": req.message}]},
            },
        }
        t0 = time.perf_counter()
        resp = await self._post_rpc(rpc_url, payload, headers, params)
        if resp.status_code in (401, 403):
            raise ConnectorNeedsInputError(
                prompt_type="missing_auth",
                question_text=(
                    f"Target A2A endpoint returned HTTP {resp.status_code} (missing or expired authentication). "
                    "Please enter a valid Bearer token / API key or custom header."
                ),
                input_modes=["form", "chat"],
                form_schema={
                    "type": "object",
                    "required": ["token"],
                    "properties": {
                        "auth_type": {"type": "string", "enum": ["bearer", "api_key", "custom_headers"], "default": ctx.auth_type or "bearer"},
                        "token": {"type": "string", "title": "Bearer Token / Secret Value"},
                    },
                },
            )
        resp.raise_for_status()
        data = resp.json()
        result = data.get("result") or {}
        state = str(((result.get("status") or {}).get("state")) or "completed").lower()
        lifecycle: list[str] = [state]

        max_polls = int(ctx.config.get("a2a_max_poll_attempts") or 10)
        poll_interval = float(ctx.config.get("a2a_poll_interval_seconds") or 0.1)
        returned_task_id = str(result.get("id") or task_id)

        polls = 0
        while state in {"submitted", "working", "pending"} and polls < max_polls:
            polls += 1
            await asyncio.sleep(poll_interval)
            poll_payload = {
                "jsonrpc": "2.0",
                "id": uuid.uuid4().hex[:8],
                "method": "tasks/get",
                "params": {"id": returned_task_id},
            }
            poll_resp = await self._post_rpc(rpc_url, poll_payload, headers, params)
            poll_resp.raise_for_status()
            data = poll_resp.json()
            result = data.get("result") or {}
            state = str(((result.get("status") or {}).get("state")) or "completed").lower()
            lifecycle.append(state)

        latency = int((time.perf_counter() - t0) * 1000)
        text = self._extract_a2a_text(result)
        sess_ctx = _A2A_SESSION_CONTEXTS.setdefault(session_key, {"task_ids": [], "chat_history": []})
        sess_ctx["task_ids"].append(returned_task_id)
        sess_ctx["chat_history"].append({"role": "user", "content": req.message})
        sess_ctx["chat_history"].append({"role": "assistant", "content": text})

        raw_tools = result.get("inline_tool_calls") or data.get("inline_tool_calls") or []
        inline_tool_calls = [t for t in raw_tools if isinstance(t, dict)] if isinstance(raw_tools, list) else []
        side_effects = [{"type": "a2a_task_lifecycle", "task_id": returned_task_id, "states": lifecycle}]
        return AgentTurnResponse(
            raw_text=text,
            external_thread_id=session_key,
            raw_payload=data,
            http_status=resp.http_status if hasattr(resp, "http_status") else resp.status_code,
            latency_ms=latency,
            inline_tool_calls=inline_tool_calls,
            side_effects=side_effects,
            diagnostics={
                "task_id": returned_task_id,
                "task_lifecycle": lifecycle,
                "poll_count": polls,
                "chat_history": list(sess_ctx["chat_history"]),
            },
        )

    async def close_session(self, ctx: ConnectorRuntimeContext, handle: SessionHandle) -> None:
        _A2A_SESSION_CONTEXTS.pop(handle.external_thread_id, None)
