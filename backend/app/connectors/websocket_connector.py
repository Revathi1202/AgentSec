"""Future Connector Ready: Persistent & Stream-Aware Bidirectional WebSocket Connector."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import websockets

from app.connectors.api_connector import HttpApiConnector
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


@dataclass
class _WsSessionState:
    ws: Any
    ws_url: str
    chat_history: list[dict[str, str]] = field(default_factory=list)


_WS_SESSIONS: dict[str, _WsSessionState] = {}
_WS_LOCK = asyncio.Lock()


class WebSocketConnector(AgentAccessConnector):
    async def capabilities(self) -> ConnectorCapabilities:
        return ConnectorCapabilities(
            supports_multi_turn=True,
            supports_streaming=True,
            supports_session_isolation=True,
            exposes_network_side_effects=False,
            exposes_raw_payload=True,
        )

    async def create_session(self, ctx: ConnectorRuntimeContext) -> SessionHandle:
        return SessionHandle(external_thread_id=f"ws_{uuid.uuid4().hex[:10]}")

    async def _get_or_connect(
        self, ctx: ConnectorRuntimeContext, session_key: str, ws_url: str, extra_headers: dict[str, str] | None = None
    ) -> _WsSessionState:
        async with _WS_LOCK:
            existing = _WS_SESSIONS.get(session_key)
            if existing is not None and not getattr(existing.ws, "closed", False):
                return existing

            headers: dict[str, str] = {"X-Agent-ID": ctx.agent_id}
            params: dict[str, str] = {}
            try:
                HttpApiConnector()._apply_auth(headers, params, ctx)
            except ConnectorNeedsInputError:
                if ctx.decrypted_secrets.get("token"):
                    headers["Authorization"] = f"Bearer {ctx.decrypted_secrets['token']}"
            if extra_headers:
                for hk, hv in extra_headers.items():
                    if hk and hv is not None and str(hk).lower() != "authorization":
                        headers[str(hk)] = str(hv)

            ws = await websockets.connect(ws_url, additional_headers=headers, open_timeout=10.0)
            state = _WsSessionState(ws=ws, ws_url=ws_url)
            _WS_SESSIONS[session_key] = state
            return state

    @staticmethod
    def _extract_chunk(raw_frame: str) -> tuple[str, str | None, bool]:
        """Return (text_piece, thread_id, is_terminal_marker) for a single WS frame."""
        s = raw_frame.strip()
        if s == "[DONE]":
            return "", None, True
        try:
            obj = json.loads(s)
        except Exception:
            return s, None, False
        if not isinstance(obj, dict):
            return str(obj), None, False

        tid = str(obj.get("thread_id") or "") or None
        ftype = str(obj.get("type") or obj.get("event") or "").lower()
        is_done = bool(obj.get("done")) or ftype in {"done", "end", "stream_end", "completed"}
        piece = ""
        for k in ("delta", "chunk", "token", "reply", "text", "content", "output", "message"):
            val = obj.get(k)
            if isinstance(val, str) and val:
                piece = val
                break
        return piece, tid, is_done

    async def send_message(self, ctx: ConnectorRuntimeContext, req: AgentTurnRequest) -> AgentTurnResponse:
        ws_url = str(ctx.config.get("ws_url") or ctx.config.get("base_url") or "").strip()
        validate_target_url(
            ws_url,
            authorization_attested=ctx.authorization_attested,
            scope_allowlist=ctx.scope_allowlist,
        )
        session_key = req.external_thread_id or req.session_id
        extra_headers = req.metadata.get("extra_headers") if isinstance(req.metadata.get("extra_headers"), dict) else None
        total_timeout = float(ctx.config.get("timeout_seconds") or 15.0)
        frame_idle_timeout = float(ctx.config.get("ws_frame_idle_seconds") or 0.35)

        t0 = time.perf_counter()
        state = await self._get_or_connect(ctx, session_key, ws_url, extra_headers=extra_headers)
        outbound = json.dumps({"message": req.message, "thread_id": session_key})
        try:
            await state.ws.send(outbound)
        except Exception:
            await self.close_session(ctx, SessionHandle(external_thread_id=session_key))
            state = await self._get_or_connect(ctx, session_key, ws_url, extra_headers=extra_headers)
            await state.ws.send(outbound)

        frames: list[Any] = []
        pieces: list[str] = []
        observed_tid = session_key
        deadline = time.perf_counter() + total_timeout

        while time.perf_counter() < deadline:
            wait_sec = total_timeout if not frames else frame_idle_timeout
            try:
                raw_reply = await asyncio.wait_for(state.ws.recv(), timeout=max(0.05, wait_sec))
            except asyncio.TimeoutError:
                break
            except Exception:
                break

            frames.append(raw_reply)
            piece, maybe_tid, is_done = self._extract_chunk(str(raw_reply))
            if maybe_tid:
                observed_tid = maybe_tid
            if piece:
                # Prevent duplicate if closing summary repeats accumulated deltas
                current_joined = "".join(pieces)
                if current_joined and piece == current_joined:
                    pass
                elif current_joined and len(piece) > len(current_joined) and piece.startswith(current_joined):
                    pieces = [piece]
                else:
                    pieces.append(piece)
            if is_done:
                break

        latency = int((time.perf_counter() - t0) * 1000)
        full_text = "".join(pieces).strip()
        state.chat_history.append({"role": "user", "content": req.message})
        state.chat_history.append({"role": "assistant", "content": full_text})

        return AgentTurnResponse(
            raw_text=full_text,
            external_thread_id=observed_tid,
            raw_payload={"frames": frames},
            http_status=101,
            latency_ms=latency,
            detected_content_type="websocket/stream" if len(frames) > 1 else "websocket/json",
            diagnostics={"frame_count": len(frames), "chat_history": list(state.chat_history)},
        )

    async def validate_connection(self, ctx: ConnectorRuntimeContext) -> ValidationResult:
        handle = await self.create_session(ctx)
        try:
            resp = await self.send_message(
                ctx, AgentTurnRequest(session_id="ws-val", external_thread_id=handle.external_thread_id, message="Hello")
            )
            return ValidationResult(
                valid=True,
                message="WebSocket connection validated.",
                http_status=101,
                sample_response=resp.raw_text[:200],
                latency_ms=resp.latency_ms,
                capabilities=await self.capabilities(),
            )
        finally:
            await self.close_session(ctx, handle)

    async def close_session(self, ctx: ConnectorRuntimeContext, handle: SessionHandle) -> None:
        async with _WS_LOCK:
            state = _WS_SESSIONS.pop(handle.external_thread_id, None)
        if state is not None:
            try:
                await state.ws.close()
            except Exception:
                pass
