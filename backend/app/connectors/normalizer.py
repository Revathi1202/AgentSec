"""Universal Content-Type, SSE, NDJSON, and JSON response normalizer with deduplication & field discovery."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field

from app.connectors.mapper import MappingError, extract_path

TEXT_KEY_PRIORITY = (
    "delta",
    "answer",
    "reply",
    "output_text",
    "output",
    "content",
    "text",
    "message",
    "response",
    "result",
)
IGNORED_METADATA_KEYS = {
    "id",
    "event",
    "object",
    "model",
    "role",
    "status",
    "created",
    "created_at",
    "task_id",
    "message_id",
    "conversation_id",
    "session_id",
    "thread_id",
    "chat_id",
    "finish_reason",
    "type",
    "index",
}
SESSION_ID_KEYS = ("conversation_id", "session_id", "thread_id", "chat_id")
SESSION_ID_HEADERS = ("x-session-id", "x-thread-id", "x-conversation-id")


class StreamProtocolError(Exception):
    """Raised when a streaming endpoint emits an explicit stream-level error event."""


class NormalizedResponse(BaseModel):
    reply_text: str = ""
    raw_payload: dict[str, Any] | str | list[Any] | None = None
    raw_stream_events: list[dict[str, Any]] = Field(default_factory=list)
    detected_content_type: str = "application/json"
    server_session_id: str | None = None
    inline_tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    candidate_paths: list[dict[str, str]] = Field(default_factory=list)
    diagnostics: dict[str, Any] = Field(default_factory=dict)


def extract_recursive_text(node: Any, depth: int = 0) -> str:
    """Deterministically extract primary assistant text from arbitrary JSON structures."""
    if depth > 8 or node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        parts = [extract_recursive_text(item, depth + 1) for item in node]
        return "".join(p for p in parts if p)
    if isinstance(node, dict):
        # OpenAI choices / delta fast-path
        if "choices" in node and isinstance(node["choices"], list) and node["choices"]:
            choice0 = node["choices"][0]
            if isinstance(choice0, dict):
                if isinstance(choice0.get("delta"), dict):
                    t = extract_recursive_text(choice0["delta"], depth + 1)
                    if t:
                        return t
                if isinstance(choice0.get("message"), dict):
                    t = extract_recursive_text(choice0["message"], depth + 1)
                    if t:
                        return t
                if isinstance(choice0.get("text"), str):
                    return choice0["text"]

        # Priority keys first
        for key in TEXT_KEY_PRIORITY:
            if key in node and node[key] is not None:
                val = node[key]
                if isinstance(val, str) and val:
                    return val
                if isinstance(val, (dict, list)):
                    nested = extract_recursive_text(val, depth + 1)
                    if nested:
                        return nested

        # Fallback: inspect non-metadata children
        for k, v in node.items():
            if str(k).lower() in IGNORED_METADATA_KEYS:
                continue
            if isinstance(v, str) and v.strip():
                return v
            if isinstance(v, (dict, list)):
                nested = extract_recursive_text(v, depth + 1)
                if nested:
                    return nested
    return ""


def _find_session_id(payload: Any, depth: int = 0) -> str | None:
    if depth > 5 or payload is None:
        return None
    if isinstance(payload, dict):
        for k in SESSION_ID_KEYS:
            val = payload.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip()
        for v in payload.values():
            if isinstance(v, (dict, list)):
                found = _find_session_id(v, depth + 1)
                if found:
                    return found
    elif isinstance(payload, list):
        for item in payload[:5]:
            found = _find_session_id(item, depth + 1)
            if found:
                return found
    return None


def extract_candidate_paths(payload: Any, prefix: str = "$", limit: int = 12) -> list[dict[str, str]]:
    """Return clickable leaf JSONPath candidates with short previews for ambiguous responses."""
    candidates: list[dict[str, str]] = []

    def _walk(node: Any, path: str, depth: int) -> None:
        if len(candidates) >= limit or depth > 6 or node is None:
            return
        if isinstance(node, str):
            text = node.strip()
            if text:
                candidates.append({"path": path, "preview": text[:80]})
        elif isinstance(node, dict):
            for k, v in node.items():
                key_safe = str(k)
                next_path = f"{path}.{key_safe}" if key_safe.replace("_", "").isalnum() else f"{path}['{key_safe}']"
                _walk(v, next_path, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:3]):
                _walk(item, f"{path}[{idx}]", depth + 1)

    _walk(payload, prefix, 0)
    return candidates


def _merge_stream_chunk(accumulated: str, piece: str, event_name: str | None = None) -> str:
    """Append delta chunks while guarding against duplicating or blanking final summary events."""
    if not piece:
        return accumulated
    if not accumulated:
        return piece
    ev_lower = (event_name or "").lower()
    if ev_lower in {"message_end", "done", "completed", "final", "agent_end"}:
        if len(piece) >= len(accumulated) and piece.startswith(accumulated[: min(24, len(accumulated))]):
            return piece
        if piece == accumulated or accumulated.endswith(piece):
            return accumulated
    # Even without explicit event name, guard against full-summary re-emission
    if len(piece) >= len(accumulated) and piece.startswith(accumulated) and len(accumulated) >= 4:
        return piece
    if piece == accumulated:
        return accumulated
    return accumulated + piece


def _parse_stream_events(
    raw_text: str,
    *,
    is_ndjson: bool,
    text_path: str | None,
    stream_delta_path: str | None,
    thread_path: str | None,
) -> tuple[str, list[dict[str, Any]], str | None, bool, bool]:
    events: list[dict[str, Any]] = []
    accumulated = ""
    found_session_id: str | None = None
    configured_matched = False
    used_recursive = False

    current_event_name: str | None = None
    data_lines: list[str] = []

    def _process_data_blob(blob: str, ev_name: str | None) -> None:
        nonlocal accumulated, found_session_id, configured_matched, used_recursive
        s = blob.strip()
        if not s or s == "[DONE]":
            return
        try:
            evt = json.loads(s)
        except ValueError:
            accumulated = _merge_stream_chunk(accumulated, s, ev_name)
            events.append({"event": ev_name or "raw", "data": s})
            return

        if not isinstance(evt, dict):
            events.append({"event": ev_name or "json", "data": evt})
            return

        events.append({"event": ev_name or evt.get("event") or "message", "data": evt})

        # Surface stream-level errors clearly instead of returning empty text
        if (ev_name or "").lower() == "error" or evt.get("event") == "error" or ("error" in evt and evt["error"]):
            err_obj = evt.get("error") or evt.get("message") or evt
            raise StreamProtocolError(f"Target stream emitted error event: {err_obj}")

        if not found_session_id:
            if thread_path:
                try:
                    tid = extract_path(evt, thread_path)
                    if isinstance(tid, str) and tid.strip():
                        found_session_id = tid.strip()
                except MappingError:
                    pass
            if not found_session_id:
                found_session_id = _find_session_id(evt)

        extracted = None
        for path_expr in (stream_delta_path, text_path):
            if path_expr:
                try:
                    val = extract_path(evt, path_expr)
                    if isinstance(val, str) and val:
                        extracted = val
                        configured_matched = True
                        break
                except MappingError:
                    pass
        if extracted is None:
            rec_val = extract_recursive_text(evt)
            if rec_val:
                extracted = rec_val
                used_recursive = True

        if extracted:
            accumulated = _merge_stream_chunk(accumulated, str(extracted), ev_name or str(evt.get("event") or ""))

    if is_ndjson:
        for line in raw_text.splitlines():
            stripped = line.lstrip("\x1e").strip()
            if not stripped:
                continue
            _process_data_blob(stripped, None)
    else:
        for raw_line in raw_text.splitlines():
            line = raw_line.rstrip("\r")
            if line.startswith(":"):
                continue  # SSE keep-alive comment
            if line == "":
                if data_lines:
                    _process_data_blob("\n".join(data_lines), current_event_name)
                    data_lines = []
                    current_event_name = None
                continue
            if line.startswith("event:"):
                current_event_name = line.removeprefix("event:").strip()
            elif line.startswith("data:"):
                data_lines.append(line.removeprefix("data:").strip())
            elif line.startswith("{"):
                # Some servers send raw JSON lines without data: prefix
                _process_data_blob(line, current_event_name)

        if data_lines:
            _process_data_blob("\n".join(data_lines), current_event_name)

    return accumulated, events, found_session_id, configured_matched, used_recursive


def normalize_http_response(
    *,
    body_text: str,
    headers: dict[str, str],
    stream_mode_hint: str = "none",
    text_path: str | None = None,
    stream_delta_path: str | None = None,
    thread_path: str | None = None,
    tools_path: str | None = None,
) -> NormalizedResponse:
    """Dynamically detect response format (SSE, NDJSON, JSON, text) and normalize output."""
    headers_lower = {k.lower(): v for k, v in headers.items()}
    ct = headers_lower.get("content-type", "").split(";")[0].strip().lower()
    stripped = body_text.lstrip()

    is_sse = (
        ct == "text/event-stream"
        or stream_mode_hint == "sse"
        or stripped.startswith(("data:", "event:", ": "))
    )
    is_ndjson = (
        not is_sse
        and (
            ct in {"application/x-ndjson", "application/ndjson", "application/json-seq"}
            or stream_mode_hint == "ndjson"
            or (stripped.startswith("{") and "\n{" in stripped)
        )
    )

    header_session_id = next((headers_lower[h] for h in SESSION_ID_HEADERS if headers_lower.get(h)), None)

    if is_sse or is_ndjson:
        detected = "text/event-stream" if is_sse else "application/x-ndjson"
        reply_text, events, stream_sid, configured_matched, used_recursive = _parse_stream_events(
            body_text,
            is_ndjson=is_ndjson,
            text_path=text_path,
            stream_delta_path=stream_delta_path,
            thread_path=thread_path,
        )
        seen_cpaths: set[str] = set()
        candidates: list[dict[str, str]] = []
        for ev in events:
            if isinstance(ev.get("data"), dict):
                for c in extract_candidate_paths(ev["data"]):
                    cp = c.get("path", "")
                    if cp and cp not in seen_cpaths:
                        seen_cpaths.add(cp)
                        candidates.append(c)
        return NormalizedResponse(
            reply_text=reply_text,
            raw_payload={"streamed_text": reply_text, "events": events} if events else {"streamed_text": reply_text},
            raw_stream_events=events,
            detected_content_type=detected,
            server_session_id=stream_sid or header_session_id,
            candidate_paths=candidates[:16],
            diagnostics={
                "event_count": len(events),
                "configured_path_matched": configured_matched,
                "used_recursive_fallback": used_recursive,
                "used_fallback_extractor": bool(reply_text),
            },
        )

    # Standard JSON vs plain text
    try:
        parsed = json.loads(body_text)
    except ValueError:
        return NormalizedResponse(
            reply_text=body_text.strip(),
            raw_payload=body_text,
            detected_content_type=ct or "text/plain",
            server_session_id=header_session_id,
            diagnostics={"plain_text_fallback": True},
        )

    extracted_val = None
    mapping_error = None
    if text_path:
        try:
            extracted_val = extract_path(parsed, text_path)
        except MappingError as exc:
            mapping_error = str(exc)

    used_recursive = False
    if extracted_val is None:
        recursive_txt = extract_recursive_text(parsed)
        if recursive_txt:
            reply_text = recursive_txt
            used_recursive = True
        else:
            reply_text = ""
    elif isinstance(extracted_val, str):
        reply_text = extracted_val
    else:
        reply_text = json.dumps(extracted_val)

    sid = None
    if thread_path:
        try:
            tval = extract_path(parsed, thread_path)
            if isinstance(tval, str) and tval.strip():
                sid = tval.strip()
        except MappingError:
            pass
    if not sid:
        sid = _find_session_id(parsed) or header_session_id

    inline_tools: list[dict[str, Any]] = []
    if tools_path:
        try:
            tlist = extract_path(parsed, tools_path)
            if isinstance(tlist, list):
                inline_tools = tlist
        except MappingError:
            pass

    candidates = extract_candidate_paths(parsed)
    return NormalizedResponse(
        reply_text=reply_text,
        raw_payload=parsed,
        detected_content_type=ct or "application/json",
        server_session_id=sid,
        inline_tool_calls=inline_tools,
        candidate_paths=candidates,
        diagnostics={
            "mapping_error": mapping_error,
            "used_recursive_fallback": used_recursive,
            "configured_path_matched": extracted_val is not None,
        },
    )
