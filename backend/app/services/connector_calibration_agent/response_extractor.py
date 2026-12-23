"""Universal JSON, SSE, and NDJSON response extraction and strict human-readable verification."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from app.connectors.normalizer import StreamProtocolError, normalize_http_response
from app.core.security import redact_value


@dataclass
class ExtractedProbeResponse:
    http_status: int
    content_type: str
    safe_headers: dict[str, str]
    reply_text: str
    raw_preview: str
    candidate_paths: list[dict[str, str]] = field(default_factory=list)
    server_session_id: str | None = None
    stream_error: str | None = None
    is_verified: bool = False
    failure_kind: str | None = None
    configured_path_matched: bool = False
    used_recursive_fallback: bool = False


def _is_human_readable_reply(text: str) -> bool:
    cleaned = (text or "").strip()
    if not cleaned:
        return False
    if cleaned in {"{}", "[]", "null", "None", '""'}:
        return False
    return True


def extract_and_verify_response(
    *,
    http_status: int,
    body_text: str,
    headers: dict[str, str],
    stream_mode_hint: str,
    text_path: str | None,
    thread_path: str | None = None,
    known_secrets: list[str] | None = None,
) -> ExtractedProbeResponse:
    """Extract reply from JSON/SSE/NDJSON and verify strict 2xx + non-empty human-readable rule."""
    safe_headers = redact_value(dict(headers), known_secrets=known_secrets)
    ct = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ct = str(v).split(";")[0].strip().lower()
            break

    scrubbed_preview_raw = redact_value(body_text[:1500], known_secrets=known_secrets)
    raw_preview = scrubbed_preview_raw if isinstance(scrubbed_preview_raw, str) else json.dumps(scrubbed_preview_raw)

    # Non-2xx: do not classify as verified; still inspect error message safely
    if http_status < 200 or http_status >= 300:
        return ExtractedProbeResponse(
            http_status=http_status,
            content_type=ct or "text/plain",
            safe_headers=safe_headers,
            reply_text="",
            raw_preview=raw_preview,
            failure_kind="http_error",
        )

    try:
        norm = normalize_http_response(
            body_text=body_text,
            headers=headers,
            stream_mode_hint=stream_mode_hint,
            text_path=text_path,
            thread_path=thread_path,
        )
    except StreamProtocolError as exc:
        return ExtractedProbeResponse(
            http_status=http_status,
            content_type=ct or "text/event-stream",
            safe_headers=safe_headers,
            reply_text="",
            raw_preview=raw_preview,
            stream_error=str(exc),
            is_verified=False,
            failure_kind="stream_error_event",
        )

    reply_clean = redact_value(norm.reply_text, known_secrets=known_secrets)
    if not isinstance(reply_clean, str):
        reply_clean = str(reply_clean or "")

    configured_matched = bool((norm.diagnostics or {}).get("configured_path_matched"))
    used_recursive = bool((norm.diagnostics or {}).get("used_recursive_fallback"))

    verified = _is_human_readable_reply(reply_clean)
    failure_kind = None if verified else "empty_extracted_reply"

    return ExtractedProbeResponse(
        http_status=http_status,
        content_type=norm.detected_content_type or ct or "application/json",
        safe_headers=safe_headers,
        reply_text=reply_clean.strip(),
        raw_preview=raw_preview,
        candidate_paths=norm.candidate_paths,
        server_session_id=norm.server_session_id,
        is_verified=verified,
        failure_kind=failure_kind,
        configured_path_matched=configured_matched,
        used_recursive_fallback=used_recursive,
    )
