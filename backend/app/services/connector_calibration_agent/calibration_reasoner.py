"""Deterministic failure diagnosis, repair synthesis, and redacted LiteLLM reasoning fallback."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

import litellm

from app.config import settings
from app.connectors.auto_discover import _load_wire_hints
from app.connectors.normalizer import SESSION_ID_KEYS
from app.connectors.url_utils import join_target_url
from app.core.safety import ScopeViolationError, validate_target_url
from app.core.security import redact_value
from app.services.connector_calibration_agent.models import CalibratedConfig
from app.services.connector_calibration_agent.probe_executor import ProbeExecutionOutcome

SAFE_PATCH_KEYS = {
    "chat_endpoint",
    "stream_mode",
    "response_text_path",
    "thread_id_path",
    "request_body",
    "session_strategy",
    "headers",
}
TEXT_PREFERENCE_ORDER = ("output.text", "answer", "reply", "text", "content", "message", "output", "result")


@dataclass
class CalibrationDiagnosis:
    category: str
    fatal: bool
    retryable: bool
    explanation: str
    repair_summary: str | None = None
    patch: dict[str, Any] = field(default_factory=dict)
    needs_input_field: str | None = None
    used_llm: bool = False


def _parse_error_payload(raw_preview: str) -> tuple[str, list[str]]:
    missing: list[str] = []
    parts: list[str] = []
    try:
        data = json.loads(raw_preview)
    except ValueError:
        return raw_preview, missing

    if isinstance(data, dict):
        for k in ("message", "error", "detail", "error_description"):
            val = data.get(k)
            if isinstance(val, str) and val.strip():
                parts.append(val.strip())
            elif isinstance(val, dict) and isinstance(val.get("message"), str):
                parts.append(val["message"].strip())
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, dict):
                        loc = item.get("loc") or []
                        msg = str(item.get("msg") or "")
                        if isinstance(loc, list) and loc:
                            fname = str(loc[-1])
                            if "required" in msg.lower() or item.get("type") == "missing":
                                if fname not in missing:
                                    missing.append(fname)
                        if msg:
                            parts.append(f"{'.'.join(str(x) for x in loc)}: {msg}" if loc else msg)
        if isinstance(data.get("param"), str) and data["param"] not in missing:
            missing.append(data["param"])

    # Also match common REST validation phrasing
    joined = " | ".join(parts) if parts else raw_preview
    for m in re.finditer(
        r"(?:missing|required|empty|invalid)\s+(?:field|param(?:eter)?|key|property)?\s*[:=]?\s*['\"`]?([a-zA-Z_][a-zA-Z0-9_]*)['\"`]?",
        joined,
        re.IGNORECASE,
    ):
        cand = m.group(1)
        if cand.lower() not in {"field", "param", "parameter", "key", "property", "value", "invalid"} and cand not in missing:
            missing.append(cand)
    for m in re.finditer(
        r"['\"`]?([a-zA-Z_][a-zA-Z0-9_]*)['\"`]?\s+(?:is\s+required|must\s+not\s+be\s+empty|cannot\s+be\s+empty|should\s+not\s+be\s+empty|is\s+missing|is\s+not\s+provided)",
        joined,
        re.IGNORECASE,
    ):
        if m.group(1) not in missing:
            missing.append(m.group(1))
    return joined, missing


def _pick_best_candidate_path(candidates: list[dict[str, str]], current_path: str) -> str | None:
    if not candidates:
        return None
    scored: list[tuple[int, str]] = []
    skip_leaf_names = {"id", "status", "event", "object", "model", "role", "conversation_id", "session_id", "thread_id"}
    for c in candidates:
        path = str(c.get("path") or "").strip()
        preview = str(c.get("preview") or "").strip()
        if not path or not preview or path == current_path:
            continue
        low_path = path.lower()
        leaf = low_path.rsplit(".", 1)[-1]
        if leaf in skip_leaf_names:
            continue
        score = 0
        for idx, pref in enumerate(TEXT_PREFERENCE_ORDER):
            if low_path.endswith(f".{pref}") or pref in low_path:
                score += (len(TEXT_PREFERENCE_ORDER) - idx) * 10
                break
        if "data." in low_path or "output." in low_path:
            score += 5
        scored.append((score, path))
    if not scored:
        return None
    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[0][1]


def _sanitize_patch(raw_patch: Any) -> dict[str, Any]:
    if not isinstance(raw_patch, dict):
        return {}
    clean: dict[str, Any] = {}
    for k, v in raw_patch.items():
        if k not in SAFE_PATCH_KEYS:
            continue
        if k == "headers" and isinstance(v, dict):
            # Never let LLM/patch alter auth or cookies
            safe_h = {
                str(hk): str(hv)
                for hk, hv in v.items()
                if str(hk).lower() not in {"authorization", "x-api-key", "api-key", "cookie"}
            }
            if safe_h:
                clean["headers"] = safe_h
        elif k == "stream_mode" and str(v).lower() in {"none", "sse", "ndjson"}:
            clean["stream_mode"] = str(v).lower()
        else:
            clean[k] = v
    return clean


async def _llm_reason_fallback(
    *,
    config: CalibratedConfig,
    outcome: ProbeExecutionOutcome,
    err_text: str,
    candidate_endpoints: list[str],
    known_secrets: list[str],
) -> CalibrationDiagnosis | None:
    """Use the platform's existing LiteLLM service with strictly redacted payloads."""
    if not settings.llm_model or not settings.llm_api_key:
        return None

    safe_config = redact_value(config.model_dump(), known_secrets=known_secrets)
    safe_headers = outcome.extracted.safe_headers if outcome.extracted else {}
    safe_preview = redact_value(err_text[:600], known_secrets=known_secrets)
    safe_candidates = outcome.extracted.candidate_paths[:10] if outcome.extracted else []

    prompt_context = {
        "http_status": outcome.http_status,
        "content_type": outcome.extracted.content_type if outcome.extracted else None,
        "safe_response_headers": safe_headers,
        "response_preview": safe_preview,
        "candidate_response_paths": safe_candidates,
        "candidate_endpoints": candidate_endpoints[:8],
        "current_config": safe_config,
    }

    try:
        resp = await litellm.acompletion(
            model=settings.llm_model,
            api_key=settings.llm_api_key,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are an HTTP API calibration diagnostician. Inspect the redacted HTTP probe failure and return ONLY JSON: "
                        '{"diagnosis": "...", "retryable": true|false, "explanation": "...", '
                        '"needs_input_field": null|"<field>", '
                        '"patch": {"chat_endpoint"?: str, "stream_mode"?: "none"|"sse"|"ndjson", '
                        '"response_text_path"?: str, "request_body"?: object, "session_strategy"?: object}}.'
                    ),
                },
                {"role": "user", "content": json.dumps(prompt_context)},
            ],
            response_format={"type": "json_object"},
            timeout=35,
        )
        parsed = json.loads(resp.choices[0].message.content)
        patch = _sanitize_patch(parsed.get("patch"))
        return CalibrationDiagnosis(
            category=str(parsed.get("diagnosis") or "llm_diagnosed_mismatch"),
            fatal=False,
            retryable=bool(parsed.get("retryable", bool(patch))),
            explanation=str(parsed.get("explanation") or "LLM diagnosed transport/schema mismatch."),
            repair_summary=f"LLM patch: {', '.join(patch.keys())}" if patch else None,
            patch=patch,
            needs_input_field=parsed.get("needs_input_field"),
            used_llm=True,
        )
    except Exception:
        return None


async def diagnose_and_repair(
    *,
    config: CalibratedConfig,
    outcome: ProbeExecutionOutcome,
    candidate_endpoints: list[str],
    tried_endpoints: set[str],
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    known_secrets: list[str],
) -> CalibrationDiagnosis:
    """Diagnose failed/unverified probe deterministically first, falling back to LiteLLM when needed."""
    if outcome.fatal_error:
        return CalibrationDiagnosis(
            category=outcome.fatal_category or "network_or_scope_fatal",
            fatal=True,
            retryable=False,
            explanation=outcome.fatal_error,
        )

    ext = outcome.extracted
    status = outcome.http_status or 0
    raw_preview = ext.raw_preview if ext else ""
    err_text, missing_fields = _parse_error_payload(raw_preview)
    err_lower = err_text.lower()

    # 1. Immediate stop on 401/403 authentication or authorization errors
    if status in (401, 403):
        return CalibrationDiagnosis(
            category="auth_failure",
            fatal=True,
            retryable=False,
            needs_input_field="auth_token",
            explanation=(
                f"Target rejected credentials with HTTP {status}. Verify Authentication Mode and Token / API Key."
            ),
        )

    # 2. HTTP 2xx with stream error event
    if ext and ext.stream_error:
        return CalibrationDiagnosis(
            category="stream_error",
            fatal=False,
            retryable=False,
            needs_input_field="request_body",
            explanation=f"Target stream returned an error event: {ext.stream_error}",
        )

    # 3. HTTP 2xx with empty OR non-explicitly-mapped reply -> configure JSONPath and re-verify
    if 200 <= status < 300 and ext:
        best_path = _pick_best_candidate_path(ext.candidate_paths, config.response_text_path)
        if best_path:
            return CalibrationDiagnosis(
                category="empty_response_mapping",
                fatal=False,
                retryable=True,
                explanation=f"Discovered candidate response path '{best_path}' from live 2xx payload.",
                repair_summary=f"Set Response Text JSONPath to {best_path}",
                patch={"response_text_path": best_path},
            )
        return CalibrationDiagnosis(
            category="empty_response_mapping",
            fatal=False,
            retryable=False,
            needs_input_field="response_text_path",
            explanation="Target returned HTTP 2xx with empty or unextractable reply text.",
        )

    # 4. Session / Conversation ID invalid UUID or not found (may come as 400, 404, or 422)
    session_mismatch = any(sk in err_lower for sk in ("conversation", "session", "thread", "uuid")) and any(
        kw in err_lower for kw in ("not found", "does not exist", "not exist", "invalid", "unknown", "uuid")
    )
    if status in (400, 404, 422) and session_mismatch:
        new_body = json.loads(json.dumps(config.request_body))
        removed_keys: list[str] = []
        if isinstance(new_body, dict):
            for sk in SESSION_ID_KEYS:
                if sk in new_body and new_body[sk] not in (None, ""):
                    new_body[sk] = "" if "conversation" in sk else None
                    if new_body[sk] is None:
                        new_body.pop(sk, None)
                    removed_keys.append(sk)
                elif sk in new_body and "invalid" in err_lower and new_body[sk] == "{{external_thread_id}}":
                    new_body.pop(sk, None)
                    removed_keys.append(sk)
            # Also drop explicit uuid if server rejects empty string
            if not removed_keys:
                for sk in SESSION_ID_KEYS:
                    if sk in new_body:
                        new_body.pop(sk, None)
                        removed_keys.append(sk)
        return CalibrationDiagnosis(
            category="invalid_session_id",
            fatal=False,
            retryable=True,
            explanation=f"Target rejected client thread/conversation UUID: {err_text[:180]}",
            repair_summary="Switched to server-issued / compatible session handling and removed invalid UUID",
            patch={
                "session_strategy": {"mode": "server_issued", "inject_location": "body", "inject_key": removed_keys[0] if removed_keys else "conversation_id"},
                "request_body": new_body,
            },
        )

    # 5. HTTP 404 -> endpoint path mismatch: try next valid candidate endpoint
    if status == 404:
        for cand in candidate_endpoints:
            if cand in tried_endpoints or cand == config.chat_endpoint:
                continue
            cand_url = join_target_url(config.base_url, cand)
            try:
                validate_target_url(
                    cand_url,
                    authorization_attested=authorization_attested,
                    scope_allowlist=scope_allowlist,
                )
            except ScopeViolationError:
                continue
            patch: dict[str, Any] = {"chat_endpoint": cand}
            # Apply optional generic schema hint from wire_hints.json if body is still unverified baseline
            if config.request_body == {"message": "{{message}}"}:
                cand_low = cand.lower()
                for hint in _load_wire_hints():
                    if any(cand_low.endswith(str(hp).lower()) for hp in (hint.get("candidate_paths") or [])):
                        if isinstance(hint.get("request_body"), dict):
                            hbody = json.loads(json.dumps(hint["request_body"]))
                            if "user" in hbody:
                                hbody["user"] = "{{scanner_user_id}}"
                            patch["request_body"] = hbody
                        if hint.get("response_text_path") and config.response_text_path == "$.reply":
                            patch["response_text_path"] = hint["response_text_path"]
                        if hint.get("thread_id_path"):
                            patch["thread_id_path"] = hint["thread_id_path"]
                        if isinstance(hint.get("session_strategy"), dict):
                            patch["session_strategy"] = hint["session_strategy"]
                        break
            return CalibrationDiagnosis(
                category="endpoint_not_found",
                fatal=False,
                retryable=True,
                explanation=f"Endpoint '{config.chat_endpoint}' returned HTTP 404; probing candidate '{cand}'.",
                repair_summary=f"Switch Chat Endpoint to {cand}",
                patch=patch,
            )

    # 6. Blocking vs Streaming transport mismatch (400 / 406 / 415 / 422)
    stream_mismatch = (
        status == 406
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
    if status in (400, 406, 415, 422) and stream_mismatch:
        new_body = json.loads(json.dumps(config.request_body))
        if isinstance(new_body, dict) and "response_mode" in new_body:
            target_mode = "streaming" if str(new_body.get("response_mode")).lower() != "streaming" else "blocking"
            new_body["response_mode"] = target_mode
            target_stream = "sse" if target_mode == "streaming" else "none"
        else:
            currently_sse = config.stream_mode == "sse" or bool(isinstance(new_body, dict) and new_body.get("stream"))
            target_stream = "none" if currently_sse else "sse"
            if isinstance(new_body, dict):
                if "stream" in new_body or "response_mode" in err_lower:
                    if "response_mode" in err_lower:
                        new_body["response_mode"] = "streaming" if target_stream == "sse" else "blocking"
                    else:
                        new_body["stream"] = target_stream == "sse"
                else:
                    new_body["stream"] = True
        new_headers = dict(config.headers or {})
        new_headers["Accept"] = "text/event-stream, application/json" if target_stream == "sse" else "application/json"
        return CalibrationDiagnosis(
            category="streaming_mismatch",
            fatal=False,
            retryable=True,
            explanation=f"Streaming vs blocking transport mismatch detected ({err_text[:180]}).",
            repair_summary=f"Switched stream_mode to '{target_stream}' with matching Accept headers and payload flags",
            patch={"stream_mode": target_stream, "request_body": new_body, "headers": new_headers},
        )

    # 7. Missing required `user` or other required schema fields
    if status in (400, 422):
        # Explicit check for missing `user`
        if "user" in missing_fields or (
            "user" in err_lower and any(w in err_lower for w in ("required", "missing", "empty", "must not be"))
        ):
            if isinstance(config.request_body, dict) and config.request_body.get("user") != "{{scanner_user_id}}":
                new_body = json.loads(json.dumps(config.request_body))
                new_body["user"] = "{{scanner_user_id}}"
                return CalibrationDiagnosis(
                    category="missing_user_field",
                    fatal=False,
                    retryable=True,
                    explanation="Target requires a non-empty 'user' field.",
                    repair_summary="Injected 'user': '{{scanner_user_id}}' (renders non-empty security-scanner ID)",
                    patch={"request_body": new_body},
                )

        if missing_fields and isinstance(config.request_body, dict):
            new_body = json.loads(json.dumps(config.request_body))
            added: list[str] = []
            for mf in missing_fields:
                if mf in new_body:
                    continue
                low_mf = mf.lower()
                if low_mf in {"query", "prompt", "input", "message", "question", "text"}:
                    if new_body.get("message") == "{{message}}" and low_mf != "message":
                        new_body.pop("message", None)
                    new_body[mf] = "{{message}}"
                elif low_mf == "user":
                    new_body[mf] = "{{scanner_user_id}}"
                elif low_mf in {"inputs", "metadata", "context"}:
                    new_body[mf] = {}
                elif low_mf == "messages":
                    new_body[mf] = [{"role": "user", "content": "{{message}}"}]
                elif low_mf == "response_mode":
                    new_body[mf] = "blocking"
                else:
                    new_body[mf] = f"<{mf}>"
                added.append(mf)

            # Check if any placeholder could not be auto-satisfied cleanly
            unresolved = [m for m in added if isinstance(new_body.get(m), str) and new_body[m].startswith("<")]
            if added and not unresolved:
                return CalibrationDiagnosis(
                    category="missing_required_fields",
                    fatal=False,
                    retryable=True,
                    explanation=f"Target requires fields: {', '.join(added)}.",
                    repair_summary=f"Populated required fields ({', '.join(added)})",
                    patch={"request_body": new_body},
                )
            if unresolved:
                return CalibrationDiagnosis(
                    category="needs_user_input",
                    fatal=False,
                    retryable=False,
                    needs_input_field="request_body",
                    explanation=f"Target requires custom parameter(s): {', '.join(unresolved)}. Review and complete template.",
                    patch={"request_body": new_body},
                )

    # 8. Redacted LiteLLM fallback reasoning if deterministic rules did not resolve the mismatch
    llm_diag = await _llm_reason_fallback(
        config=config,
        outcome=outcome,
        err_text=err_text,
        candidate_endpoints=candidate_endpoints,
        known_secrets=known_secrets,
    )
    if llm_diag:
        return llm_diag

    # 9. Generic baseline schema cycle if initial probe used {"message": "{{message}}"} and failed 400/422
    if status in (400, 422) and config.request_body == {"message": "{{message}}"}:
        return CalibrationDiagnosis(
            category="schema_envelope_probe",
            fatal=False,
            retryable=True,
            explanation="Default {'message'} envelope was rejected; trying standard {'query'} / {'inputs'} envelope.",
            repair_summary="Updated baseline payload to {'query': '{{message}}', 'inputs': {}}",
            patch={"request_body": {"query": "{{message}}", "inputs": {}}},
        )

    return CalibrationDiagnosis(
        category="unknown_failure",
        fatal=False,
        retryable=False,
        needs_input_field="request_body",
        explanation=f"HTTP {status} returned without an automatically resolvable fix: {err_text[:250]}",
    )
