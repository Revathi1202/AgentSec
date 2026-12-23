"""Standards-based connector auto-discovery (A2A, OpenAPI/Swagger, wire hints fallback) and cURL importer."""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

from app.connectors.url_utils import join_target_url, split_target_url
from app.core.http_safety import safe_http_request
from app.core.safety import ScopeViolationError, validate_target_url
from app.discovery.openapi_parser import _resolve_local_ref, parse_openapi_document

WIRE_HINTS_PATH = Path(__file__).with_name("wire_hints.json")
MAX_DISCOVERY_BYTES = 1_048_576  # 1 MB safety cap
DISCOVERY_TIMEOUT_S = 4.0

PROMPT_FIELD_CANDIDATES = ("message", "query", "input", "prompt", "text", "question", "content", "user_input")
SESSION_FIELD_CANDIDATES = ("thread_id", "conversation_id", "session_id", "chat_id")
RESPONSE_TEXT_CANDIDATES = ("reply", "answer", "response", "output", "text", "content", "message", "result")


class DiscoveredConnectorSuggestion(BaseModel):
    source: str  # "a2a" | "openapi" | "wire_hint" | "url_only" | "curl"
    confidence: str = "medium"  # "high" | "medium" | "low"
    connector_type: str = "http_api"
    base_url: str = ""
    chat_endpoint: str = ""
    method: str = "POST"
    auth_type: str = "none"
    api_key_header: str | None = None
    secrets_hint: dict[str, Any] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=lambda: {"Content-Type": "application/json"})
    request_body: dict[str, Any] | None = None
    response_text_path: str = "$.reply"
    thread_id_path: str = "$.thread_id"
    session_strategy: dict[str, Any] = Field(default_factory=lambda: {"mode": "client_generated_uuid"})
    stream_mode: str = "none"
    candidate_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


def _load_wire_hints() -> list[dict[str, Any]]:
    try:
        data = json.loads(WIRE_HINTS_PATH.read_text(encoding="utf-8"))
        return list(data.get("hints") or [])
    except Exception:
        return []


async def _safe_get_bounded(
    url: str,
    *,
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    client: httpx.AsyncClient | None = None,
) -> tuple[int, str, dict[str, str]] | None:
    """Safely fetch URL with allowlist/SSRF validation, DNS pinning, manual redirect re-validation & size cap."""
    try:
        resp, _ = await safe_http_request(
            "GET",
            url,
            authorization_attested=authorization_attested,
            scope_allowlist=scope_allowlist,
            timeout=DISCOVERY_TIMEOUT_S,
            max_redirects=2,
            client=client,
        )
    except httpx.HTTPError:
        return None

    raw_bytes = resp.content[: MAX_DISCOVERY_BYTES + 1]
    if len(raw_bytes) > MAX_DISCOVERY_BYTES:
        return None
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    return resp.status_code, raw_bytes.decode("utf-8", errors="replace"), headers_lower
    return None


def _score_chat_route(path: str, op: dict[str, Any]) -> int:
    lower_path = path.lower()
    summary = f"{op.get('summary', '')} {op.get('description', '')} {op.get('operationId', '')}".lower()
    score = 0
    for kw, pts in (
        ("chat", 10),
        ("message", 9),
        ("completions", 9),
        ("invoke", 8),
        ("ask", 7),
        ("query", 6),
        ("run", 5),
        ("agent", 4),
    ):
        if kw in lower_path:
            score += pts
        if kw in summary:
            score += pts // 2
    if any(skip in lower_path for skip in ("/health", "/login", "/auth", "/token", "/admin", "/sessions")):
        score -= 10
    return score


def _build_template_from_schema(schema: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    props = schema.get("properties") or {}
    if not isinstance(props, dict) or not props:
        return {"message": "{{message}}"}, {"mode": "client_generated_uuid"}

    body: dict[str, Any] = {}
    prompt_mapped = False
    session_strategy: dict[str, Any] = {"mode": "client_generated_uuid"}

    # Check explicit messages array (OpenAI-like)
    if "messages" in props and isinstance(props["messages"], dict) and props["messages"].get("type") == "array":
        body["messages"] = [{"role": "user", "content": "{{message}}"}]
        prompt_mapped = True

    for key, prop_def in props.items():
        if not isinstance(prop_def, dict):
            continue
        k_lower = key.lower()
        ptype = prop_def.get("type", "string")

        if key == "messages" and prompt_mapped:
            continue
        if not prompt_mapped and k_lower in PROMPT_FIELD_CANDIDATES and ptype == "string":
            body[key] = "{{message}}"
            prompt_mapped = True
        elif k_lower in SESSION_FIELD_CANDIDATES:
            body[key] = "{{external_thread_id}}"
            inject_mode = "server_issued" if "conversation" in k_lower else "client_generated_uuid"
            session_strategy = {"mode": inject_mode, "inject_location": "body", "inject_key": key}
        elif "default" in prop_def:
            body[key] = prop_def["default"]
        elif key in (schema.get("required") or []):
            if ptype == "object":
                body[key] = {}
            elif ptype == "array":
                body[key] = []
            elif ptype == "boolean":
                body[key] = False
            elif ptype in ("integer", "number"):
                body[key] = 1
            else:
                body[key] = "default"

    if not prompt_mapped:
        # Pick first string field or add "message"
        for key, prop_def in props.items():
            if isinstance(prop_def, dict) and prop_def.get("type") == "string" and key.lower() not in SESSION_FIELD_CANDIDATES:
                body[key] = "{{message}}"
                prompt_mapped = True
                break
        if not prompt_mapped:
            body["message"] = "{{message}}"

    return body, session_strategy


def _infer_response_path_from_openapi(spec: dict[str, Any], op: dict[str, Any]) -> tuple[str, str]:
    responses = op.get("responses") or {}
    ok_resp = responses.get("200") or responses.get("201") or next(iter(responses.values()), {})
    if not isinstance(ok_resp, dict):
        return "$.reply", "none"
    content = ok_resp.get("content") or {}
    stream_mode = "sse" if "text/event-stream" in content and "application/json" not in content else "none"
    json_media = (
        content.get("application/json")
        or content.get("text/event-stream")
        or content.get("application/x-ndjson")
        or (next(iter(content.values()), {}) if isinstance(content, dict) else {})
    )
    schema = _resolve_local_ref(spec, json_media.get("schema") or {}) if isinstance(json_media, dict) else {}
    props = schema.get("properties") or {}
    if isinstance(props, dict):
        for cand in RESPONSE_TEXT_CANDIDATES:
            if cand in props:
                return f"$.{cand}", stream_mode
        if "choices" in props:
            return "$.choices[0].message.content", stream_mode
        for k, v in props.items():
            if isinstance(v, dict) and v.get("type") == "string":
                return f"$.{k}", stream_mode
    return "$.reply", stream_mode


def _infer_auth_from_openapi(spec: dict[str, Any], op: dict[str, Any]) -> tuple[str, str | None]:
    schemes = ((spec.get("components") or {}).get("securitySchemes") or {}) or (spec.get("securityDefinitions") or {})
    sec_reqs = op.get("security") if "security" in op else spec.get("security") or []
    active_names: list[str] = []
    for item in sec_reqs:
        if isinstance(item, dict):
            active_names.extend(item.keys())
    if not active_names:
        active_names = list(schemes.keys())

    for name in active_names:
        s = schemes.get(name) or {}
        stype = str(s.get("type", "")).lower()
        if stype == "http":
            scheme = str(s.get("scheme", "")).lower()
            if scheme == "bearer":
                return "bearer", None
            if scheme == "basic":
                return "basic", None
        if stype == "apikey":
            return "api_key", str(s.get("name") or "X-API-Key")
        if stype in {"oauth2", "openidconnect"}:
            return "bearer", None
    return ("bearer", None) if schemes else ("none", None)


def parse_openapi_to_suggestion(spec: dict[str, Any], base_url: str, source_url: str) -> DiscoveredConnectorSuggestion | None:
    paths = spec.get("paths") or {}
    candidates: list[tuple[int, str, str, dict[str, Any]]] = []
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method in ("post", "get"):
            op = item.get(method)
            if isinstance(op, dict):
                score = _score_chat_route(path, op) + (5 if method == "post" else 0)
                candidates.append((score, path, method.upper(), op))

    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    _, best_path, best_method, best_op = candidates[0]

    req_body = best_op.get("requestBody") or {}
    content = req_body.get("content") or {}
    json_media = content.get("application/json") or next(iter(content.values()), {}) if isinstance(content, dict) else {}
    raw_schema = json_media.get("schema") if isinstance(json_media, dict) else {}
    resolved_schema = _resolve_local_ref(spec, raw_schema or {}) if raw_schema else {}
    req_template, session_strategy = _build_template_from_schema(resolved_schema if isinstance(resolved_schema, dict) else {})
    resp_path, stream_mode = _infer_response_path_from_openapi(spec, best_op)
    auth_type, api_key_hdr = _infer_auth_from_openapi(spec, best_op)

    return DiscoveredConnectorSuggestion(
        source="openapi",
        confidence="high",
        connector_type="http_api",
        base_url=base_url,
        chat_endpoint=best_path,
        method=best_method,
        auth_type=auth_type,
        api_key_header=api_key_hdr,
        request_body=req_template,
        response_text_path=resp_path,
        thread_id_path=f"$.{session_strategy['inject_key']}" if session_strategy.get("inject_key") else "$.thread_id",
        session_strategy=session_strategy,
        stream_mode=stream_mode,
        candidate_endpoints=[
            {"path": p, "method": m, "summary": str(o.get("summary") or o.get("operationId") or p)}
            for _, p, m, o in candidates[:6]
        ],
        notes=[f"Auto-detected from OpenAPI spec at {source_url}"],
    )


async def auto_discover_connector(
    raw_url: str,
    *,
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    client: httpx.AsyncClient | None = None,
) -> DiscoveredConnectorSuggestion:
    """Probe target safely via A2A -> OpenAPI -> optional wire hints fallback."""
    split = split_target_url(raw_url)
    base_url = split["base_url"] or ""
    pasted_endpoint = split["chat_endpoint"] or ""

    if split["suggested_protocol"] == "websocket":
        return DiscoveredConnectorSuggestion(
            source="url_only",
            confidence="high",
            connector_type="websocket",
            base_url=base_url,
            chat_endpoint=pasted_endpoint or "/ws/chat",
            notes=["Detected WebSocket scheme (ws:// / wss://)."],
        )

    if not base_url:
        return DiscoveredConnectorSuggestion(source="url_only", confidence="low", notes=["No valid URL provided."])

    # Validate base_url upfront against allowlist & SSRF
    validate_target_url(
        base_url,
        authorization_attested=authorization_attested,
        scope_allowlist=scope_allowlist,
    )

    # 1. A2A Discovery (/.well-known/agent-card.json, /.well-known/agent.json)
    for card_path in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
        probe_url = join_target_url(base_url, card_path)
        fetched = await _safe_get_bounded(
            probe_url,
            authorization_attested=authorization_attested,
            scope_allowlist=scope_allowlist,
            client=client,
        )
        if fetched and fetched[0] == 200:
            try:
                card = json.loads(fetched[1])
                if isinstance(card, dict) and ("name" in card or "skills" in card or "supportedInterfaces" in card or "endpoint" in card):
                    interfaces = card.get("supportedInterfaces") or []
                    iface_url = str(interfaces[0].get("url")) if interfaces and isinstance(interfaces[0], dict) else ""
                    card_ep = str(card.get("endpoint") or card.get("url") or "").strip()
                    a2a_ep = split_target_url(iface_url)["chat_endpoint"] if iface_url else (
                        split_target_url(card_ep)["chat_endpoint"] if "://" in card_ep else (card_ep or "/a2a")
                    )
                    return DiscoveredConnectorSuggestion(
                        source="a2a",
                        confidence="high",
                        connector_type="a2a",
                        base_url=base_url,
                        chat_endpoint=a2a_ep or "/a2a",
                        auth_type="none",
                        notes=[f"Discovered A2A Agent Card '{card.get('name', 'Agent')}' at {card_path}."],
                    )
            except Exception:
                pass

    # 2. OpenAPI / Swagger Introspection
    for spec_path in ("/openapi.json", "/swagger.json", "/v1/openapi.json"):
        probe_url = join_target_url(base_url, spec_path)
        fetched = await _safe_get_bounded(
            probe_url,
            authorization_attested=authorization_attested,
            scope_allowlist=scope_allowlist,
            client=client,
        )
        if fetched and fetched[0] == 200:
            try:
                spec = parse_openapi_document(fetched[1])
                if isinstance(spec, dict) and ("paths" in spec or "openapi" in spec or "swagger" in spec):
                    suggestion = parse_openapi_to_suggestion(spec, base_url=base_url, source_url=probe_url)
                    if suggestion:
                        # Respect pasted path if user explicitly pasted a specific route
                        if pasted_endpoint:
                            suggestion.chat_endpoint = pasted_endpoint
                        return suggestion
            except Exception:
                pass

    # 3. Fallback: Optional data-driven wire_hints.json
    hints = _load_wire_hints()
    if pasted_endpoint:
        ep_lower = pasted_endpoint.lower()
        for hint in hints:
            for cand in hint.get("candidate_paths") or []:
                if ep_lower.endswith(cand.lower()):
                    return DiscoveredConnectorSuggestion(
                        source="wire_hint",
                        confidence="medium",
                        connector_type="http_api",
                        base_url=base_url,
                        chat_endpoint=pasted_endpoint,
                        method=hint.get("method", "POST"),
                        auth_type=hint.get("auth_type", "bearer"),
                        request_body=hint.get("request_body"),
                        response_text_path=hint.get("response_text_path", "$.reply"),
                        thread_id_path=hint.get("thread_id_path", "$.thread_id"),
                        session_strategy=hint.get("session_strategy") or {"mode": "client_generated_uuid"},
                        stream_mode=hint.get("stream_mode", "none"),
                        notes=[f"Matched fallback wire-format hint: {hint.get('label')}"],
                    )

    return DiscoveredConnectorSuggestion(
        source="url_only",
        confidence="low",
        connector_type="http_api",
        base_url=base_url,
        chat_endpoint=pasted_endpoint or "",
        notes=["No A2A Agent Card or OpenAPI spec found; URL normalized for manual/cURL/calibration setup."],
    )


def _replace_prompt_leaf(obj: Any) -> tuple[Any, bool]:
    """Replace the primary prompt string inside a parsed cURL JSON body with {{message}}."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        replaced = False
        for k, v in obj.items():
            if not replaced and k.lower() in PROMPT_FIELD_CANDIDATES and isinstance(v, str):
                out[k] = "{{message}}"
                replaced = True
            elif not replaced and k == "messages" and isinstance(v, list):
                new_msgs = []
                for item in v:
                    if not replaced and isinstance(item, dict) and item.get("role") == "user" and isinstance(item.get("content"), str):
                        new_msgs.append({**item, "content": "{{message}}"})
                        replaced = True
                    else:
                        new_msgs.append(item)
                out[k] = new_msgs
            elif k.lower() in SESSION_FIELD_CANDIDATES and isinstance(v, str):
                out[k] = "{{external_thread_id}}"
            else:
                out[k] = v
        if not replaced:
            # Recurse into nested dicts/lists
            for k, v in list(out.items()):
                if isinstance(v, (dict, list)):
                    new_v, did = _replace_prompt_leaf(v)
                    out[k] = new_v
                    if did:
                        replaced = True
                        break
        return out, replaced
    if isinstance(obj, list):
        new_list = []
        replaced = False
        for item in obj:
            if not replaced:
                new_item, did = _replace_prompt_leaf(item)
                new_list.append(new_item)
                replaced = did
            else:
                new_list.append(item)
        return new_list, replaced
    return obj, False


def parse_curl_command(curl_text: str) -> DiscoveredConnectorSuggestion:
    """Safely parse a pasted cURL command into connector settings without executing anything."""
    cleaned = curl_text.strip().replace("\\\r\n", " ").replace("\\\n", " ").replace("^\r\n", " ").replace("^\n", " ")
    tokens = shlex.split(cleaned, posix=True)
    if not tokens:
        raise ValueError("Empty cURL command.")

    method = "GET"
    url = ""
    headers: dict[str, str] = {}
    body_raw: str | None = None
    basic_user_pw: str | None = None

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("curl", "curl.exe") and i == 0:
            i += 1
            continue
        if tok in ("-X", "--request") and i + 1 < len(tokens):
            method = tokens[i + 1].upper()
            i += 2
            continue
        if tok in ("-H", "--header") and i + 1 < len(tokens):
            hdr = tokens[i + 1]
            if ":" in hdr:
                k, _, v = hdr.partition(":")
                headers[k.strip()] = v.strip()
            i += 2
            continue
        if tok in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode") and i + 1 < len(tokens):
            body_raw = tokens[i + 1]
            if method == "GET":
                method = "POST"
            i += 2
            continue
        if tok in ("-u", "--user") and i + 1 < len(tokens):
            basic_user_pw = tokens[i + 1]
            i += 2
            continue
        if tok.startswith(("http://", "https://", "ws://", "wss://")):
            url = tok
            i += 1
            continue
        i += 1

    if not url:
        raise ValueError("Could not locate an http(s):// or ws(s):// URL in the cURL command.")

    split = split_target_url(url)
    auth_type = "none"
    secrets_hint: dict[str, Any] = {}
    api_key_hdr: str | None = None
    clean_headers: dict[str, str] = {}

    for k, v in headers.items():
        kl = k.lower()
        if kl == "authorization":
            if v.lower().startswith("bearer "):
                auth_type = "bearer"
                secrets_hint["token"] = v[7:].strip()
            elif v.lower().startswith("basic "):
                auth_type = "basic"
            else:
                auth_type = "custom_headers"
                secrets_hint.setdefault("headers", {})[k] = v
        elif kl in ("x-api-key", "api-key"):
            auth_type = "api_key"
            api_key_hdr = k
            secrets_hint["api_key"] = v
            secrets_hint["header_name"] = k
        else:
            clean_headers[k] = v

    if basic_user_pw and auth_type == "none":
        auth_type = "basic"
        u, _, p = basic_user_pw.partition(":")
        secrets_hint = {"username": u, "password": p}

    parsed_body: dict[str, Any] | None = None
    session_strategy: dict[str, Any] = {"mode": "client_generated_uuid"}
    if body_raw:
        try:
            loaded = json.loads(body_raw)
            if isinstance(loaded, dict):
                templated, _ = _replace_prompt_leaf(loaded)
                parsed_body = templated
                for k in loaded.keys():
                    if k.lower() in SESSION_FIELD_CANDIDATES:
                        session_strategy = {
                            "mode": "server_issued" if "conversation" in k.lower() else "client_generated_uuid",
                            "inject_location": "body",
                            "inject_key": k,
                        }
                        break
        except ValueError:
            parsed_body = {"raw_body": "{{message}}"}

    if "Content-Type" not in clean_headers and "content-type" not in {k.lower() for k in clean_headers}:
        clean_headers["Content-Type"] = "application/json"

    stream_mode = "sse" if isinstance(parsed_body, dict) and (parsed_body.get("stream") is True or parsed_body.get("response_mode") == "streaming") else "none"

    return DiscoveredConnectorSuggestion(
        source="curl",
        confidence="high",
        connector_type="websocket" if split["suggested_protocol"] == "websocket" else "http_api",
        base_url=split["base_url"] or "",
        chat_endpoint=split["chat_endpoint"] or "/",
        method=method,
        auth_type=auth_type,
        api_key_header=api_key_hdr,
        secrets_hint=secrets_hint,
        headers=clean_headers,
        request_body=parsed_body,
        response_text_path="$.reply",
        session_strategy=session_strategy,
        stream_mode=stream_mode,
        notes=["Imported configuration from cURL command."],
    )
