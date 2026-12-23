"""Specification discovery (OpenAPI, Swagger, A2A Agent Card) and safe cURL intake."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from app.connectors.auto_discover import (
    _safe_get_bounded,
    parse_curl_command,
    parse_openapi_to_suggestion,
)
from app.connectors.url_utils import join_target_url, split_target_url
from app.core.safety import ScopeViolationError, validate_target_url
from app.discovery.openapi_parser import parse_openapi_document
from app.services.connector_calibration_agent.models import AutoCalibrateRequest, CalibratedConfig

DEFAULT_CHAT_CANDIDATES = (
    "/v1/chat-messages",
    "/v1/chat/completions",
    "/chat",
    "/invoke",
    "/runs",
    "/api/v1/chat",
)


@dataclass
class SpecDiscoveryContext:
    config: CalibratedConfig
    candidate_endpoints: list[str] = field(default_factory=list)
    openapi_spec: dict[str, Any] | None = None
    discovery_notes: list[str] = field(default_factory=list)
    known_secrets: list[str] = field(default_factory=list)


def _collect_secrets(req: AutoCalibrateRequest, parsed_curl_secrets: dict[str, Any] | None = None) -> list[str]:
    secrets: list[str] = []
    if req.auth_token:
        secrets.append(req.auth_token)
    for v in (req.custom_headers or {}).values():
        if isinstance(v, str) and len(v) >= 4:
            secrets.append(v)
    if parsed_curl_secrets:
        for k, v in parsed_curl_secrets.items():
            if isinstance(v, str) and len(v) >= 4 and k != "header_name":
                secrets.append(v)
            elif isinstance(v, dict):
                for sv in v.values():
                    if isinstance(sv, str) and len(sv) >= 4:
                        secrets.append(sv)
    return list(dict.fromkeys(secrets))


def _dedupe_endpoints(base_url: str, raw_paths: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for p in raw_paths:
        clean = (p or "").strip()
        if not clean:
            continue
        full = join_target_url(base_url, clean)
        parsed = urlparse(full)
        rel = parsed.path or "/"
        if parsed.query:
            rel = f"{rel}?{parsed.query}"
        if rel not in seen:
            seen.add(rel)
            ordered.append(rel)
    return ordered


async def discover_target_specification(
    req: AutoCalibrateRequest,
    *,
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    client: httpx.AsyncClient | None = None,
) -> SpecDiscoveryContext:
    """
    Validate target scope/SSRF, safely parse optional cURL, and run GET-only
    A2A / OpenAPI / Swagger discovery without assuming vendor URLs.
    """
    raw_url = req.target_url.strip()
    # Upfront strict allowlist & SSRF validation before any outbound probe
    validate_target_url(
        raw_url,
        authorization_attested=authorization_attested,
        scope_allowlist=scope_allowlist,
    )

    split = split_target_url(raw_url)
    base_url = split["base_url"] or raw_url.rstrip("/")
    pasted_endpoint = split["chat_endpoint"] or ""
    connector_type = "websocket" if split["suggested_protocol"] == "websocket" else "http_api"

    config = CalibratedConfig(
        connector_type=connector_type,
        base_url=base_url,
        chat_endpoint=pasted_endpoint or "/chat",
        auth_type=(req.auth_mode or "none").lower(),
        api_key_header=req.api_key_header,
        headers={"Content-Type": "application/json", **(req.custom_headers or {})},
        session_strategy={"mode": "stateless"},
        stream_mode="none",
        response_text_path="$.reply",
        request_body={"message": "{{message}}"},
    )

    notes: list[str] = []
    curl_secrets: dict[str, Any] = {}
    openapi_spec: dict[str, Any] | None = None
    discovered_candidates: list[str] = []

    if pasted_endpoint:
        discovered_candidates.append(pasted_endpoint)

    # 1. Optional cURL command intake (never executed, purely parsed)
    if req.optional_sample_curl and req.optional_sample_curl.strip():
        try:
            cs = parse_curl_command(req.optional_sample_curl)
            curl_secrets = cs.secrets_hint or {}
            if cs.base_url:
                validate_target_url(
                    join_target_url(cs.base_url, cs.chat_endpoint),
                    authorization_attested=authorization_attested,
                    scope_allowlist=scope_allowlist,
                )
                config.base_url = cs.base_url
            if cs.chat_endpoint:
                config.chat_endpoint = cs.chat_endpoint
                discovered_candidates.insert(0, cs.chat_endpoint)
            if (req.auth_mode or "none").lower() == "none" and cs.auth_type != "none":
                config.auth_type = cs.auth_type
                if cs.api_key_header:
                    config.api_key_header = cs.api_key_header
            if cs.headers:
                config.headers = {**cs.headers, **(req.custom_headers or {})}
            if cs.request_body is not None:
                config.request_body = cs.request_body
            if cs.stream_mode:
                config.stream_mode = cs.stream_mode
            if cs.session_strategy:
                config.session_strategy = cs.session_strategy
            notes.append("Initialized configuration from sample cURL command.")
        except ScopeViolationError:
            raise
        except ValueError as exc:
            notes.append(f"Skipped cURL parsing: {exc}")

    # Apply any explicit draft or resume patches cleanly on top before network discovery
    draft = req.current_draft_config or {}
    if isinstance(draft.get("request_body"), dict):
        config.request_body = dict(draft["request_body"])
    if isinstance(draft.get("stream_mode"), str) and draft["stream_mode"]:
        config.stream_mode = draft["stream_mode"]
    if isinstance(draft.get("response_text_path"), str) and draft["response_text_path"]:
        config.response_text_path = draft["response_text_path"]
    if isinstance(draft.get("session_strategy"), dict):
        config.session_strategy = dict(draft["session_strategy"])

    # 2. Safe GET-only discovery against well-known A2A and OpenAPI/Swagger endpoints
    spec_paths = [
        "/.well-known/agent-card.json",
        "/.well-known/agent.json",
        "/openapi.json",
        "/swagger.json",
        "/v1/openapi.json",
    ]
    parsed_raw = urlparse(raw_url)
    origin_url = f"{parsed_raw.scheme}://{parsed_raw.netloc}" if parsed_raw.scheme and parsed_raw.netloc else config.base_url

    base_prefix_url = join_target_url(origin_url, pasted_endpoint) if pasted_endpoint else origin_url
    root_candidates = [origin_url] if base_prefix_url == origin_url else [origin_url, base_prefix_url]

    checked_urls: set[str] = set()
    for sp in spec_paths:
        for root in root_candidates:
            probe_url = join_target_url(root, sp)
            if probe_url in checked_urls:
                continue
            checked_urls.add(probe_url)
            try:
                fetched = await _safe_get_bounded(
                    probe_url,
                    authorization_attested=authorization_attested,
                    scope_allowlist=scope_allowlist,
                    client=client,
                )
            except ScopeViolationError:
                # Path-restricted allowlist may disallow root /openapi.json while permitting /v1/chat; skip gracefully
                continue
            if not fetched or fetched[0] != 200:
                continue

            if sp.startswith("/.well-known/"):
                try:
                    card = json.loads(fetched[1])
                    if isinstance(card, dict) and ("name" in card or "skills" in card or "supportedInterfaces" in card or "endpoint" in card):
                        config.connector_type = "a2a"
                        interfaces = card.get("supportedInterfaces") or []
                        if interfaces and isinstance(interfaces[0], dict) and interfaces[0].get("url"):
                            card_ep = split_target_url(str(interfaces[0]["url"]))["chat_endpoint"]
                            if card_ep:
                                discovered_candidates.insert(0, card_ep)
                        elif card.get("endpoint"):
                            card_ep = str(card["endpoint"]).strip()
                            if card_ep:
                                discovered_candidates.insert(0, card_ep if card_ep.startswith("/") else f"/{card_ep}")
                        notes.append(f"Discovered A2A Agent Card at {sp}.")
                except Exception:
                    pass
                continue

            # OpenAPI / Swagger spec
            try:
                spec = parse_openapi_document(fetched[1])
                if isinstance(spec, dict) and ("paths" in spec or "openapi" in spec or "swagger" in spec):
                    openapi_spec = spec
                    suggestion = parse_openapi_to_suggestion(spec, base_url=config.base_url, source_url=probe_url)
                    if suggestion:
                        for ce in suggestion.candidate_endpoints:
                            ep = str(ce.get("path") or "")
                            if ep and str(ce.get("method", "POST")).upper() == "POST":
                                discovered_candidates.append(ep)
                        if not req.optional_sample_curl:
                            if not pasted_endpoint:
                                config.chat_endpoint = suggestion.chat_endpoint
                            elif pasted_endpoint in [str(c.get("path")) for c in suggestion.candidate_endpoints]:
                                config.chat_endpoint = pasted_endpoint
                            else:
                                # Prioritize discovered OpenAPI endpoint after user's pasted endpoint
                                discovered_candidates.append(suggestion.chat_endpoint)
                            if suggestion.request_body and not draft.get("request_body"):
                                config.request_body = suggestion.request_body
                            if suggestion.response_text_path and not draft.get("response_text_path"):
                                config.response_text_path = suggestion.response_text_path
                            if suggestion.stream_mode and suggestion.stream_mode != "none":
                                config.stream_mode = suggestion.stream_mode
                            if suggestion.session_strategy and not draft.get("session_strategy"):
                                config.session_strategy = suggestion.session_strategy
                            if (req.auth_mode or "none").lower() == "none" and suggestion.auth_type != "none":
                                config.auth_type = suggestion.auth_type
                                if suggestion.api_key_header:
                                    config.api_key_header = suggestion.api_key_header
                        notes.append(f"Discovered OpenAPI specification at {sp}.")
                    break
            except Exception:
                continue
        if openapi_spec is not None:
            break

    # Apply resume_patch after discovery so explicit human intervention takes precedence
    if req.resume_patch:
        rp = req.resume_patch
        if isinstance(rp.get("chat_endpoint"), str) and rp["chat_endpoint"].strip():
            config.chat_endpoint = rp["chat_endpoint"].strip()
        if isinstance(rp.get("stream_mode"), str):
            config.stream_mode = rp["stream_mode"]
        if isinstance(rp.get("response_text_path"), str) and rp["response_text_path"].strip():
            config.response_text_path = rp["response_text_path"].strip()
        if isinstance(rp.get("session_strategy"), dict):
            config.session_strategy = dict(rp["session_strategy"])
        if isinstance(rp.get("request_body"), dict):
            config.request_body = dict(rp["request_body"])
        if isinstance(rp.get("headers"), dict):
            config.headers.update(rp["headers"])

    # Normalize candidate paths cleanly against base_url (no /v1/v1)
    # Build merged candidate path list: user/spec candidates first, then generic standard fallback paths
    raw_path_pool = list(discovered_candidates)
    if pasted_endpoint:
        # e.g. user entered /v1 -> prioritize /v1/chat-messages and /v1/chat/completions cleanly
        prefix = pasted_endpoint.rstrip("/")
        if prefix:
            raw_path_pool.extend([f"{prefix}/chat-messages", f"{prefix}/chat/completions", f"{prefix}/chat", f"{prefix}/invoke"])
    raw_path_pool.extend(DEFAULT_CHAT_CANDIDATES)
    ordered_candidates = _dedupe_endpoints(config.base_url, raw_path_pool)

    # Ensure primary chat_endpoint is also normalized via join_target_url
    full_primary = join_target_url(config.base_url, config.chat_endpoint)
    parsed_primary = urlparse(full_primary)
    if parsed_primary.scheme and parsed_primary.netloc:
        config.base_url = f"{parsed_primary.scheme}://{parsed_primary.netloc}"
        config.chat_endpoint = (parsed_primary.path or "/") + (f"?{parsed_primary.query}" if parsed_primary.query else "")

    secrets = _collect_secrets(req, curl_secrets)
    return SpecDiscoveryContext(
        config=config,
        candidate_endpoints=ordered_candidates,
        openapi_spec=openapi_spec,
        discovery_notes=notes,
        known_secrets=secrets,
    )
