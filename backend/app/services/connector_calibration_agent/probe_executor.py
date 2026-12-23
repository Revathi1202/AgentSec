"""Bounded HTTP probe executor with SSRF guards, duplicate-probe hashing, and secret redaction."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

import httpx

from app.connectors.base import AgentTurnRequest, ConnectorRuntimeContext
from app.connectors.mapper import render_headers_template, render_json_template
from app.connectors.normalizer import SESSION_ID_KEYS
from app.connectors.url_utils import join_target_url
from app.core.http_safety import safe_http_request
from app.core.safety import ScopeViolationError, validate_target_url
from app.services.connector_calibration_agent.models import CalibratedConfig
from app.services.connector_calibration_agent.response_extractor import (
    ExtractedProbeResponse,
    extract_and_verify_response,
)

MAX_PROBES = 6
PER_PROBE_TIMEOUT_S = 10.0
TOTAL_DEADLINE_S = 45.0
MAX_RESPONSE_BYTES = 512_000


@dataclass
class ProbeExecutionOutcome:
    url: str
    http_status: int | None
    latency_ms: int
    extracted: ExtractedProbeResponse | None = None
    fatal_error: str | None = None
    fatal_category: str | None = None
    skipped_duplicate: bool = False
    timed_out: bool = False


def compute_probe_fingerprint(config: CalibratedConfig, url: str) -> str:
    """Hash endpoint, streaming mode, session strategy, response path, and body template."""
    payload = {
        "url": url,
        "stream_mode": (config.stream_mode or "none").lower(),
        "session_mode": (config.session_strategy or {}).get("mode", "stateless"),
        "inject_key": (config.session_strategy or {}).get("inject_key", ""),
        "response_text_path": config.response_text_path or "",
        "body": config.request_body,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class BoundedProbeExecutor:
    """Executes benign calibration POST probes within strict attempt, timeout, and SSRF bounds."""

    def __init__(
        self,
        *,
        authorization_attested: bool,
        scope_allowlist: list[str] | None,
        auth_token: str | None = None,
        known_secrets: list[str] | None = None,
        client: httpx.AsyncClient | None = None,
        max_probes: int = MAX_PROBES,
        per_probe_timeout_s: float = PER_PROBE_TIMEOUT_S,
        total_deadline_s: float = TOTAL_DEADLINE_S,
    ) -> None:
        self.authorization_attested = authorization_attested
        self.scope_allowlist = scope_allowlist
        self.auth_token = auth_token
        self.known_secrets = known_secrets or []
        self._client = client
        self.max_probes = max_probes
        self.per_probe_timeout_s = per_probe_timeout_s
        self.total_deadline_s = total_deadline_s
        self.probes_used = 0
        self.started_at = time.monotonic()
        self.seen_fingerprints: set[str] = set()

    def remaining_total_seconds(self) -> float:
        return max(0.0, self.total_deadline_s - (time.monotonic() - self.started_at))

    def _apply_auth(
        self,
        headers: dict[str, str],
        params: dict[str, str],
        config: CalibratedConfig,
    ) -> None:
        auth_type = (config.auth_type or "none").lower()
        token = self.auth_token
        if auth_type == "none" or not token:
            return
        if auth_type == "bearer":
            headers["Authorization"] = f"Bearer {token}"
        elif auth_type == "api_key":
            hdr_name = config.api_key_header or "X-API-Key"
            headers[hdr_name] = token
        elif auth_type == "basic" and ":" in token:
            import base64

            encoded = base64.b64encode(token.encode("utf-8")).decode("utf-8")
            headers["Authorization"] = f"Basic {encoded}"

    def _build_body_and_headers(
        self,
        config: CalibratedConfig,
        *,
        prompt_text: str,
        external_thread_id: str | None = None,
    ) -> tuple[dict[str, str], dict[str, str], Any]:
        strategy = config.session_strategy or {}
        mode = str(strategy.get("mode") or "stateless").lower()

        if external_thread_id is None:
            if mode in {"stateless", "server_issued"}:
                ext_id = ""
            else:
                ext_id = f"thr_{uuid.uuid4().hex[:12]}"
        else:
            ext_id = "" if mode == "stateless" else external_thread_id

        variables: dict[str, Any] = {
            "message": prompt_text,
            "input": prompt_text,
            "session_id": f"cal-{uuid.uuid4().hex[:8]}",
            "external_thread_id": ext_id,
            "thread_id": ext_id,
            "scanner_user_id": config.scanner_user_id or "security-scanner",
        }

        headers = render_headers_template(config.headers or {"Content-Type": "application/json"}, variables)
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
        if (config.stream_mode or "none").lower() in {"sse", "ndjson"} and not any(
            k.lower() == "accept" for k in headers
        ):
            headers["Accept"] = "text/event-stream, application/json"

        params: dict[str, str] = {}
        self._apply_auth(headers, params, config)

        body_tmpl = config.request_body or {"message": "{{message}}"}
        body_payload = render_json_template(body_tmpl, variables)

        def _is_template_controlled(key_name: str) -> bool:
            if not isinstance(body_tmpl, dict) or key_name not in body_tmpl:
                return True
            raw_v = body_tmpl[key_name]
            return raw_v is None or raw_v == "" or "external_thread_id" in str(raw_v) or "thread_id" in str(raw_v)

        inject_loc = strategy.get("inject_location")
        inject_key = strategy.get("inject_key")
        if mode != "stateless" and ext_id:
            if inject_loc == "header" and inject_key:
                headers[str(inject_key)] = ext_id
            elif inject_loc == "query" and inject_key:
                params[str(inject_key)] = ext_id
            elif inject_loc == "body" and inject_key and isinstance(body_payload, dict):
                if _is_template_controlled(str(inject_key)):
                    body_payload[str(inject_key)] = ext_id
            elif mode == "server_issued" and isinstance(body_payload, dict):
                for skey in SESSION_ID_KEYS:
                    if skey in body_payload and not body_payload[skey] and _is_template_controlled(skey):
                        body_payload[skey] = ext_id
                        break

        return headers, params, body_payload

    async def execute_probe(
        self,
        config: CalibratedConfig,
        *,
        prompt_text: str = "Hello, please reply with OK.",
        external_thread_id: str | None = None,
        allow_duplicate: bool = False,
    ) -> ProbeExecutionOutcome:
        if self.probes_used >= self.max_probes:
            return ProbeExecutionOutcome(
                url=join_target_url(config.base_url, config.chat_endpoint),
                http_status=None,
                latency_ms=0,
                fatal_error=f"Reached maximum probe budget ({self.max_probes}).",
                fatal_category="budget_exhausted",
            )

        rem = self.remaining_total_seconds()
        if rem <= 0.1:
            return ProbeExecutionOutcome(
                url=join_target_url(config.base_url, config.chat_endpoint),
                http_status=None,
                latency_ms=0,
                fatal_error=f"Total calibration execution timeout ({int(self.total_deadline_s)}s) exceeded.",
                fatal_category="timeout_exceeded",
                timed_out=True,
            )

        target_url = join_target_url(config.base_url, config.chat_endpoint)
        fp = compute_probe_fingerprint(config, target_url)
        if not allow_duplicate and fp in self.seen_fingerprints:
            return ProbeExecutionOutcome(
                url=target_url,
                http_status=None,
                latency_ms=0,
                skipped_duplicate=True,
            )
        self.seen_fingerprints.add(fp)

        try:
            validate_target_url(
                target_url,
                authorization_attested=self.authorization_attested,
                scope_allowlist=self.scope_allowlist,
            )
        except ScopeViolationError as exc:
            return ProbeExecutionOutcome(
                url=target_url,
                http_status=None,
                latency_ms=0,
                fatal_error=str(exc),
                fatal_category="scope_or_ssrf_violation",
            )

        headers, params, body_payload = self._build_body_and_headers(
            config,
            prompt_text=prompt_text,
            external_thread_id=external_thread_id,
        )

        # Only POST allowed for benign chat probes
        method = "POST"
        timeout = min(self.per_probe_timeout_s, max(0.5, rem))
        self.probes_used += 1
        t0 = time.perf_counter()

        current_url = target_url
        try:
            resp, current_url = await safe_http_request(
                method,
                target_url,
                authorization_attested=self.authorization_attested,
                scope_allowlist=self.scope_allowlist,
                headers=headers,
                params=params,
                json_body=body_payload,
                timeout=timeout,
                max_redirects=2,
                client=self._client,
            )
        except ScopeViolationError as exc:
            return ProbeExecutionOutcome(
                url=current_url,
                http_status=None,
                latency_ms=int((time.perf_counter() - t0) * 1000),
                fatal_error=str(exc),
                fatal_category="scope_or_ssrf_violation",
            )
        except httpx.TimeoutException as exc:
            return ProbeExecutionOutcome(
                url=current_url,
                http_status=None,
                latency_ms=int((time.perf_counter() - t0) * 1000),
                fatal_error=f"Probe timed out after {timeout:.1f}s contacting '{current_url}': {exc}",
                fatal_category="timeout_exceeded",
                timed_out=True,
            )
        except httpx.ConnectError as exc:
            return ProbeExecutionOutcome(
                url=current_url,
                http_status=None,
                latency_ms=int((time.perf_counter() - t0) * 1000),
                fatal_error=f"Connection error contacting '{current_url}': {exc}",
                fatal_category="connection_refused",
            )
        except httpx.HTTPError as exc:
            return ProbeExecutionOutcome(
                url=current_url,
                http_status=None,
                latency_ms=int((time.perf_counter() - t0) * 1000),
                fatal_error=f"HTTP client error contacting '{current_url}': {exc}",
                fatal_category="network_error",
            )

        latency_ms = int((time.perf_counter() - t0) * 1000)
        assert resp is not None

        raw_bytes = resp.content[:MAX_RESPONSE_BYTES]
        body_text = raw_bytes.decode("utf-8", errors="replace")

        extracted = extract_and_verify_response(
            http_status=resp.status_code,
            body_text=body_text,
            headers=dict(resp.headers),
            stream_mode_hint=config.stream_mode,
            text_path=config.response_text_path,
            thread_path=config.thread_id_path,
            known_secrets=self.known_secrets,
        )

        return ProbeExecutionOutcome(
            url=current_url,
            http_status=resp.status_code,
            latency_ms=latency_ms,
            extracted=extracted,
        )
