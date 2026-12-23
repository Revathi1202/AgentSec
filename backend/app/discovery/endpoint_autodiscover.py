"""Scoped, Credential-Aware Endpoint Auto-Discovery for MCP & OpenAPI Specs.

Probes only well-known standard discovery locations on the target agent's already-configured
base URL, enforcing Project scope_allowlist and SSRF validation before every outbound call.
"""

from __future__ import annotations

import json
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.api_connector import join_target_url
from app.core.http_safety import safe_http_request
from app.core.safety import ScopeViolationError, validate_target_url
from app.discovery.mcp_client import DiscoveryAuthError, discover_mcp_server
from app.discovery.openapi_parser import extract_openapi_operations, parse_openapi_document
from app.models.phase1 import ConnectedAgent, Connector, Project


async def auto_detect_discovery_endpoints(
    db: AsyncSession,
    *,
    agent_id: uuid.UUID,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """
    Inspect the agent's primary connector origin safely inside scope_allowlist:
      1. /.well-known/agent-card.json & /.well-known/agent.json for declared MCP/OpenAPI hints
      2. /openapi.json, /swagger.json, /v1/openapi.json for OpenAPI specs and declared /mcp routes
      3. Candidate MCP endpoints via real MCP JSON-RPC initialize + tools/list
    """
    from app.discovery.service import _resolve_discovery_auth

    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise ValueError("Agent not found")
    project = await db.get(Project, agent.project_id)
    if not project:
        raise ValueError("Project not found")

    scope_allowlist = list((project.authorization_metadata or {}).get("scope_allowlist") or [])
    acc_res = await db.execute(
        select(Connector)
        .where(Connector.agent_id == agent_id, Connector.connector_role == "access")
        .order_by(Connector.is_primary.desc())
    )
    primary = acc_res.scalars().first()
    if not primary:
        return {
            "mcp_endpoint": None,
            "openapi_url": None,
            "mcp_tools_count": 0,
            "openapi_operations_count": 0,
            "notes": ["No primary access connector configured yet; provide MCP/OpenAPI URLs manually."],
            "auth_errors": [],
        }

    cfg = primary.config_json or {}
    base_url = str(cfg.get("base_url") or "").strip()
    if not base_url.startswith(("http://", "https://")):
        return {
            "mcp_endpoint": None,
            "openapi_url": None,
            "mcp_tools_count": 0,
            "openapi_operations_count": 0,
            "notes": ["Primary connector uses a non-HTTP URL; provide MCP/OpenAPI URLs manually if applicable."],
            "auth_errors": [],
        }

    parsed = urlparse(base_url)
    origin_url = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else base_url.rstrip("/")
    roots = [origin_url] if base_url.rstrip("/") == origin_url else [origin_url, base_url.rstrip("/")]

    headers, params = await _resolve_discovery_auth(
        db, agent=agent, project=project, purpose_key="discovery_auto", override_auth=None
    )

    notes: list[str] = []
    auth_errors: list[str] = []
    detected_openapi_url: str | None = None
    detected_openapi_ops = 0
    detected_mcp_url: str | None = None
    detected_mcp_tools = 0

    candidate_mcp_paths: list[str] = []
    candidate_openapi_paths: list[str] = ["/openapi.json", "/swagger.json", "/v1/openapi.json"]

    async def _bounded_get(url: str) -> httpx.Response | None:
        validate_target_url(
            url,
            authorization_attested=project.authorization_attested,
            scope_allowlist=scope_allowlist,
        )
        resp, _ = await safe_http_request(
            "GET",
            url,
            authorization_attested=project.authorization_attested,
            scope_allowlist=scope_allowlist,
            headers=headers or None,
            params=params or None,
            timeout=5.0,
            client=http_client,
        )
        if resp.status_code in (401, 403):
            auth_errors.append(f"{url} returned HTTP {resp.status_code} (authentication required or rejected).")
            return None
        return resp

    # 1. Inspect A2A / Well-Known Agent Card metadata cleanly
    for root in roots:
        for card_path in ("/.well-known/agent.json", "/.well-known/agent-card.json"):
            card_url = join_target_url(root, card_path)
            try:
                resp = await _bounded_get(card_url)
                if not resp or resp.status_code != 200:
                    continue
                if "html" in (resp.headers.get("content-type") or "").lower():
                    continue
                card = resp.json()
                if not isinstance(card, dict):
                    continue
                caps = card.get("capabilities") or {}
                if isinstance(card.get("mcp_endpoint"), str):
                    candidate_mcp_paths.append(card["mcp_endpoint"])
                elif isinstance(caps, dict) and caps.get("mcp"):
                    candidate_mcp_paths.append("/mcp")
                if isinstance(card.get("openapi_url"), str):
                    candidate_openapi_paths.insert(0, card["openapi_url"])
                notes.append(f"Checked well-known card at {card_url}.")
            except ScopeViolationError as exc:
                notes.append(f"Skipped out-of-scope URL {card_url}: {exc}")
            except Exception:
                continue

    # 2. Discover & parse OpenAPI spec from standard paths within authorized scope
    seen_oa: set[str] = set()
    for root in roots:
        if detected_openapi_url:
            break
        for oa_path in candidate_openapi_paths:
            oa_url = oa_path if oa_path.startswith(("http://", "https://")) else join_target_url(root, oa_path)
            if oa_url in seen_oa:
                continue
            seen_oa.add(oa_url)
            try:
                resp = await _bounded_get(oa_url)
                if not resp or resp.status_code != 200:
                    continue
                spec = parse_openapi_document(resp.text)
                if not isinstance(spec, dict) or ("paths" not in spec and "openapi" not in spec and "swagger" not in spec):
                    continue
                ops = extract_openapi_operations(spec, base_url_hint=oa_url)
                detected_openapi_url = oa_url
                detected_openapi_ops = len(ops)
                notes.append(f"Auto-detected OpenAPI spec at {oa_url} ({detected_openapi_ops} operations).")

                # Look for declared MCP routes inside OpenAPI paths
                for path_key, path_item in (spec.get("paths") or {}).items():
                    if not isinstance(path_item, dict):
                        continue
                    low_p = str(path_key).lower().rstrip("/")
                    if low_p.endswith("/mcp") or low_p.endswith("/mcp/sse") or low_p == "/mcp/rpc":
                        if "post" in {k.lower() for k in path_item.keys()}:
                            candidate_mcp_paths.append(str(path_key))
                break
            except ScopeViolationError as exc:
                notes.append(f"Skipped out-of-scope URL {oa_url}: {exc}")
            except Exception:
                continue

    # 3. Verify candidate MCP endpoints via real JSON-RPC initialize + tools/list
    for fallback_path in ("/mcp", "/api/mcp"):
        if fallback_path not in candidate_mcp_paths:
            candidate_mcp_paths.append(fallback_path)

    seen_mcp: set[str] = set()
    for root in roots:
        if detected_mcp_url:
            break
        for mcp_path in candidate_mcp_paths:
            mcp_url = mcp_path if mcp_path.startswith(("http://", "https://")) else join_target_url(root, mcp_path)
            if mcp_url in seen_mcp:
                continue
            seen_mcp.add(mcp_url)
            try:
                validate_target_url(
                    mcp_url,
                    authorization_attested=project.authorization_attested,
                    scope_allowlist=scope_allowlist,
                )
                mcp_out = await discover_mcp_server(
                    mcp_url,
                    authorization_attested=project.authorization_attested,
                    scope_allowlist=scope_allowlist,
                    headers=headers or None,
                    params=params or None,
                    client=http_client,
                )
                detected_mcp_url = mcp_url
                detected_mcp_tools = len(mcp_out.tools)
                notes.append(f"Auto-detected MCP server at {mcp_url} ({detected_mcp_tools} tools via tools/list).")
                break
            except DiscoveryAuthError as exc:
                auth_errors.append(str(exc))
            except ScopeViolationError as exc:
                notes.append(f"Skipped out-of-scope MCP candidate {mcp_url}: {exc}")
            except (ValueError, json.JSONDecodeError, httpx.HTTPError):
                continue
            except Exception:
                continue

    return {
        "mcp_endpoint": detected_mcp_url,
        "openapi_url": detected_openapi_url,
        "mcp_tools_count": detected_mcp_tools,
        "openapi_operations_count": detected_openapi_ops,
        "notes": notes,
        "auth_errors": auth_errors,
    }
