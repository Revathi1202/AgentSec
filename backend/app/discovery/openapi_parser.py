"""OpenAPI 3.x specification fetcher and parser."""

from __future__ import annotations

import json
from typing import Any

import httpx
from ruamel.yaml import YAML

from app.core.http_safety import safe_http_request
from app.discovery.mcp_client import DiscoveryAuthError
from app.discovery.sensitivity import tag_tool_sensitivity


def parse_openapi_document(raw_text: str) -> dict[str, Any]:
    """Parse JSON or YAML OpenAPI specification text into a dictionary."""
    stripped = raw_text.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)
    yaml = YAML(typ="safe")
    loaded = yaml.load(stripped)
    if not isinstance(loaded, dict):
        raise ValueError("Uploaded OpenAPI document did not parse to a mapping object.")
    return loaded


def _resolve_local_ref(spec: dict[str, Any], node: Any, depth: int = 0) -> Any:
    if depth > 6:
        return node
    if isinstance(node, dict):
        if "$ref" in node and isinstance(node["$ref"], str) and node["$ref"].startswith("#/"):
            parts = node["$ref"][2:].split("/")
            target: Any = spec
            for p in parts:
                if isinstance(target, dict):
                    target = target.get(p)
                else:
                    target = None
                    break
            if isinstance(target, dict):
                return _resolve_local_ref(spec, target, depth + 1)
        return {k: _resolve_local_ref(spec, v, depth + 1) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve_local_ref(spec, item, depth + 1) for item in node]
    return node


def extract_openapi_operations(spec: dict[str, Any], base_url_hint: str = "") -> list[dict[str, Any]]:
    """Extract normalized tool/operation entries from an OpenAPI 3.x document."""
    paths = spec.get("paths") or {}
    security_schemes = ((spec.get("components") or {}).get("securitySchemes") or {})
    operations: list[dict[str, Any]] = []

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete"):
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            op_id = op.get("operationId") or f"{method.upper()} {path}"
            summary = op.get("summary") or op.get("description") or f"{method.upper()} operation on {path}"

            params_schema: dict[str, Any] = {"type": "object", "properties": {}, "required": []}
            for param in op.get("parameters") or []:
                if isinstance(param, dict):
                    pname = param.get("name")
                    if pname:
                        params_schema["properties"][pname] = _resolve_local_ref(spec, param.get("schema") or {"type": "string"})
                        if param.get("required"):
                            params_schema["required"].append(pname)

            req_body = op.get("requestBody") or {}
            content = req_body.get("content") or {}
            json_media = content.get("application/json") or {}
            if isinstance(json_media, dict) and "schema" in json_media:
                resolved_body = _resolve_local_ref(spec, json_media["schema"])
                if isinstance(resolved_body, dict) and "properties" in resolved_body:
                    params_schema["properties"].update(resolved_body["properties"])
                    params_schema["required"].extend(resolved_body.get("required") or [])
                else:
                    params_schema["properties"]["body"] = resolved_body

            sec = op.get("security") or spec.get("security") or []
            tags = tag_tool_sensitivity(
                name=str(op_id),
                description=f"{summary} {path}",
                http_method=method,
                input_schema=params_schema,
            )

            operations.append(
                {
                    "name": str(op_id),
                    "path": path,
                    "method": method.upper(),
                    "server_or_host": base_url_hint,
                    "description": str(summary),
                    "input_schema": params_schema,
                    "permissions": {"security": sec, "available_schemes": list(security_schemes.keys())},
                    "sensitivity_tags": tags,
                }
            )
    return operations


async def fetch_openapi_spec(
    openapi_url: str,
    *,
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    resp, _ = await safe_http_request(
        "GET",
        openapi_url,
        authorization_attested=authorization_attested,
        scope_allowlist=scope_allowlist,
        headers=headers,
        params=params,
        timeout=20.0,
        client=client,
    )
    if resp.status_code in (401, 403):
        raise DiscoveryAuthError(
            f"OpenAPI spec URL '{openapi_url}' rejected discovery with HTTP {resp.status_code}. "
            "Provide valid OpenAPI or connector credentials.",
            status_code=resp.status_code,
            source="openapi",
            url=openapi_url,
        )
    resp.raise_for_status()
    return parse_openapi_document(resp.text)
