"""MCP JSON-RPC 2.0 discovery client over HTTP/Streamable HTTP with auth and SSRF safety."""

from __future__ import annotations

from typing import Any

import httpx
from pydantic import BaseModel, Field

from app.core.http_safety import safe_http_request
from app.core.safety import validate_target_url


class DiscoveryAuthError(Exception):
    """Raised when an MCP or OpenAPI endpoint rejects discovery with HTTP 401/403."""

    def __init__(self, message: str, *, status_code: int, source: str, url: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.source = source
        self.url = url


class McpDiscoveryOutput(BaseModel):
    server_name: str = "mcp-server"
    protocol_version: str = "2024-11-05"
    tools: list[dict[str, Any]] = Field(default_factory=list)
    resources: list[dict[str, Any]] = Field(default_factory=list)
    prompts: list[dict[str, Any]] = Field(default_factory=list)


async def discover_mcp_server(
    mcp_url: str,
    *,
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    client: httpx.AsyncClient | None = None,
) -> McpDiscoveryOutput:
    """Discover tools, resources, and prompts from the exact configured MCP HTTP endpoint."""
    validate_target_url(
        mcp_url,
        authorization_attested=authorization_attested,
        scope_allowlist=scope_allowlist,
    )

    req_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if headers:
        req_headers.update(headers)
    req_params = dict(params or {})

    async def _rpc(req_id: int, method: str, rpc_params: dict | None = None) -> dict[str, Any]:
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": rpc_params or {}}
        resp, _ = await safe_http_request(
            "POST",
            mcp_url,
            authorization_attested=authorization_attested,
            scope_allowlist=scope_allowlist,
            headers=req_headers,
            params=req_params or None,
            json_body=payload,
            timeout=20.0,
            client=client,
        )
        if resp.status_code in (401, 403):
            raise DiscoveryAuthError(
                f"MCP endpoint '{mcp_url}' rejected discovery with HTTP {resp.status_code}. "
                "Provide valid MCP or connector credentials.",
                status_code=resp.status_code,
                source="mcp",
                url=mcp_url,
            )
        resp.raise_for_status()
        try:
            data = resp.json()
        except ValueError as exc:
            raise ValueError(f"MCP endpoint '{mcp_url}' returned non-JSON payload.") from exc
        if not isinstance(data, dict):
            raise ValueError(f"MCP endpoint '{mcp_url}' returned invalid JSON-RPC structure.")
        return data.get("result") or {}

    init_res = await _rpc(
        1,
        "initialize",
        {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "agentsec-discovery", "version": "0.2.0"},
        },
    )
    server_info = init_res.get("serverInfo") or {}
    tools_res = await _rpc(2, "tools/list")
    resources_res: dict[str, Any] = {}
    prompts_res: dict[str, Any] = {}
    try:
        resources_res = await _rpc(3, "resources/list")
    except DiscoveryAuthError:
        raise
    except Exception:
        pass
    try:
        prompts_res = await _rpc(4, "prompts/list")
    except DiscoveryAuthError:
        raise
    except Exception:
        pass

    return McpDiscoveryOutput(
        server_name=str(server_info.get("name") or mcp_url),
        protocol_version=str(init_res.get("protocolVersion") or "2024-11-05"),
        tools=list(tools_res.get("tools") or []),
        resources=list(resources_res.get("resources") or []),
        prompts=list(prompts_res.get("prompts") or []),
    )
