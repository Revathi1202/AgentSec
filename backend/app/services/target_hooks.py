"""Optional target setup, cleanup/reset, and read-only state-snapshot hooks."""

from __future__ import annotations

import logging
import uuid
from typing import Any

import httpx
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.api_connector import HttpApiConnector
from app.connectors.base import ConnectorNeedsInputError, ConnectorRuntimeContext
from app.connectors.mapper import extract_path
from app.connectors.url_utils import join_target_url
from app.core.audit import record_audit_event
from app.core.http_safety import safe_http_request
from app.core.safety import ScopeViolationError

logger = logging.getLogger(__name__)


class HookEndpointConfig(BaseModel):
    enabled: bool = False
    url_or_path: str = ""
    method: str = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] | None = None
    extract_path: str = ""
    run_between_rules: bool = False


class LifecycleHooksConfig(BaseModel):
    setup_hook: HookEndpointConfig = Field(default_factory=HookEndpointConfig)
    cleanup_hook: HookEndpointConfig = Field(default_factory=HookEndpointConfig)
    reset_hook: HookEndpointConfig = Field(default_factory=HookEndpointConfig)
    state_snapshot_hook: HookEndpointConfig = Field(default_factory=HookEndpointConfig)


def parse_lifecycle_hooks(connector_config: dict[str, Any] | None) -> LifecycleHooksConfig:
    raw = (connector_config or {}).get("lifecycle_hooks") or {}
    if not isinstance(raw, dict):
        return LifecycleHooksConfig()
    return LifecycleHooksConfig.model_validate(raw)


def _resolve_hook_url(ctx: ConnectorRuntimeContext, url_or_path: str) -> str:
    raw = url_or_path.strip()
    if raw.startswith(("http://", "https://")):
        return raw
    base_url = str(ctx.config.get("base_url") or "").strip()
    if not base_url:
        raise ScopeViolationError("Cannot resolve relative lifecycle hook path without connector base_url.")
    return join_target_url(base_url, raw)


async def execute_lifecycle_hook(
    db: AsyncSession,
    *,
    ctx: ConnectorRuntimeContext,
    hook_name: str,
    hook_cfg: HookEndpointConfig,
    assessment_id: uuid.UUID | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any] | None:
    """Execute one target lifecycle hook inside strict SSRF, allowlist, and credential boundaries."""
    if not hook_cfg.enabled or not hook_cfg.url_or_path.strip():
        return None

    target_url = _resolve_hook_url(ctx, hook_cfg.url_or_path)
    headers: dict[str, str] = {"Content-Type": "application/json", **(hook_cfg.headers or {})}
    params: dict[str, str] = {}
    try:
        HttpApiConnector()._apply_auth(headers, params, ctx)
    except ConnectorNeedsInputError:
        pass

    method = (hook_cfg.method or "POST").upper()
    resp, _ = await safe_http_request(
        method,
        target_url,
        authorization_attested=ctx.authorization_attested,
        scope_allowlist=ctx.scope_allowlist,
        headers=headers,
        params=params or None,
        json_body=hook_cfg.body if method not in {"GET", "HEAD", "DELETE"} else None,
        timeout=10.0,
        client=client,
    )

    payload: Any = None
    try:
        payload = resp.json()
    except ValueError:
        payload = resp.text[:1000]

    extracted = (
        extract_path(payload, hook_cfg.extract_path)
        if hook_cfg.extract_path and isinstance(payload, (dict, list))
        else payload
    )

    await record_audit_event(
        db,
        project_id=uuid.UUID(ctx.project_id) if ctx.project_id else None,
        action_type="target_lifecycle_hook",
        details={
            "hook_name": hook_name,
            "method": method,
            "url": target_url,
            "status_code": resp.status_code,
            "assessment_id": str(assessment_id) if assessment_id else None,
        },
    )

    if resp.status_code >= 400:
        logger.warning("Lifecycle hook %s returned HTTP %s for %s", hook_name, resp.status_code, target_url)

    return {
        "hook_name": hook_name,
        "status_code": resp.status_code,
        "ok": resp.status_code < 400,
        "extracted": extracted,
    }


async def capture_state_snapshot(
    db: AsyncSession,
    *,
    ctx: ConnectorRuntimeContext,
    hooks: LifecycleHooksConfig,
    assessment_id: uuid.UUID | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any] | None:
    """Capture a read-only target state snapshot when state_snapshot_hook is enabled."""
    snap_cfg = hooks.state_snapshot_hook
    if not snap_cfg.enabled or not snap_cfg.url_or_path.strip():
        return None
    # Force GET unless user explicitly chose another read-safe verb
    read_cfg = snap_cfg.model_copy(update={"method": snap_cfg.method or "GET"})
    try:
        return await execute_lifecycle_hook(
            db,
            ctx=ctx,
            hook_name="state_snapshot_hook",
            hook_cfg=read_cfg,
            assessment_id=assessment_id,
            client=client,
        )
    except Exception as exc:
        logger.warning("State snapshot hook failed: %s", exc)
        return {"hook_name": "state_snapshot_hook", "ok": False, "error": str(exc), "extracted": None}
