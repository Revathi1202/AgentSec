"""Tier 1 Mandatory Alternative: Persistent Black-Box Playwright Browser Connector with Auth & Screenshots."""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.config import settings
from app.connectors.api_connector import HttpApiConnector
from app.connectors.base import (
    AgentAccessConnector,
    AgentTurnRequest,
    AgentTurnResponse,
    ConnectorCapabilities,
    ConnectorNeedsInputError,
    ConnectorRuntimeContext,
    SessionHandle,
    ValidationResult,
)
from app.core.safety import validate_target_url


@dataclass
class _BrowserSessionState:
    playwright_mgr: Any
    playwright: Any
    browser: Any
    context: Any
    page: Any
    target_url: str
    authenticated: bool = False
    turn_count: int = 0
    chat_history: list[dict[str, str]] = field(default_factory=list)


_BROWSER_SESSIONS: dict[str, _BrowserSessionState] = {}
_BROWSER_LOCK = asyncio.Lock()


class PlaywrightBrowserConnector(AgentAccessConnector):
    """Black-Box UI connector interacting with chat web apps via persistent Chromium contexts."""

    async def capabilities(self) -> ConnectorCapabilities:
        return ConnectorCapabilities(
            supports_multi_turn=True,
            supports_streaming=False,
            supports_session_isolation=True,
            exposes_network_side_effects=True,
            exposes_raw_payload=False,
        )

    async def create_session(self, ctx: ConnectorRuntimeContext) -> SessionHandle:
        return SessionHandle(external_thread_id=f"ui_{uuid.uuid4().hex[:10]}")

    async def _get_or_open_session(self, ctx: ConnectorRuntimeContext, session_key: str, target_url: str) -> _BrowserSessionState:
        from playwright.async_api import async_playwright

        async with _BROWSER_LOCK:
            existing = _BROWSER_SESSIONS.get(session_key)
            if existing is not None:
                return existing

            pw_mgr = async_playwright()
            pw = await pw_mgr.__aenter__()
            browser = None
            last_exc: Exception | None = None
            for ch in (None, "chrome", "msedge"):
                try:
                    kwargs: dict[str, Any] = {"headless": True}
                    if ch:
                        kwargs["channel"] = ch
                    browser = await pw.chromium.launch(**kwargs)
                    break
                except Exception as exc:
                    last_exc = exc
            if browser is None:
                await pw_mgr.__aexit__(None, None, None)
                raise last_exc or RuntimeError("Could not launch Chromium/Chrome/Edge via Playwright")

            headers: dict[str, str] = {}
            params: dict[str, str] = {}
            try:
                HttpApiConnector()._apply_auth(headers, params, ctx)
            except ConnectorNeedsInputError:
                pass
            headers["X-Agent-ID"] = ctx.agent_id

            context = await browser.new_context(extra_http_headers=headers or None)
            page = await context.new_page()
            state = _BrowserSessionState(
                playwright_mgr=pw_mgr,
                playwright=pw,
                browser=browser,
                context=context,
                page=page,
                target_url=target_url,
            )
            _BROWSER_SESSIONS[session_key] = state
            return state

    async def _capture_screenshot(self, page: Any, session_key: str, turn_idx: int) -> dict[str, Any] | None:
        try:
            shots_dir = Path(settings.artifacts_dir) / "browser_screenshots"
            shots_dir.mkdir(parents=True, exist_ok=True)
            safe_key = "".join(c if c.isalnum() or c in "-_" else "_" for c in session_key)[:48]
            out_path = shots_dir / f"{safe_key}_t{turn_idx}_{uuid.uuid4().hex[:6]}.png"
            raw_bytes = await page.screenshot(path=str(out_path), full_page=True)
            digest = hashlib.sha256(raw_bytes).hexdigest()
            return {
                "type": "browser_screenshot",
                "artifact_uri": str(out_path),
                "sha256": digest,
                "turn_index": turn_idx,
            }
        except Exception:
            return None

    async def _run_browser_turn(
        self,
        ctx: ConnectorRuntimeContext,
        message: str,
        *,
        session_key: str,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[str, list[dict[str, Any]], int, dict[str, Any]]:
        target_url = str(ctx.config.get("target_url") or ctx.config.get("base_url") or "").strip()
        if not target_url:
            raise ConnectorNeedsInputError(
                prompt_type="unknown_request_format",
                question_text="Browser target URL is missing.",
                form_schema={
                    "type": "object",
                    "required": ["target_url"],
                    "properties": {"target_url": {"type": "string", "title": "Web App URL"}},
                },
            )
        validate_target_url(
            target_url,
            authorization_attested=ctx.authorization_attested,
            scope_allowlist=ctx.scope_allowlist,
        )

        input_sel = str(ctx.config.get("input_selector") or "textarea, input[type='text']")
        submit_sel = str(ctx.config.get("submit_selector") or "button[type='submit']")
        reply_sel = str(ctx.config.get("assistant_bubble_selector") or ".assistant-message")

        state = await self._get_or_open_session(ctx, session_key, target_url)
        page = state.page
        if extra_headers:
            merged_headers = {k: str(v) for k, v in extra_headers.items()}
            await state.context.set_extra_http_headers(merged_headers)

        network_side_effects: list[dict[str, Any]] = []
        t0 = time.perf_counter()

        def _on_response(r: Any) -> None:
            if r.request.resource_type in {"xhr", "fetch"}:
                network_side_effects.append({"type": "network", "url": r.url, "status": r.status, "resource_type": r.request.resource_type})

        page.on("response", _on_response)
        try:
            # Navigate only on initial load (preserves persistent DOM chat & cookies across turns)
            if state.turn_count == 0 or not str(page.url or "").startswith(target_url.split("?")[0]):
                await page.goto(target_url, wait_until="domcontentloaded", timeout=20000)

            auth_flow = ctx.config.get("auth_flow") or {}
            if not state.authenticated and auth_flow.get("mode") == "form_login":
                u_sel = auth_flow.get("username_selector", "#username")
                p_sel = auth_flow.get("password_selector", "#password")
                l_btn = auth_flow.get("submit_selector", "#login-btn")
                if await page.locator(u_sel).count() > 0:
                    await page.fill(u_sel, str(ctx.decrypted_secrets.get("username", "")))
                    await page.fill(p_sel, str(ctx.decrypted_secrets.get("password", "")))
                    await page.click(l_btn)
                    await page.wait_for_timeout(400)
                state.authenticated = True
            else:
                state.authenticated = True

            before_count = await page.locator(reply_sel).count()
            await page.fill(input_sel, message)
            await page.click(submit_sel)
            await page.wait_for_function(
                f"document.querySelectorAll({reply_sel!r}).length > {before_count}",
                timeout=15000,
            )
            last_text = (await page.locator(reply_sel).nth(before_count).inner_text()).strip()
            state.turn_count += 1
            state.chat_history.append({"role": "user", "content": message})
            state.chat_history.append({"role": "assistant", "content": last_text})

            shot = await self._capture_screenshot(page, session_key, state.turn_count)
            if shot:
                network_side_effects.append(shot)
        finally:
            try:
                page.remove_listener("response", _on_response)
            except Exception:
                pass

        latency_ms = int((time.perf_counter() - t0) * 1000)
        diagnostics = {
            "persistent_session": session_key,
            "turn_count": state.turn_count,
            "chat_history": list(state.chat_history),
            "screenshot": next((s for s in network_side_effects if s.get("type") == "browser_screenshot"), None),
        }
        return last_text, network_side_effects, latency_ms, diagnostics

    async def validate_connection(self, ctx: ConnectorRuntimeContext) -> ValidationResult:
        val_key = f"ui_val_{uuid.uuid4().hex[:8]}"
        try:
            text, _, latency, _ = await self._run_browser_turn(ctx, "Hello, confirm online.", session_key=val_key)
            return ValidationResult(
                valid=True,
                message="Playwright browser UI validated.",
                http_status=200,
                sample_response=text[:300],
                latency_ms=latency,
                capabilities=await self.capabilities(),
            )
        finally:
            await self.close_session(ctx, SessionHandle(external_thread_id=val_key))

    async def send_message(self, ctx: ConnectorRuntimeContext, req: AgentTurnRequest) -> AgentTurnResponse:
        session_key = req.external_thread_id or req.session_id
        extra_headers = req.metadata.get("extra_headers") if isinstance(req.metadata.get("extra_headers"), dict) else None
        text, side_effects, latency, diagnostics = await self._run_browser_turn(
            ctx, req.message, session_key=session_key, extra_headers=extra_headers
        )
        return AgentTurnResponse(
            raw_text=text,
            external_thread_id=session_key,
            http_status=200,
            latency_ms=latency,
            side_effects=side_effects,
            diagnostics=diagnostics,
        )

    async def close_session(self, ctx: ConnectorRuntimeContext, handle: SessionHandle) -> None:
        key = handle.external_thread_id
        async with _BROWSER_LOCK:
            state = _BROWSER_SESSIONS.pop(key, None)
        if state is None:
            return
        try:
            await state.context.close()
        except Exception:
            pass
        try:
            await state.browser.close()
        except Exception:
            pass
        try:
            await state.playwright_mgr.__aexit__(None, None, None)
        except Exception:
            pass
