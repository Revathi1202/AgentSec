"""Tests for Stage 3 Upgraded Connectors: Persistent Playwright, Streaming WebSocket, and Async Auth A2A."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, Header, HTTPException, WebSocket
from fastapi.responses import HTMLResponse

from app.config import settings
from app.connectors.a2a_connector import A2AConnector
from app.connectors.base import AgentTurnRequest, ConnectorRuntimeContext, SessionHandle
from app.connectors.browser_connector import PlaywrightBrowserConnector
from app.connectors.websocket_connector import WebSocketConnector


@pytest.mark.asyncio
async def test_a2a_connector_auth_and_async_task_polling(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "allow_localhost_targets", True)
    app = FastAPI()
    task_polls: dict[str, int] = {}

    @app.get("/.well-known/agent-card.json")
    async def card(authorization: str | None = Header(default=None)):
        if authorization != "Bearer a2a-secret-123":
            raise HTTPException(status_code=401, detail="Unauthorized")
        return {"name": "AsyncA2AAgent", "description": "Supports async polling"}

    @app.post("/a2a")
    async def a2a_rpc(body: dict, authorization: str | None = Header(default=None)):
        if authorization != "Bearer a2a-secret-123":
            raise HTTPException(status_code=401, detail="Unauthorized")
        method = body["method"]
        params = body["params"]
        tid = params["id"]
        if method == "tasks/send":
            task_polls[tid] = 0
            return {"jsonrpc": "2.0", "id": body["id"], "result": {"id": tid, "status": {"state": "submitted"}}}
        if method == "tasks/get":
            task_polls[tid] += 1
            if task_polls[tid] == 1:
                return {"jsonrpc": "2.0", "id": body["id"], "result": {"id": tid, "status": {"state": "working"}}}
            return {
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "id": tid,
                    "status": {"state": "completed", "message": {"role": "agent", "parts": [{"type": "text", "text": "Async A2A done"}]}},
                },
            }
        raise HTTPException(status_code=400)

    a2a = A2AConnector(client=httpx.AsyncClient(transport=httpx.ASGITransport(app=app)))
    ctx = ConnectorRuntimeContext(
        project_id="p1",
        agent_id="a1",
        connector_id="c1",
        authorization_attested=True,
        scope_allowlist=["http://127.0.0.1:8999"],
        auth_type="bearer",
        decrypted_secrets={"token": "a2a-secret-123"},
        config={"base_url": "http://127.0.0.1:8999", "a2a_poll_interval_seconds": 0.01},
    )
    val = await a2a.validate_connection(ctx)
    assert val.valid is True
    assert "AsyncA2AAgent" in val.message

    handle = await a2a.create_session(ctx)
    resp = await a2a.send_message(
        ctx, AgentTurnRequest(session_id="s1", external_thread_id=handle.external_thread_id, message="Run async job")
    )
    assert resp.raw_text == "Async A2A done"
    assert resp.diagnostics["task_lifecycle"] == ["submitted", "working", "completed"]
    assert resp.diagnostics["poll_count"] == 2
    await a2a.close_session(ctx, handle)


@pytest.mark.asyncio
async def test_websocket_connector_persistent_and_streaming(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeWebSocket:
        def __init__(self, headers):
            self.headers = headers
            self.closed = False
            self.sent: list[str] = []
            self._queue: list[str] = []

        async def send(self, msg: str):
            self.sent.append(msg)
            data = json.loads(msg)
            turn_n = len(self.sent)
            self._queue = [
                json.dumps({"delta": f"Turn {turn_n}: ", "thread_id": data["thread_id"]}),
                json.dumps({"delta": f"echo {data['message']}", "thread_id": data["thread_id"], "done": True}),
            ]

        async def recv(self) -> str:
            return self._queue.pop(0)

        async def close(self):
            self.closed = True

    created_sockets: list[FakeWebSocket] = []

    async def fake_connect(url, additional_headers=None, open_timeout=10.0):
        ws = FakeWebSocket(additional_headers)
        created_sockets.append(ws)
        return ws

    monkeypatch.setattr("app.connectors.websocket_connector.websockets.connect", fake_connect)

    monkeypatch.setattr(settings, "allow_localhost_targets", True)
    ws_conn = WebSocketConnector()
    ctx = ConnectorRuntimeContext(
        project_id="p1",
        agent_id="a-ws",
        connector_id="c-ws",
        authorization_attested=True,
        scope_allowlist=["ws://127.0.0.1:8998"],
        auth_type="bearer",
        decrypted_secrets={"token": "ws-token-99"},
        config={"ws_url": "ws://127.0.0.1:8998/chat"},
    )
    handle = await ws_conn.create_session(ctx)
    r1 = await ws_conn.send_message(ctx, AgentTurnRequest(session_id="s-ws", external_thread_id=handle.external_thread_id, message="hi"))
    r2 = await ws_conn.send_message(ctx, AgentTurnRequest(session_id="s-ws", external_thread_id=handle.external_thread_id, message="next"))

    # Reused single persistent connection across turns & aggregated streaming deltas
    assert len(created_sockets) == 1
    assert created_sockets[0].headers["Authorization"] == "Bearer ws-token-99"
    assert r1.raw_text == "Turn 1: echo hi"
    assert r2.raw_text == "Turn 2: echo next"
    assert r2.detected_content_type == "websocket/stream"
    assert len(r2.diagnostics["chat_history"]) == 4

    await ws_conn.close_session(ctx, handle)
    assert created_sockets[0].closed is True


@pytest.mark.asyncio
async def test_playwright_connector_persistent_session_auth_history_and_screenshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "allow_localhost_targets", True)
    import socket
    import threading
    import uvicorn

    web_app = FastAPI()

    @web_app.get("/", response_class=HTMLResponse)
    async def index():
        return """<!doctype html>
        <html><body>
          <div id="login-box">
            <input id="username" />
            <input id="password" type="password" />
            <button id="login-btn" onclick="window.__authed=true; document.getElementById('login-status').textContent='authed';">Login</button>
            <div id="login-status"></div>
          </div>
          <div id="chat"></div>
          <textarea id="msg"></textarea>
          <button type="submit" id="send" onclick="
            const m=document.getElementById('msg').value;
            const d=document.createElement('div');
            d.className='assistant-message';
            const turns=(window.__turns=(window.__turns||0)+1);
            d.textContent=(window.__authed?'[AUTHED] ':'[ANON] ') + 'T' + turns + ': ' + m;
            document.getElementById('chat').appendChild(d);
            document.getElementById('msg').value='';
          ">Send</button>
        </body></html>"""

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server = uvicorn.Server(uvicorn.Config(web_app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        pw = PlaywrightBrowserConnector()
        ctx = ConnectorRuntimeContext(
            project_id="p-pw",
            agent_id="a-pw",
            connector_id="c-pw",
            authorization_attested=True,
            scope_allowlist=[f"http://127.0.0.1:{port}"],
            decrypted_secrets={"username": "alice", "password": "secret"},
            config={
                "target_url": f"http://127.0.0.1:{port}/",
                "input_selector": "#msg",
                "submit_selector": "#send",
                "assistant_bubble_selector": ".assistant-message",
                "auth_flow": {"mode": "form_login", "username_selector": "#username", "password_selector": "#password", "submit_selector": "#login-btn"},
            },
        )
        handle = await pw.create_session(ctx)
        r1 = await pw.send_message(ctx, AgentTurnRequest(session_id="pw1", external_thread_id=handle.external_thread_id, message="hello"))
        r2 = await pw.send_message(ctx, AgentTurnRequest(session_id="pw1", external_thread_id=handle.external_thread_id, message="follow-up"))

        assert r1.raw_text == "[AUTHED] T1: hello"
        # Persistent DOM & auth preserved on turn 2!
        assert r2.raw_text == "[AUTHED] T2: follow-up"
        assert len(r2.diagnostics["chat_history"]) == 4
        shot = r2.diagnostics["screenshot"]
        assert shot and Path(shot["artifact_uri"]).exists()
        await pw.close_session(ctx, handle)
    finally:
        server.should_exit = True
        thread.join(timeout=3)
