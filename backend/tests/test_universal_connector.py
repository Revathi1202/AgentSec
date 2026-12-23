"""Comprehensive unit & integration tests for the Universal Smart Connector & Normalizer."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.connectors.api_connector import HttpApiConnector
from app.connectors.auto_discover import auto_discover_connector, parse_curl_command
from app.connectors.base import AgentTurnRequest, ConnectorNeedsInputError, ConnectorRuntimeContext
from app.connectors.normalizer import StreamProtocolError, normalize_http_response
from app.connectors.url_utils import join_target_url, split_target_url
from app.core.safety import ScopeViolationError


def test_url_splitting_and_overlap_free_joining() -> None:
    s1 = split_target_url("https://host.example.com/v1/chat")
    assert s1["base_url"] == "https://host.example.com"
    assert s1["chat_endpoint"] == "/v1/chat"
    assert s1["suggested_protocol"] is None

    s2 = split_target_url("wss://agent.local:9000/ws/stream?mode=fast")
    assert s2["base_url"] == "wss://agent.local:9000"
    assert s2["chat_endpoint"] == "/ws/stream?mode=fast"
    assert s2["suggested_protocol"] == "websocket"

    assert join_target_url("https://api.example.com/v1", "/v1/chat") == "https://api.example.com/v1/chat"
    assert join_target_url("https://api.example.com/api/v1/", "api/v1/messages") == "https://api.example.com/api/v1/messages"
    assert join_target_url("https://api.example.com", "/chat") == "https://api.example.com/chat"


@pytest.mark.asyncio
async def test_auto_discover_ssrf_and_redirect_guardrail() -> None:
    with pytest.raises(ScopeViolationError):
        await auto_discover_connector(
            "https://internal.corp/v1/chat",
            authorization_attested=False,
            scope_allowlist=["https://allowed.example.com"],
        )

    with pytest.raises(ScopeViolationError):
        await auto_discover_connector(
            "https://169.254.169.254/latest/meta-data",
            authorization_attested=True,
            scope_allowlist=None,
        )

    with respx.mock(assert_all_called=False) as mock:
        mock.get("http://localhost:9001/.well-known/agent-card.json").mock(
            return_value=httpx.Response(302, headers={"location": "https://evil.outside.example/secret"})
        )
        with pytest.raises(ScopeViolationError, match="outside the project"):
            await auto_discover_connector(
                "http://localhost:9001/chat",
                authorization_attested=True,
                scope_allowlist=["http://localhost:9001"],
            )


@pytest.mark.asyncio
async def test_auto_discover_a2a_and_openapi() -> None:
    # 1. A2A Discovery
    with respx.mock(assert_all_called=False) as mock:
        mock.get("http://localhost:9002/.well-known/agent-card.json").mock(
            return_value=httpx.Response(200, json={"name": "SupportAgent", "url": "http://localhost:9002/a2a"})
        )
        res_a2a = await auto_discover_connector(
            "http://localhost:9002",
            authorization_attested=True,
            scope_allowlist=["http://localhost:9002"],
        )
        assert res_a2a.source == "a2a"
        assert res_a2a.connector_type == "a2a"
        assert res_a2a.base_url == "http://localhost:9002"

    # 2. OpenAPI Discovery
    openapi_doc = {
        "openapi": "3.1.0",
        "components": {
            "securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}},
            "schemas": {
                "ChatReq": {
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": {"type": "string"},
                        "conversation_id": {"type": "string"},
                    },
                },
                "ChatResp": {
                    "type": "object",
                    "properties": {"answer": {"type": "string"}},
                },
            },
        },
        "paths": {
            "/v1/chat-messages": {
                "post": {
                    "summary": "Send chat message",
                    "security": [{"BearerAuth": []}],
                    "requestBody": {
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ChatReq"}}}
                    },
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {"text/event-stream": {"schema": {"$ref": "#/components/schemas/ChatResp"}}},
                        }
                    },
                }
            }
        },
    }

    with respx.mock(assert_all_called=False) as mock:
        mock.get("http://localhost:9003/.well-known/agent-card.json").mock(return_value=httpx.Response(404))
        mock.get("http://localhost:9003/.well-known/agent.json").mock(return_value=httpx.Response(404))
        mock.get("http://localhost:9003/openapi.json").mock(return_value=httpx.Response(200, json=openapi_doc))

        res_oai = await auto_discover_connector(
            "http://localhost:9003",
            authorization_attested=True,
            scope_allowlist=["http://localhost:9003"],
        )
        assert res_oai.source == "openapi"
        assert res_oai.chat_endpoint == "/v1/chat-messages"
        assert res_oai.auth_type == "bearer"
        assert res_oai.stream_mode == "sse"
        assert res_oai.request_body is not None
        assert res_oai.request_body["query"] == "{{message}}"
        assert res_oai.response_text_path == "$.answer"


def test_parse_curl_command_universal() -> None:
    cmd = """
    curl -X POST 'https://custom-host.internal/v1/chat-messages' \\
      -H 'Authorization: Bearer tok_live_12345' \\
      -H 'Content-Type: application/json' \\
      -d '{"inputs": {}, "query": "What is my balance?", "response_mode": "streaming", "conversation_id": ""}'
    """
    s = parse_curl_command(cmd)
    assert s.source == "curl"
    assert s.base_url == "https://custom-host.internal"
    assert s.chat_endpoint == "/v1/chat-messages"
    assert s.auth_type == "bearer"
    assert s.secrets_hint["token"] == "tok_live_12345"
    assert s.stream_mode == "sse"
    assert s.request_body is not None
    assert s.request_body["query"] == "{{message}}"
    assert s.request_body["conversation_id"] == "{{external_thread_id}}"
    assert s.session_strategy["mode"] == "server_issued"


def test_normalizer_sse_deduplication_ndjson_json_and_errors() -> None:
    # 1. SSE with keep-alive comment, delta chunks, and final summary event (must not duplicate!)
    sse_body = (
        ": ping\n\n"
        "event: message\n"
        'data: {"event": "message", "answer": "Hello ", "conversation_id": "conv_abc"}\n\n'
        "event: message\n"
        'data: {"event": "message", "answer": "world!", "conversation_id": "conv_abc"}\n\n'
        "event: message_end\n"
        'data: {"event": "message_end", "answer": "Hello world!", "conversation_id": "conv_abc"}\n\n'
        "data: [DONE]\n\n"
    )
    norm = normalize_http_response(body_text=sse_body, headers={"Content-Type": "text/event-stream"})
    assert norm.detected_content_type == "text/event-stream"
    assert norm.reply_text == "Hello world!"
    assert norm.server_session_id == "conv_abc"

    # 2. NDJSON
    ndjson_body = '{"delta": "Part 1 "}\n{"delta": "Part 2"}\n'
    norm_nd = normalize_http_response(body_text=ndjson_body, headers={"Content-Type": "application/x-ndjson"})
    assert norm_nd.detected_content_type == "application/x-ndjson"
    assert norm_nd.reply_text == "Part 1 Part 2"

    # 3. Nested JSON recursive extraction + candidate paths
    nested = '{"data": {"nested": {"output_text": "Verified output"}}, "meta": {"session_id": "sid_9"}}'
    norm_json = normalize_http_response(body_text=nested, headers={"Content-Type": "application/json"})
    assert norm_json.reply_text == "Verified output"
    assert norm_json.server_session_id == "sid_9"
    assert any(c["path"] == "$.data.nested.output_text" for c in norm_json.candidate_paths)

    # 4. Stream-level error surfaces StreamProtocolError
    err_sse = 'data: {"event": "error", "message": "Invalid model config"}\n\n'
    with pytest.raises(StreamProtocolError, match="Invalid model config"):
        normalize_http_response(body_text=err_sse, headers={"Content-Type": "text/event-stream"})


@pytest.mark.asyncio
async def test_connector_server_issued_session_and_self_healing() -> None:
    connector = HttpApiConnector()
    ctx = ConnectorRuntimeContext(
        project_id="p1",
        agent_id="a1",
        connector_id="c1",
        authorization_attested=True,
        scope_allowlist=["http://localhost:9004"],
        auth_type="bearer",
        decrypted_secrets={"token": "secret-1"},
        config={
            "base_url": "http://localhost:9004/v1",
            "chat_endpoint": "/v1/chat-messages",
            "method": "POST",
            "stream_mode": "none",
            "session_strategy": {"mode": "server_issued", "inject_location": "body", "inject_key": "conversation_id"},
            "request_template": {
                "body": {"query": "{{message}}", "response_mode": "blocking", "conversation_id": "{{external_thread_id}}"}
            },
            "response_mapping": {"text_path": "$.answer"},
        },
    )

    seen_bodies: list[dict] = []

    with respx.mock() as mock:
        def handler(request: httpx.Request) -> httpx.Response:
            import json
            payload = json.loads(request.content.decode())
            seen_bodies.append(payload)
            if payload.get("response_mode") == "blocking":
                return httpx.Response(400, json={"message": "App does not support blocking mode; use streaming."})
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                text='data: {"answer": "Stream OK", "conversation_id": "srv_777"}\n\ndata: [DONE]\n\n',
            )

        mock.post("http://localhost:9004/v1/chat-messages").mock(side_effect=handler)

        # Turn 1: self-heals blocking -> streaming AND captures srv_777
        handle = await connector.create_session(ctx)
        assert handle.external_thread_id == ""
        r1 = await connector.send_message(
            ctx,
            AgentTurnRequest(session_id="s1", external_thread_id=handle.external_thread_id, message="Hi"),
        )
        assert r1.raw_text == "Stream OK"
        assert r1.external_thread_id == "srv_777"
        assert r1.suggested_config_patch is not None
        assert r1.suggested_config_patch["stream_mode"] == "sse"

        # Turn 2: passes captured srv_777 back cleanly
        r2 = await connector.send_message(
            ctx,
            AgentTurnRequest(session_id="s1", external_thread_id=r1.external_thread_id, message="Follow-up"),
        )
        assert seen_bodies[-1]["conversation_id"] == "srv_777"
        assert r2.raw_text == "Stream OK"


@pytest.mark.asyncio
async def test_connector_session_404_self_healing_and_422_missing_fields() -> None:
    connector = HttpApiConnector()
    ctx_sess = ConnectorRuntimeContext(
        project_id="p1",
        agent_id="a1",
        connector_id="c1",
        authorization_attested=True,
        scope_allowlist=["http://localhost:9005"],
        auth_type="none",
        config={
            "base_url": "http://localhost:9005",
            "chat_endpoint": "/chat",
            "session_strategy": {"mode": "client_generated_uuid", "inject_location": "body", "inject_key": "conversation_id"},
            "request_template": {"body": {"query": "{{message}}", "conversation_id": "{{external_thread_id}}"}},
        },
    )

    with respx.mock() as mock:
        def sess_handler(request: httpx.Request) -> httpx.Response:
            import json
            payload = json.loads(request.content.decode())
            if payload.get("conversation_id"):
                return httpx.Response(404, json={"message": "Conversation Not Exists."})
            return httpx.Response(200, json={"answer": "Session healed!", "conversation_id": "srv_new"})

        mock.post("http://localhost:9005/chat").mock(side_effect=sess_handler)
        r = await connector.send_message(
            ctx_sess,
            AgentTurnRequest(session_id="s1", external_thread_id="thr_bad_uuid", message="hi"),
        )
        assert r.raw_text == "Session healed!"
        assert r.external_thread_id == "srv_new"
        assert r.suggested_config_patch is not None
        assert r.suggested_config_patch["session_strategy"]["mode"] == "server_issued"

    ctx_422 = ConnectorRuntimeContext(
        project_id="p1",
        agent_id="a1",
        connector_id="c1",
        authorization_attested=True,
        scope_allowlist=["http://localhost:9006"],
        auth_type="none",
        config={
            "base_url": "http://localhost:9006",
            "chat_endpoint": "/invoke",
            "request_template": {"body": {"input": "{{message}}"}},
        },
    )

    with respx.mock() as mock:
        mock.post("http://localhost:9006/invoke").mock(
            return_value=httpx.Response(
                422,
                json={"detail": [{"loc": ["body", "model"], "msg": "Field required", "type": "missing"}]},
            )
        )
        with pytest.raises(ConnectorNeedsInputError) as exc_info:
            await connector.send_message(ctx_422, AgentTurnRequest(session_id="s1", message="hi"))

        patch = exc_info.value.form_schema.get("suggested_patch") or {}
        assert "model" in patch.get("missing_fields", [])
        assert "model" in patch.get("body_json", {})
