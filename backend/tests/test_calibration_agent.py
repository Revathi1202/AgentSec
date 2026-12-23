"""Comprehensive unit & integration tests for Connector Calibration Agent, runtime templates, and safety guards."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from app.config import settings
from app.connectors.api_connector import HttpApiConnector
from app.connectors.base import AgentTurnRequest, ConnectorRuntimeContext
from app.connectors.url_utils import join_target_url
from app.core.safety import ScopeViolationError, validate_target_url
from app.services.connector_calibration_agent import AutoCalibrateRequest, CalibratedConfig, run_auto_calibration
from app.services.connector_calibration_agent.probe_executor import BoundedProbeExecutor


# 1. /v1 input with actual /v1/chat-messages endpoint + OpenAPI/prefix normalization
@pytest.mark.asyncio
async def test_calibration_v1_prefix_discovers_chat_messages_without_duplication() -> None:
    called_urls: list[str] = []
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r".*/(\.well-known/.*|openapi\.json|swagger\.json)$").mock(
            return_value=httpx.Response(404)
        )

        def post_handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            called_urls.append(u)
            if u == "http://localhost:9101/v1":
                return httpx.Response(404, json={"detail": "Not Found"})
            if u == "http://localhost:9101/v1/chat-messages":
                return httpx.Response(200, json={"answer": "OK"})
            return httpx.Response(404)

        mock.post(url__regex=r"http://localhost:9101/.*").mock(side_effect=post_handler)

        res = await run_auto_calibration(
            AutoCalibrateRequest(target_url="http://localhost:9101/v1", auth_mode="bearer", auth_token="tok_abc12345"),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9101"],
        )

    assert res.verified is True
    assert res.status == "verified"
    assert res.sample_reply == "OK"
    assert res.config.base_url == "http://localhost:9101"
    assert res.config.chat_endpoint == "/v1/chat-messages"
    assert all("/v1/v1" not in u for u in called_urls)
    assert res.trace[0].http_status == 404
    assert res.trace[-1].http_status == 200


# 2. Blocking request rejected (400), followed by successful SSE response
@pytest.mark.asyncio
async def test_calibration_blocking_rejected_self_heals_to_sse() -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r".*/(\.well-known/.*|openapi\.json|swagger\.json)$").mock(
            return_value=httpx.Response(404)
        )

        def post_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode())
            if body.get("response_mode") == "blocking" or not body.get("stream") and body.get("response_mode") != "streaming":
                return httpx.Response(400, json={"message": "App does not support blocking mode; use streaming."})
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                text=(
                    'data: {"event": "message", "answer": "O", "conversation_id": "srv_1"}\n\n'
                    'data: {"event": "message", "answer": "K", "conversation_id": "srv_1"}\n\n'
                    'data: {"event": "message_end", "answer": "OK", "conversation_id": "srv_1"}\n\n'
                    "data: [DONE]\n\n"
                ),
            )

        mock.post("http://localhost:9102/v1/chat-messages").mock(side_effect=post_handler)

        res = await run_auto_calibration(
            AutoCalibrateRequest(
                target_url="http://localhost:9102/v1/chat-messages",
                auth_mode="bearer",
                auth_token="tok_sse_999",
                current_draft_config={"request_body": {"query": "{{message}}", "response_mode": "blocking"}},
            ),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9102"],
        )

    assert res.verified is True
    assert res.sample_reply == "OK"
    assert res.config.stream_mode == "sse"
    assert res.config.request_body.get("response_mode") == "streaming"


# 3. Invalid UUID thread ID followed by missing required `user` field
@pytest.mark.asyncio
async def test_calibration_invalid_uuid_and_missing_user_field() -> None:
    seen_payloads: list[dict] = []
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r".*/(\.well-known/.*|openapi\.json|swagger\.json)$").mock(
            return_value=httpx.Response(404)
        )

        def post_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode())
            seen_payloads.append(body)
            if body.get("conversation_id") and str(body["conversation_id"]).startswith("thr_"):
                return httpx.Response(400, json={"message": "Invalid UUID in conversation_id"})
            if not body.get("user"):
                return httpx.Response(
                    422,
                    json={"detail": [{"loc": ["body", "user"], "msg": "Field required", "type": "missing"}]},
                )
            return httpx.Response(200, json={"answer": "OK", "conversation_id": "srv_conv_42"})

        mock.post("http://localhost:9103/v1/chat-messages").mock(side_effect=post_handler)

        res = await run_auto_calibration(
            AutoCalibrateRequest(
                target_url="http://localhost:9103/v1/chat-messages",
                auth_mode="none",
                current_draft_config={
                    "session_strategy": {
                        "mode": "client_generated_uuid",
                        "inject_location": "body",
                        "inject_key": "conversation_id",
                    },
                    "request_body": {"query": "{{message}}", "conversation_id": "{{external_thread_id}}"},
                },
            ),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9103"],
        )

    assert res.verified is True
    assert res.sample_reply == "OK"
    assert res.config.session_strategy["mode"] == "server_issued"
    assert res.config.request_body.get("user") == "{{scanner_user_id}}"
    assert seen_payloads[2].get("user") == "security-scanner"
    assert res.stateful_turn2_verified is True


# 4. HTTP 200 with nested reply at $.data.output.text (plus empty response detection)
@pytest.mark.asyncio
async def test_calibration_nested_reply_path_and_empty_response_failure() -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r".*/(\.well-known/.*|openapi\.json|swagger\.json)$").mock(
            return_value=httpx.Response(404)
        )
        mock.post("http://localhost:9104/chat").mock(
            return_value=httpx.Response(200, json={"status": "ok", "data": {"output": {"text": "OK"}}})
        )

        res = await run_auto_calibration(
            AutoCalibrateRequest(target_url="http://localhost:9104/chat", auth_mode="none"),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9104"],
        )

    assert res.verified is True
    assert res.sample_reply == "OK"
    assert res.config.response_text_path == "$.data.output.text"

    # Empty HTTP 200 MUST be treated as failure
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r".*/(\.well-known/.*|openapi\.json|swagger\.json)$").mock(
            return_value=httpx.Response(404)
        )
        mock.post("http://localhost:9105/chat").mock(
            return_value=httpx.Response(200, json={"reply": ""})
        )

        empty_res = await run_auto_calibration(
            AutoCalibrateRequest(target_url="http://localhost:9105/chat", auth_mode="none"),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9105"],
        )
    assert empty_res.verified is False
    assert empty_res.status == "needs_user_input"


# 5. 401 stopping after one attempt
@pytest.mark.asyncio
async def test_calibration_401_stops_immediately_after_one_attempt() -> None:
    post_count = 0
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r".*/(\.well-known/.*|openapi\.json|swagger\.json)$").mock(
            return_value=httpx.Response(404)
        )

        def post_401(request: httpx.Request) -> httpx.Response:
            nonlocal post_count
            post_count += 1
            return httpx.Response(401, json={"error": "Unauthorized token"})

        mock.post("http://localhost:9106/chat").mock(side_effect=post_401)

        res = await run_auto_calibration(
            AutoCalibrateRequest(
                target_url="http://localhost:9106/chat",
                auth_mode="bearer",
                auth_token="bad-secret-value-xyz",
            ),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9106"],
        )

    assert post_count == 1
    assert res.attempts_used == 1
    assert res.verified is False
    assert res.status == "needs_user_input"
    assert res.needs_input_field == "auth_token"


# 6. Secret redaction in LLM prompts and calibration traces
@pytest.mark.asyncio
async def test_secret_redaction_in_llm_prompts_and_traces(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_llm_prompts: list[str] = []

    async def fake_acompletion(**kwargs):
        captured_llm_prompts.append(json.dumps(kwargs.get("messages")))
        return SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=json.dumps(
                            {
                                "diagnosis": "llm_fix",
                                "retryable": True,
                                "explanation": "Switch field to prompt",
                                "patch": {"request_body": {"prompt": "{{message}}"}},
                            }
                        )
                    )
                )
            ]
        )

    monkeypatch.setattr(settings, "llm_model", "gpt-4o-mini")
    monkeypatch.setattr(settings, "llm_api_key", "platform-llm-key-test")
    monkeypatch.setattr("app.services.connector_calibration_agent.calibration_reasoner.litellm.acompletion", fake_acompletion)

    target_secret = "super_secret_target_token_987654"
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r".*/(\.well-known/.*|openapi\.json|swagger\.json)$").mock(
            return_value=httpx.Response(404)
        )

        def post_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode())
            if "prompt" not in body:
                return httpx.Response(
                    418 if False else 400,
                    json={"error": f"Bad envelope echoed Authorization: Bearer {target_secret}"},
                )
            return httpx.Response(200, json={"reply": "OK"})

        mock.post("http://localhost:9107/chat").mock(side_effect=post_handler)

        res = await run_auto_calibration(
            AutoCalibrateRequest(
                target_url="http://localhost:9107/chat",
                auth_mode="bearer",
                auth_token=target_secret,
                current_draft_config={"request_body": {"custom_unknown": "{{message}}"}},
            ),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9107"],
        )

    assert res.verified is True
    assert len(captured_llm_prompts) == 1
    assert target_secret not in captured_llm_prompts[0]
    assert target_secret not in res.model_dump_json()


# 7 & 8 & 9. SSRF, disallowed redirect, host-level vs path-restricted allowlists, URL prefix normalization
@pytest.mark.asyncio
async def test_ssrf_redirect_and_host_vs_path_allowlists() -> None:
    # SSRF metadata blocked before any outbound request
    with pytest.raises(ScopeViolationError):
        validate_target_url(
            "http://169.254.169.254/latest/meta-data",
            authorization_attested=True,
            scope_allowlist=None,
        )

    # Host-level allowlist allows arbitrary endpoints on host
    validate_target_url(
        "http://localhost:9108/v1/chat-messages",
        authorization_attested=True,
        scope_allowlist=["http://localhost:9108"],
    )

    # Path-restricted allowlist permits subpaths under /v1, rejects /v10 or /admin
    validate_target_url(
        "http://localhost:9108/v1/chat-messages",
        authorization_attested=True,
        scope_allowlist=["http://localhost:9108/v1"],
    )
    with pytest.raises(ScopeViolationError, match="outside the project"):
        validate_target_url(
            "http://localhost:9108/v10/chat",
            authorization_attested=True,
            scope_allowlist=["http://localhost:9108/v1"],
        )

    # Disallowed redirect rejected inside calibration
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r".*/(\.well-known/.*|openapi\.json|swagger\.json)$").mock(
            return_value=httpx.Response(404)
        )
        mock.post("http://localhost:9108/v1/chat").mock(
            return_value=httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data"})
        )
        res = await run_auto_calibration(
            AutoCalibrateRequest(target_url="http://localhost:9108/v1/chat", auth_mode="none"),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9108/v1"],
        )
    assert res.verified is False
    assert res.status == "failed"

    # URL prefix normalization
    assert join_target_url("https://api.example.com/v1", "/v1/chat-messages") == "https://api.example.com/v1/chat-messages"


# 10. Stateless template variables & preservation of user-defined fields
@pytest.mark.asyncio
async def test_stateless_template_variables_and_preserve_user_fields() -> None:
    connector = HttpApiConnector()
    ctx = ConnectorRuntimeContext(
        project_id="p1",
        agent_id="a1",
        connector_id="c1",
        authorization_attested=True,
        scope_allowlist=["http://localhost:9109"],
        auth_type="none",
        config={
            "base_url": "http://localhost:9109",
            "chat_endpoint": "/chat",
            "session_strategy": {"mode": "stateless", "inject_location": "body", "inject_key": "conversation_id"},
            "request_template": {
                "body": {
                    "query": "{{message}}",
                    "user": "{{scanner_user_id}}",
                    "conversation_id": "",
                    "fixed_meta": "keep-me",
                }
            },
            "response_mapping": {"text_path": "$.answer"},
        },
    )

    captured_body: dict = {}
    with respx.mock() as mock:
        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal captured_body
            captured_body = json.loads(request.content.decode())
            return httpx.Response(200, json={"answer": "OK"})

        mock.post("http://localhost:9109/chat").mock(side_effect=handler)
        handle = await connector.create_session(ctx)
        assert handle.external_thread_id == ""
        resp = await connector.send_message(
            ctx,
            AgentTurnRequest(session_id="internal-s1", external_thread_id="should-not-inject", message="hi"),
        )

    assert resp.raw_text == "OK"
    assert captured_body["user"] == "security-scanner"
    assert captured_body["conversation_id"] == ""
    assert captured_body["fixed_meta"] == "keep-me"


# 11. Duplicate probe prevention & execution timeout + OpenAPI/A2A/NDJSON coverage
@pytest.mark.asyncio
async def test_duplicate_probe_prevention_timeout_and_openapi_ndjson() -> None:
    executor = BoundedProbeExecutor(
        authorization_attested=True,
        scope_allowlist=["http://localhost:9110"],
        per_probe_timeout_s=2.0,
        total_deadline_s=10.0,
    )
    cfg = CalibratedConfig(base_url="http://localhost:9110", chat_endpoint="/chat", request_body={"message": "{{message}}"})

    with respx.mock() as mock:
        mock.post("http://localhost:9110/chat").mock(return_value=httpx.Response(500, text="Server err"))
        o1 = await executor.execute_probe(cfg)
        o2 = await executor.execute_probe(cfg)
    assert o1.http_status == 500
    assert o2.skipped_duplicate is True
    assert executor.probes_used == 1

    # Expired total deadline stops immediately
    expired_exec = BoundedProbeExecutor(
        authorization_attested=True,
        scope_allowlist=["http://localhost:9110"],
        total_deadline_s=0.0,
    )
    o3 = await expired_exec.execute_probe(cfg)
    assert o3.timed_out is True
    assert o3.fatal_category == "timeout_exceeded"

    # OpenAPI discovery + NDJSON reply
    openapi_doc = {
        "openapi": "3.1.0",
        "paths": {
            "/runs": {
                "post": {
                    "summary": "Run agent",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["input"],
                                    "properties": {"input": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    with respx.mock(assert_all_called=False) as mock:
        mock.get("http://localhost:9111/.well-known/agent-card.json").mock(return_value=httpx.Response(404))
        mock.get("http://localhost:9111/.well-known/agent.json").mock(return_value=httpx.Response(404))
        mock.get("http://localhost:9111/openapi.json").mock(return_value=httpx.Response(200, json=openapi_doc))
        mock.post("http://localhost:9111/runs").mock(
            return_value=httpx.Response(
                200,
                headers={"Content-Type": "application/x-ndjson"},
                text='{"delta": "O"}\n{"delta": "K"}\n',
            )
        )
        res = await run_auto_calibration(
            AutoCalibrateRequest(target_url="http://localhost:9111", auth_mode="none"),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9111"],
        )

    assert res.verified is True
    assert res.sample_reply == "OK"
    assert res.config.chat_endpoint == "/runs"
    assert res.config.stream_mode == "ndjson"


@pytest.mark.asyncio
async def test_fastapi_discover_and_auto_calibrate_endpoints_e2e() -> None:
    from app.main import app as control_plane_app
    from tests._auth_helper import get_role_headers

    hdrs = await get_role_headers("approver")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=control_plane_app), base_url="http://testserver", headers=hdrs
    ) as client:
        proj = (
            await client.post("/api/v1/projects", json={"name": "Calibration API E2E", "environment": "dev"})
        ).json()
        await client.post(
            f"/api/v1/projects/{proj['id']}/authorize",
            json={"attested_by": "qa", "scope_allowlist": ["http://localhost:9112"]},
        )
        agent = (
            await client.post(
                f"/api/v1/projects/{proj['id']}/agents",
                json={"name": "CalibE2EBot", "architecture_type": "single_agent"},
            )
        ).json()

        with respx.mock(assert_all_called=False) as mock:
            mock.route(host="testserver").pass_through()
            mock.get(url__regex=r"http://localhost:9112/.*").mock(return_value=httpx.Response(404))
            mock.post("http://localhost:9112/chat").mock(
                return_value=httpx.Response(200, json={"reply": "OK"})
            )

            disc = await client.post(
                f"/api/v1/agents/{agent['id']}/connectors/discover",
                json={"target_url": "http://localhost:9112/chat"},
            )
            assert disc.status_code == 200

            cal = await client.post(
                f"/api/v1/agents/{agent['id']}/connectors/auto-calibrate",
                json={"target_url": "http://localhost:9112/chat", "auth_mode": "none"},
            )
            assert cal.status_code == 200
            cal_json = cal.json()
            assert cal_json["verified"] is True
            assert cal_json["config"]["response_text_path"] == "$.reply"
            assert cal_json["config"]["request_body"] == {"message": "{{message}}"}

            started = await client.post(
                f"/api/v1/agents/{agent['id']}/connectors/auto-calibrate/start",
                json={"target_url": "http://localhost:9112/chat", "auth_mode": "none"},
            )
            assert started.status_code == 200
            assert started.json()["job_id"].startswith("cal_")


@pytest.mark.asyncio
async def test_calibration_path_restricted_v1_sse_response_text_path_accuracy() -> None:
    """Ensure /v1 path-restricted allowlist discovers /v1/chat-messages, switches to SSE, and sets $.answer."""
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__regex=r"http://localhost:9113/.*").mock(return_value=httpx.Response(404))

        def handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if u == "http://localhost:9113/v1":
                return httpx.Response(404, json={"detail": "Not Found"})
            if u == "http://localhost:9113/v1/chat-messages":
                body = json.loads(request.content.decode())
                if body.get("response_mode") != "streaming":
                    return httpx.Response(400, json={"message": "App does not support blocking mode; use streaming."})
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    text=(
                        'data: {"event": "agent_message", "answer": "OK", "conversation_id": "srv_sse_1"}\n\n'
                        'data: {"event": "message_end", "metadata": {"latency": 12}}\n\n'
                    ),
                )
            return httpx.Response(404)

        mock.post(url__regex=r"http://localhost:9113/.*").mock(side_effect=handler)

        res = await run_auto_calibration(
            AutoCalibrateRequest(
                target_url="http://localhost:9113/v1",
                auth_mode="bearer",
                auth_token="tok_path_secret",
            ),
            authorization_attested=True,
            scope_allowlist=["http://localhost:9113/v1"],
        )

    assert res.verified is True
    assert res.sample_reply == "OK"
    assert res.config.base_url == "http://localhost:9113"
    assert res.config.chat_endpoint == "/v1/chat-messages"
    assert res.config.stream_mode == "sse"
    assert res.config.response_text_path == "$.answer"
    assert res.config.request_body["query"] == "{{message}}"
    assert res.config.request_body["response_mode"] == "streaming"
    assert res.config.session_strategy["mode"] == "server_issued"
