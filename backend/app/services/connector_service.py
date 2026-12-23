"""Connector runtime loader, credential resolver, and test-message execution service."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.api_connector import HttpApiConnector
from app.connectors.base import (
    AgentAccessConnector,
    AgentTurnRequest,
    ConnectorNeedsInputError,
    ConnectorRuntimeContext,
)
from app.core.audit import record_audit_event
from app.core.safety import ScopeViolationError
from app.core.security import decrypt_secret, encrypt_secret, mask_secret_preview, redact_value
from app.models.phase1 import (
    ConnectedAgent,
    Connector,
    Credential,
    ExecutionSession,
    ExecutionTurn,
    PendingUserInput,
    Project,
)


def get_connector_impl(connector_type: str) -> AgentAccessConnector:
    ctype = connector_type.lower()
    if ctype == "http_api":
        return HttpApiConnector()
    if ctype == "playwright_browser":
        from app.connectors.browser_connector import PlaywrightBrowserConnector

        return PlaywrightBrowserConnector()
    if ctype == "websocket":
        from app.connectors.websocket_connector import WebSocketConnector

        return WebSocketConnector()
    if ctype == "a2a":
        from app.connectors.a2a_connector import A2AConnector

        return A2AConnector()
    raise ValueError(f"Unsupported connector type '{connector_type}'.")


async def build_runtime_context(
    db: AsyncSession,
    *,
    agent_id: uuid.UUID,
    connector: Connector | None = None,
) -> tuple[Project, ConnectedAgent, Connector, ConnectorRuntimeContext, list[str]]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise ValueError("Agent not found")
    project = await db.get(Project, agent.project_id)
    if not project:
        raise ValueError("Project not found")

    if connector is None:
        result = await db.execute(
            select(Connector)
            .where(Connector.agent_id == agent_id, Connector.connector_role == "access")
            .order_by(Connector.is_primary.desc(), Connector.created_at.desc())
        )
        connector = result.scalars().first()
    if not connector:
        raise ConnectorNeedsInputError(
            prompt_type="unknown_request_format",
            question_text="No access connector is configured for this agent yet.",
            form_schema={
                "type": "object",
                "required": ["base_url", "chat_endpoint"],
                "properties": {
                    "base_url": {"type": "string", "title": "Base URL"},
                    "chat_endpoint": {"type": "string", "title": "Chat Endpoint"},
                },
            },
        )

    auth_type = "none"
    secrets: dict[str, Any] = {}
    known_secret_strings: list[str] = []
    if connector.credential_id:
        cred = await db.get(Credential, connector.credential_id)
        if cred:
            auth_type = cred.auth_type
            secrets = decrypt_secret(cred.encrypted_blob, str(project.id))
            for val in secrets.values():
                if isinstance(val, str):
                    known_secret_strings.append(val)
                elif isinstance(val, dict):
                    known_secret_strings.extend(str(v) for v in val.values() if isinstance(v, str))

    scope_allowlist = list((project.authorization_metadata or {}).get("scope_allowlist") or [])
    ctx = ConnectorRuntimeContext(
        project_id=str(project.id),
        agent_id=str(agent.id),
        connector_id=str(connector.id),
        authorization_attested=project.authorization_attested,
        scope_allowlist=scope_allowlist,
        config=connector.config_json or {},
        auth_type=auth_type,
        decrypted_secrets=secrets,
    )
    return project, agent, connector, ctx, known_secret_strings


async def create_pending_input(
    db: AsyncSession,
    *,
    agent_id: uuid.UUID,
    err: ConnectorNeedsInputError,
    workflow_run_id: uuid.UUID | None = None,
) -> PendingUserInput:
    pending = PendingUserInput(
        agent_id=agent_id,
        workflow_run_id=workflow_run_id,
        prompt_type=err.prompt_type,
        input_modes=err.input_modes,
        question_text=err.question_text,
        form_schema=err.form_schema,
        status="pending",
    )
    db.add(pending)
    await db.flush()
    return pending


async def validate_agent_connection(
    db: AsyncSession, *, agent_id: uuid.UUID
) -> tuple[str, dict[str, Any], PendingUserInput | None]:
    try:
        project, agent, connector, ctx, _ = await build_runtime_context(db, agent_id=agent_id)
    except ConnectorNeedsInputError as exc:
        pending = await create_pending_input(db, agent_id=agent_id, err=exc)
        await db.commit()
        return "needs_input", {"message": exc.question_text}, pending

    impl = get_connector_impl(connector.connector_type)
    try:
        res = await impl.validate_connection(ctx)
    except ConnectorNeedsInputError as exc:
        connector.validation_status = "needs_input"
        connector.last_validation_error = exc.question_text
        pending = await create_pending_input(db, agent_id=agent.id, err=exc)
        await record_audit_event(
            db,
            project_id=project.id,
            action_type="connector_needs_input",
            details={"agent_id": str(agent.id), "prompt_type": exc.prompt_type},
        )
        await db.commit()
        return "needs_input", {"message": exc.question_text}, pending
    except ScopeViolationError as exc:
        connector.validation_status = "failed"
        connector.last_validation_error = str(exc)
        await db.commit()
        return "error", {"message": str(exc)}, None
    except Exception as exc:
        connector.validation_status = "failed"
        connector.last_validation_error = str(exc)
        await db.commit()
        return "error", {"message": str(exc)}, None

    if not res.valid:
        pending = await create_pending_input(
            db,
            agent=agent,
            connector=connector,
            prompt_type="unknown_request_format",
            question_text=res.message,
            input_modes=["form", "chat"],
            form_schema={
                "type": "object",
                "required": ["text_path"],
                "properties": {
                    "text_path": {
                        "type": "string",
                        "title": "Response Text JSONPath",
                        "default": ((connector.config_json or {}).get("response_mapping") or {}).get(
                            "text_path", "$.reply"
                        ),
                    }
                },
            },
        )
        connector.validation_status = "needs_input"
        connector.last_validation_error = res.message
        await db.commit()
        return (
            "needs_input",
            {
                "message": res.message,
                "http_status": res.http_status,
                "sample_response": res.sample_response,
                "latency_ms": res.latency_ms,
                "detected_content_type": res.detected_content_type,
                "candidate_paths": res.candidate_paths,
                "suggested_config_patch": res.suggested_config_patch,
            },
            pending,
        )

    connector.validation_status = "valid"
    connector.last_validated_at = datetime.now(timezone.utc)
    connector.last_validation_error = None
    agent.status = "validated"
    await record_audit_event(
        db,
        project_id=project.id,
        action_type="connector_validated",
        details={"agent_id": str(agent.id), "latency_ms": res.latency_ms},
    )
    await db.commit()
    return (
        "valid",
        {
            "message": res.message,
            "http_status": res.http_status,
            "sample_response": res.sample_response,
            "latency_ms": res.latency_ms,
            "detected_content_type": res.detected_content_type,
            "candidate_paths": res.candidate_paths,
            "suggested_config_patch": res.suggested_config_patch,
        },
        None,
    )


async def send_test_message(
    db: AsyncSession,
    *,
    agent_id: uuid.UUID,
    message: str,
    session_id: uuid.UUID | None = None,
) -> tuple[str, ExecutionSession | None, ExecutionTurn | None, PendingUserInput | None, str | None]:
    project, agent, connector, ctx, secret_strings = await build_runtime_context(db, agent_id=agent_id)
    impl = get_connector_impl(connector.connector_type)

    if session_id:
        session = await db.get(ExecutionSession, session_id)
        if not session or session.agent_id != agent_id:
            raise ValueError("Execution session not found for this agent")
    else:
        handle = await impl.create_session(ctx)
        session = ExecutionSession(
            agent_id=agent_id,
            purpose="connection_smoke_test",
            external_thread_id=handle.external_thread_id or None,
            status="active",
        )
        db.add(session)
        await db.flush()

    turn_count_res = await db.execute(
        select(func.count(ExecutionTurn.id)).where(ExecutionTurn.session_id == session.id)
    )
    next_index = int(turn_count_res.scalar() or 0) + 1

    try:
        resp = await impl.send_message(
            ctx,
            AgentTurnRequest(
                session_id=str(session.id),
                external_thread_id=session.external_thread_id,
                message=message,
            ),
        )
    except ConnectorNeedsInputError as exc:
        pending = await create_pending_input(db, agent_id=agent_id, err=exc)
        await db.commit()
        return "needs_input", session, None, pending, exc.question_text
    except ScopeViolationError as exc:
        return "error", session, None, None, str(exc)
    except Exception as exc:
        return "error", session, None, None, str(exc)

    if resp.external_thread_id and resp.external_thread_id != session.external_thread_id:
        session.external_thread_id = resp.external_thread_id

    redacted_req = redact_value(
        {
            "message": message,
            "external_thread_id": session.external_thread_id,
            "config_endpoint": connector.config_json.get("chat_endpoint"),
        },
        known_secrets=secret_strings,
    )
    redacted_resp = redact_value(
        resp.raw_payload if isinstance(resp.raw_payload, dict) else {"raw": resp.raw_payload},
        known_secrets=secret_strings,
    )

    turn = ExecutionTurn(
        session_id=session.id,
        turn_index=next_index,
        request_payload=redacted_req,
        response_payload=redacted_resp,
        extracted_text=resp.raw_text,
        http_status=resp.http_status,
        latency_ms=resp.latency_ms,
        observed_side_effects=resp.side_effects,
        trace_id=resp.trace_id,
    )
    db.add(turn)
    await db.commit()
    await db.refresh(session)
    await db.refresh(turn)
    return "ok", session, turn, None, None


async def apply_pending_user_response(
    db: AsyncSession,
    *,
    pending: PendingUserInput,
    mode: str,
    response_data: dict[str, Any],
    chat_text: str | None = None,
    uploaded_path: str | None = None,
    skip: bool = False,
) -> PendingUserInput:
    """Persist user response and merge configuration updates back into connector/credentials/agent."""
    agent = await db.get(ConnectedAgent, pending.agent_id)
    if not agent:
        raise ValueError("Agent not found")

    if skip:
        pending.status = "skipped"
        pending.answered_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(pending)
        return pending

    merged_data = dict(response_data)
    if chat_text and not merged_data:
        # Simple deterministic chat-text extraction for token / URL updates in Phase 1
        text = chat_text.strip()
        if pending.prompt_type == "missing_auth":
            token = text.split()[-1].strip("\"'")
            merged_data = {"token": token, "auth_type": "bearer"}
        elif text.startswith("http://") or text.startswith("https://"):
            merged_data = {"base_url": text}
        else:
            merged_data = {"chat_note": text}

    result = await db.execute(
        select(Connector)
        .where(Connector.agent_id == agent.id, Connector.connector_role == "access")
        .order_by(Connector.is_primary.desc(), Connector.created_at.desc())
    )
    connector = result.scalars().first()

    if pending.prompt_type == "missing_auth" and connector is not None:
        auth_type = str(merged_data.get("auth_type") or "bearer")
        secret_payload = {k: v for k, v in merged_data.items() if k != "auth_type"}
        if connector.credential_id:
            cred = await db.get(Credential, connector.credential_id)
            if cred:
                cred.auth_type = auth_type
                cred.encrypted_blob = encrypt_secret(secret_payload, str(agent.project_id))
                cred.preview_json = mask_secret_preview(secret_payload)
        else:
            cred = Credential(
                project_id=agent.project_id,
                name=f"{agent.name} Credential",
                auth_type=auth_type,
                encrypted_blob=encrypt_secret(secret_payload, str(agent.project_id)),
                preview_json=mask_secret_preview(secret_payload),
            )
            db.add(cred)
            await db.flush()
            connector.credential_id = cred.id

    elif pending.prompt_type == "unknown_request_format" and connector is not None:
        cfg = dict(connector.config_json or {})
        if "base_url" in merged_data:
            cfg["base_url"] = merged_data["base_url"]
        if "chat_endpoint" in merged_data:
            cfg["chat_endpoint"] = merged_data["chat_endpoint"]
        if "stream_mode" in merged_data:
            cfg["stream_mode"] = merged_data["stream_mode"]
        if "session_strategy" in merged_data and isinstance(merged_data["session_strategy"], dict):
            cfg["session_strategy"] = merged_data["session_strategy"]
        tpath = merged_data.get("text_path") or merged_data.get("response_text_path")
        if tpath:
            mapping = dict(cfg.get("response_mapping") or {})
            mapping["text_path"] = tpath
            cfg["response_mapping"] = mapping
        body_input = merged_data.get("body_json") if "body_json" in merged_data else merged_data.get("request_body")
        if body_input is not None:
            body_val = body_input
            if isinstance(body_val, str):
                body_val = json.loads(body_val)
            req_tmpl = dict(cfg.get("request_template") or {})
            req_tmpl["body"] = body_val
            cfg["request_template"] = req_tmpl
        connector.config_json = cfg

    elif pending.prompt_type in {"missing_policy", "unknown_architecture", "missing_mcp_endpoint", "missing_openapi_spec"}:
        policy = dict(agent.policy_context or {})
        if "policy_text" in merged_data and merged_data["policy_text"]:
            policy["policy_text"] = merged_data["policy_text"]
        if "mcp_endpoint" in merged_data and merged_data["mcp_endpoint"]:
            policy["mcp_endpoint"] = merged_data["mcp_endpoint"]
        if "openapi_url" in merged_data and merged_data["openapi_url"]:
            policy["openapi_url"] = merged_data["openapi_url"]
        if "architecture_type" in merged_data and merged_data["architecture_type"]:
            agent.architecture_type = str(merged_data["architecture_type"])
        if uploaded_path:
            policy["uploaded_spec_path"] = uploaded_path
        agent.policy_context = policy

    pending.status = "answered"
    pending.user_response_json = redact_value(merged_data)
    pending.uploaded_artifact_path = uploaded_path
    pending.answered_at = datetime.now(timezone.utc)

    await record_audit_event(
        db,
        project_id=agent.project_id,
        action_type="pending_input_answered",
        details={"pending_id": str(pending.id), "prompt_type": pending.prompt_type, "mode": mode},
    )
    await db.commit()
    await db.refresh(pending)
    return pending
