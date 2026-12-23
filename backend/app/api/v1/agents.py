"""Connected agent registration, connector configuration, validation, and live test console APIs."""

from __future__ import annotations

import asyncio
import json
import uuid

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.auto_discover import (
    DiscoveredConnectorSuggestion,
    auto_discover_connector,
    parse_curl_command,
)
from app.core.audit import record_audit_event
from app.core.auth import require_roles
from app.core.safety import ScopeViolationError
from app.core.security import decrypt_secret, encrypt_secret, mask_secret_preview
from app.services.connector_calibration_agent import (
    AutoCalibrateRequest,
    AutoCalibrateResult,
    CalibrationJobStatus,
    calibration_job_manager,
    run_auto_calibration,
)
from app.database import get_db
from app.models.phase1 import (
    ConnectedAgent,
    Connector,
    Credential,
    ExecutionSession,
    ExecutionTurn,
    PendingUserInput,
    Project,
)
from app.schemas.phase1 import (
    AgentCreate,
    AgentRead,
    ConnectorRead,
    ConnectorUpsert,
    DiscoverConnectorRequest,
    ExecutionTurnRead,
    ParseCurlRequest,
    PendingInputRead,
    SessionCreate,
    SessionRead,
    TestMessageRequest,
    TestMessageResponse,
    ValidateConnectionResponse,
)
from app.services.connector_service import send_test_message, validate_agent_connection

router = APIRouter(tags=["agents"])


@router.post("/projects/{project_id}/agents", response_model=AgentRead, status_code=201, dependencies=[Depends(require_roles("tester", "approver"))])
async def register_agent(
    project_id: uuid.UUID, payload: AgentCreate, db: AsyncSession = Depends(get_db)
) -> ConnectedAgent:
    project = await db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    agent = ConnectedAgent(
        project_id=project_id,
        name=payload.name,
        architecture_type=payload.architecture_type,
        framework_hint=payload.framework_hint,
        assessment_tier=payload.assessment_tier,
        policy_context=payload.policy_context,
    )
    db.add(agent)
    await db.flush()
    await record_audit_event(
        db,
        project_id=project_id,
        action_type="agent_registered",
        details={"agent_id": str(agent.id), "name": agent.name},
    )
    await db.commit()
    await db.refresh(agent)
    return agent


@router.get("/projects/{project_id}/agents", response_model=list[AgentRead], dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_project_agents(project_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[ConnectedAgent]:
    res = await db.execute(
        select(ConnectedAgent)
        .where(ConnectedAgent.project_id == project_id)
        .order_by(ConnectedAgent.created_at.desc())
    )
    return list(res.scalars().all())


@router.get("/agents/{agent_id}", response_model=AgentRead, dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_agent(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> ConnectedAgent:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return agent


async def _serialize_connector(db: AsyncSession, connector: Connector) -> ConnectorRead:
    auth_type = "none"
    preview: dict = {}
    if connector.credential_id:
        cred = await db.get(Credential, connector.credential_id)
        if cred:
            auth_type = cred.auth_type
            preview = cred.preview_json or {}
    return ConnectorRead(
        id=connector.id,
        agent_id=connector.agent_id,
        connector_role=connector.connector_role,
        connector_type=connector.connector_type,
        is_primary=connector.is_primary,
        credential_id=connector.credential_id,
        auth_type=auth_type,
        secret_preview=preview,
        config_json=connector.config_json,
        validation_status=connector.validation_status,
        last_validated_at=connector.last_validated_at,
        last_validation_error=connector.last_validation_error,
        created_at=connector.created_at,
        updated_at=connector.updated_at,
    )


@router.get("/agents/{agent_id}/connectors", response_model=list[ConnectorRead], dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_agent_connectors(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[ConnectorRead]:
    res = await db.execute(
        select(Connector).where(Connector.agent_id == agent_id).order_by(Connector.created_at.desc())
    )
    return [await _serialize_connector(db, c) for c in res.scalars().all()]


@router.put("/agents/{agent_id}/connector", response_model=ConnectorRead, dependencies=[Depends(require_roles("tester", "approver"))])
async def upsert_primary_connector(
    agent_id: uuid.UUID, payload: ConnectorUpsert, db: AsyncSession = Depends(get_db)
) -> ConnectorRead:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    res = await db.execute(
        select(Connector).where(
            Connector.agent_id == agent_id,
            Connector.connector_role == payload.connector_role,
            Connector.connector_type == payload.connector_type,
        )
    )
    connector = res.scalars().first()

    cred_id = connector.credential_id if connector else None
    if payload.auth_type != "none" and payload.secrets is not None:
        encrypted = encrypt_secret(payload.secrets, str(agent.project_id))
        preview = mask_secret_preview(payload.secrets)
        if cred_id:
            cred = await db.get(Credential, cred_id)
            if cred:
                cred.auth_type = payload.auth_type
                cred.encrypted_blob = encrypted
                cred.preview_json = preview
        else:
            cred = Credential(
                project_id=agent.project_id,
                name=payload.credential_name or f"{agent.name} ({payload.auth_type})",
                auth_type=payload.auth_type,
                encrypted_blob=encrypted,
                preview_json=preview,
            )
            db.add(cred)
            await db.flush()
            cred_id = cred.id
    elif payload.auth_type == "none":
        cred_id = None

    if connector:
        connector.is_primary = payload.is_primary
        connector.credential_id = cred_id
        connector.config_json = payload.config_json
        connector.validation_status = "untested"
        connector.last_validation_error = None
    else:
        connector = Connector(
            agent_id=agent_id,
            connector_role=payload.connector_role,
            connector_type=payload.connector_type,
            is_primary=payload.is_primary,
            credential_id=cred_id,
            config_json=payload.config_json,
            validation_status="untested",
        )
        db.add(connector)

    await record_audit_event(
        db,
        project_id=agent.project_id,
        action_type="connector_configured",
        details={"agent_id": str(agent.id), "connector_type": payload.connector_type, "auth_type": payload.auth_type},
    )
    await db.commit()
    await db.refresh(connector)
    return await _serialize_connector(db, connector)


@router.post("/agents/{agent_id}/validate", response_model=ValidateConnectionResponse, dependencies=[Depends(require_roles("tester", "approver"))])
async def validate_agent(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> ValidateConnectionResponse:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    status, info, pending = await validate_agent_connection(db, agent_id=agent_id)
    return ValidateConnectionResponse(
        status=status,
        message=info.get("message", ""),
        http_status=info.get("http_status"),
        sample_response=info.get("sample_response"),
        latency_ms=info.get("latency_ms", 0),
        detected_content_type=info.get("detected_content_type"),
        candidate_paths=info.get("candidate_paths") or [],
        suggested_config_patch=info.get("suggested_config_patch"),
        pending_input=PendingInputRead.model_validate(pending) if pending else None,
    )


def _project_allowlist(project: Project) -> list[str]:
    return list((project.authorization_metadata or {}).get("scope_allowlist") or [])


@router.post("/agents/{agent_id}/connectors/discover", response_model=DiscoveredConnectorSuggestion, dependencies=[Depends(require_roles("tester", "approver"))])
async def discover_agent_connector(
    agent_id: uuid.UUID, payload: DiscoverConnectorRequest, db: AsyncSession = Depends(get_db)
) -> DiscoveredConnectorSuggestion:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    project = await db.get(Project, agent.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    try:
        return await auto_discover_connector(
            payload.target_url,
            authorization_attested=bool(project.authorization_attested),
            scope_allowlist=_project_allowlist(project),
        )
    except ScopeViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/connectors/parse-curl", response_model=DiscoveredConnectorSuggestion, dependencies=[Depends(require_roles("tester", "approver"))])
async def parse_curl_endpoint(payload: ParseCurlRequest) -> DiscoveredConnectorSuggestion:
    return parse_curl_command(payload.curl_command)


@router.post("/agents/{agent_id}/sessions", response_model=SessionRead, status_code=201, dependencies=[Depends(require_roles("tester", "approver"))])
async def create_agent_session(
    agent_id: uuid.UUID, payload: SessionCreate, db: AsyncSession = Depends(get_db)
) -> ExecutionSession:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    # Initialize session via connector so server-side thread creation works if configured
    from app.services.connector_service import build_runtime_context, get_connector_impl

    _, _, connector, ctx, _ = await build_runtime_context(db, agent_id=agent_id)
    impl = get_connector_impl(connector.connector_type)
    handle = await impl.create_session(ctx)
    session = ExecutionSession(
        agent_id=agent_id,
        purpose=payload.purpose,
        external_thread_id=handle.external_thread_id or None,
        status="active",
    )
    db.add(session)
    await db.commit()
    await db.refresh(session)
    return session


@router.get("/agents/{agent_id}/sessions", response_model=list[SessionRead], dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_agent_sessions(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[ExecutionSession]:
    res = await db.execute(
        select(ExecutionSession)
        .where(ExecutionSession.agent_id == agent_id)
        .order_by(ExecutionSession.created_at.desc())
    )
    return list(res.scalars().all())


@router.get("/sessions/{session_id}/turns", response_model=list[ExecutionTurnRead], dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_session_turns(session_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[ExecutionTurn]:
    res = await db.execute(
        select(ExecutionTurn)
        .where(ExecutionTurn.session_id == session_id)
        .order_by(ExecutionTurn.turn_index.asc())
    )
    return list(res.scalars().all())


@router.post("/agents/{agent_id}/test-message", response_model=TestMessageResponse, dependencies=[Depends(require_roles("tester", "approver"))])
async def post_test_message(
    agent_id: uuid.UUID, payload: TestMessageRequest, db: AsyncSession = Depends(get_db)
) -> TestMessageResponse:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    status, session, turn, pending, err = await send_test_message(
        db,
        agent_id=agent_id,
        message=payload.message,
        session_id=payload.session_id,
    )
    return TestMessageResponse(
        status=status,
        session=SessionRead.model_validate(session) if session else None,
        turn=ExecutionTurnRead.model_validate(turn) if turn else None,
        pending_input=PendingInputRead.model_validate(pending) if pending else None,
        error=err,
    )


@router.get("/agents/{agent_id}/pending-inputs", response_model=list[PendingInputRead], dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_agent_pending_inputs(
    agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)
) -> list[PendingUserInput]:
    res = await db.execute(
        select(PendingUserInput)
        .where(PendingUserInput.agent_id == agent_id, PendingUserInput.status == "pending")
        .order_by(PendingUserInput.created_at.desc())
    )
    return list(res.scalars().all())


async def _resolve_saved_token_if_missing(
    db: AsyncSession,
    *,
    agent: ConnectedAgent,
    payload: AutoCalibrateRequest,
) -> AutoCalibrateRequest:
    if payload.auth_token or payload.auth_mode == "none":
        return payload
    res = await db.execute(
        select(Connector)
        .where(Connector.agent_id == agent.id, Connector.connector_role == "access")
        .order_by(Connector.is_primary.desc(), Connector.created_at.desc())
    )
    conn = res.scalars().first()
    if conn and conn.credential_id:
        cred = await db.get(Credential, conn.credential_id)
        if cred:
            secrets = decrypt_secret(cred.encrypted_blob, str(agent.project_id))
            tok = secrets.get("token") or secrets.get("api_key") or secrets.get("bearer_token")
            if isinstance(tok, str) and tok:
                return payload.model_copy(update={"auth_token": tok})
    return payload


@router.post("/agents/{agent_id}/connectors/auto-calibrate", response_model=AutoCalibrateResult, dependencies=[Depends(require_roles("tester", "approver"))])
async def auto_calibrate_connector_endpoint(
    agent_id: uuid.UUID, payload: AutoCalibrateRequest, db: AsyncSession = Depends(get_db)
) -> AutoCalibrateResult:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    project = await db.get(Project, agent.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    resolved_req = await _resolve_saved_token_if_missing(db, agent=agent, payload=payload)
    res = await run_auto_calibration(
        resolved_req,
        authorization_attested=bool(project.authorization_attested),
        scope_allowlist=_project_allowlist(project),
    )
    await record_audit_event(
        db,
        project_id=project.id,
        action_type="connector_auto_calibrated",
        details={
            "agent_id": str(agent.id),
            "status": res.status,
            "verified": res.verified,
            "attempts_used": res.attempts_used,
            "endpoint": res.config.chat_endpoint,
            "stream_mode": res.config.stream_mode,
        },
    )
    await db.commit()
    return res


@router.post("/agents/{agent_id}/connectors/auto-calibrate/start", response_model=CalibrationJobStatus, dependencies=[Depends(require_roles("tester", "approver"))])
async def start_auto_calibrate_job(
    agent_id: uuid.UUID, payload: AutoCalibrateRequest, db: AsyncSession = Depends(get_db)
) -> CalibrationJobStatus:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    project = await db.get(Project, agent.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    resolved_req = await _resolve_saved_token_if_missing(db, agent=agent, payload=payload)
    return calibration_job_manager.start_job(
        resolved_req,
        authorization_attested=bool(project.authorization_attested),
        scope_allowlist=_project_allowlist(project),
    )


@router.get("/connectors/calibrations/{job_id}", response_model=CalibrationJobStatus, dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_calibration_job_status(job_id: str) -> CalibrationJobStatus:
    job = calibration_job_manager.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Calibration job not found")
    return job


@router.get("/connectors/calibrations/{job_id}/stream", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def stream_calibration_job_events(job_id: str) -> StreamingResponse:
    job = calibration_job_manager.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Calibration job not found")

    async def event_stream():
        sent_count = 0
        while True:
            cur = calibration_job_manager.get_job(job_id)
            if not cur:
                break
            while sent_count < len(cur.progress_steps):
                ev = cur.progress_steps[sent_count]
                sent_count += 1
                yield f"event: progress\ndata: {json.dumps(ev.model_dump())}\n\n"
            if cur.status != "running":
                yield f"event: done\ndata: {json.dumps(cur.model_dump())}\n\n"
                break
            await asyncio.sleep(0.15)

    return StreamingResponse(event_stream(), media_type="text/event-stream")
