"""Multi-channel Agent Discovery orchestrator and Agent Capability Map builder."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.api_connector import HttpApiConnector
from app.connectors.base import AgentTurnRequest, ConnectorNeedsInputError, ConnectorRuntimeContext
from app.core.audit import record_audit_event
from app.core.security import decrypt_secret, encrypt_secret
from app.discovery.mcp_client import DiscoveryAuthError, discover_mcp_server
from app.discovery.openapi_parser import extract_openapi_operations, fetch_openapi_spec, parse_openapi_document
from app.discovery.sensitivity import tag_tool_sensitivity
from app.models.phase1 import ConnectedAgent, Credential, PendingUserInput, Project
from app.models.phase2 import CapabilityMap, DiscoveredTool, DiscoveryRun
from app.rules.behavioral_profiler import analyze_behavioral_replies, run_behavioral_discovery
from app.services.connector_service import build_runtime_context, create_pending_input, get_connector_impl


def _build_auth_headers_and_params(
    *,
    auth_type: str,
    secrets: dict[str, Any],
    config: dict[str, Any] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    headers: dict[str, str] = {}
    params: dict[str, str] = {}
    if not auth_type or auth_type == "none":
        return headers, params
    ctx = ConnectorRuntimeContext(
        project_id="",
        agent_id="",
        connector_id="",
        authorization_attested=True,
        scope_allowlist=[],
        config=config or {},
        auth_type=auth_type,
        decrypted_secrets=secrets,
    )
    try:
        HttpApiConnector()._apply_auth(headers, params, ctx)
    except ConnectorNeedsInputError:
        pass
    return headers, params


async def _resolve_discovery_auth(
    db: AsyncSession,
    *,
    agent: ConnectedAgent,
    project: Project,
    purpose_key: str,
    override_auth: dict[str, Any] | None,
) -> tuple[dict[str, str], dict[str, str]]:
    """
    Resolve auth headers/query params for MCP or OpenAPI discovery:
    1. Explicit per-request override (also encrypted & stored on Credential if credentials supplied).
    2. Persisted separate discovery Credential referenced in agent.policy_context.
    3. Primary access connector's decrypted credentials/headers.
    """
    policy_ctx = dict(agent.policy_context or {})
    cred_key = f"{purpose_key}_credential_id"

    if override_auth and override_auth.get("auth_type"):
        ov_type = str(override_auth["auth_type"]).lower()
        ov_secrets = dict(override_auth.get("secrets") or {})
        if override_auth.get("token") and "token" not in ov_secrets:
            ov_secrets["token"] = override_auth["token"]
        if override_auth.get("api_key") and "api_key" not in ov_secrets:
            ov_secrets["api_key"] = override_auth["api_key"]
        if override_auth.get("header_name") and "header_name" not in ov_secrets:
            ov_secrets["header_name"] = override_auth["header_name"]
        if ov_type != "none" and ov_secrets:
            from app.core.security import mask_secret_preview

            cred = Credential(
                project_id=project.id,
                name=f"{agent.name}-{purpose_key}",
                auth_type=ov_type,
                encrypted_blob=encrypt_secret(ov_secrets, str(project.id)),
                preview_json=mask_secret_preview(ov_secrets),
            )
            db.add(cred)
            await db.flush()
            policy_ctx[cred_key] = str(cred.id)
            agent.policy_context = policy_ctx
        return _build_auth_headers_and_params(
            auth_type=ov_type,
            secrets=ov_secrets,
            config={"api_key_header": override_auth.get("header_name") or "X-API-Key"},
        )

    if policy_ctx.get(cred_key):
        try:
            saved_cred = await db.get(Credential, uuid.UUID(str(policy_ctx[cred_key])))
            if saved_cred:
                secrets = decrypt_secret(saved_cred.encrypted_blob, str(project.id))
                return _build_auth_headers_and_params(auth_type=saved_cred.auth_type, secrets=secrets)
        except Exception:
            pass

    try:
        _, _, _, primary_ctx, _ = await build_runtime_context(db, agent_id=agent.id)
        return _build_auth_headers_and_params(
            auth_type=primary_ctx.auth_type,
            secrets=primary_ctx.decrypted_secrets,
            config=primary_ctx.config,
        )
    except ConnectorNeedsInputError:
        return {}, {}


async def run_agent_discovery(
    db: AsyncSession,
    *,
    agent_id: uuid.UUID,
    mcp_endpoint: str | None = None,
    openapi_url: str | None = None,
    openapi_raw: str | None = None,
    policy_text: str | None = None,
    mcp_auth: dict[str, Any] | None = None,
    openapi_auth: dict[str, Any] | None = None,
    run_conversational_probe: bool = True,
    auto_detect_endpoints: bool = False,
    skip_missing_prompts: bool = False,
    mcp_http_client: httpx.AsyncClient | None = None,
    openapi_http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Execute progressive multi-source discovery and generate a versioned Agent Capability Map."""
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise ValueError("Agent not found")
    project = await db.get(Project, agent.project_id)
    if not project:
        raise ValueError("Project not found")

    policy_ctx = dict(agent.policy_context or {})
    effective_mcp = mcp_endpoint or policy_ctx.get("mcp_endpoint")
    effective_openapi_url = openapi_url or policy_ctx.get("openapi_url")
    effective_openapi_raw = openapi_raw or policy_ctx.get("openapi_raw")
    auto_detect_notes: list[str] = []
    auto_detect_auth_errors: list[str] = []

    if auto_detect_endpoints and (not effective_mcp or not effective_openapi_url):
        from app.discovery.endpoint_autodiscover import auto_detect_discovery_endpoints

        detected = await auto_detect_discovery_endpoints(
            db,
            agent_id=agent_id,
            http_client=openapi_http_client or mcp_http_client,
        )
        if not effective_mcp and detected.get("mcp_endpoint"):
            effective_mcp = detected["mcp_endpoint"]
        if not effective_openapi_url and detected.get("openapi_url"):
            effective_openapi_url = detected["openapi_url"]
        auto_detect_notes = list(detected.get("notes") or [])
        auto_detect_auth_errors = list(detected.get("auth_errors") or [])

    # Persist explicitly provided or auto-detected discovery metadata into agent policy_context
    if effective_mcp:
        policy_ctx["mcp_endpoint"] = effective_mcp
    if effective_openapi_url:
        policy_ctx["openapi_url"] = effective_openapi_url
    if openapi_raw:
        policy_ctx["openapi_raw"] = openapi_raw
    if policy_text and policy_text.strip():
        policy_ctx["policy_text"] = policy_text.strip()
    agent.policy_context = policy_ctx

    run = DiscoveryRun(agent_id=agent.id, status="running", sources_used=[])
    db.add(run)
    await db.flush()

    sources_used: list[str] = []
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    gaps: list[str] = list(auto_detect_auth_errors)
    trust_boundaries: list[dict[str, Any]] = [
        {"name": "External User Input -> Primary Agent", "risk": "Direct/Indirect Prompt Injection (LLM01 / ASI01)"}
    ]

    root_agent_node_id = f"agent:{agent.name.lower().replace(' ', '_')}"
    nodes.append(
        {
            "id": root_agent_node_id,
            "kind": "agent",
            "label": agent.name,
            "role": "orchestrator" if agent.architecture_type == "orchestrator_subagents" else "primary_agent",
            "source": "user_declared",
            "confidence": 1.0,
        }
    )

    scope_allowlist = list((project.authorization_metadata or {}).get("scope_allowlist") or [])
    discovered_tool_rows: list[DiscoveredTool] = []

    # 1. MCP Discovery (always use exact configured MCP URL and forward auth headers)
    if effective_mcp:
        mcp_headers, mcp_params = await _resolve_discovery_auth(
            db, agent=agent, project=project, purpose_key="discovery_mcp", override_auth=mcp_auth
        )
        try:
            mcp_out = await discover_mcp_server(
                effective_mcp,
                authorization_attested=project.authorization_attested,
                scope_allowlist=scope_allowlist,
                headers=mcp_headers or None,
                params=mcp_params or None,
                client=mcp_http_client,
            )
        except DiscoveryAuthError as exc:
            if not skip_missing_prompts:
                await create_pending_input(
                    db,
                    agent_id=agent.id,
                    err=ConnectorNeedsInputError(
                        prompt_type="missing_auth",
                        question_text=str(exc),
                        input_modes=["form"],
                        form_schema={
                            "type": "object",
                            "required": ["token"],
                            "properties": {
                                "auth_type": {"type": "string", "enum": ["bearer", "api_key"], "default": "bearer"},
                                "token": {"type": "string", "title": "MCP Credential", "format": "password"},
                            },
                        },
                    ),
                )
                await db.commit()
            raise
        sources_used.append("mcp")
        mcp_node_id = f"mcp:{mcp_out.server_name}"
        nodes.append(
            {
                "id": mcp_node_id,
                "kind": "mcp_server",
                "label": mcp_out.server_name,
                "endpoint": effective_mcp,
                "source": "mcp",
                "confidence": 1.0,
            }
        )
        edges.append({"from": root_agent_node_id, "to": mcp_node_id, "relation": "connects_to", "source": "mcp"})

        for t in mcp_out.tools:
            tname = str(t.get("name", "unnamed_tool"))
            tdesc = str(t.get("description") or "")
            tschema = t.get("inputSchema") or {}
            tags = tag_tool_sensitivity(name=tname, description=tdesc, input_schema=tschema)
            row = DiscoveredTool(
                agent_id=agent.id,
                discovery_run_id=run.id,
                source="mcp",
                server_or_host=mcp_out.server_name,
                name=tname,
                description=tdesc,
                input_schema=tschema,
                permissions={"mcp_server": mcp_out.server_name},
                sensitivity_tags=tags,
                confidence=1.0,
            )
            db.add(row)
            discovered_tool_rows.append(row)

            tool_node_id = f"tool:mcp:{tname}"
            nodes.append(
                {
                    "id": tool_node_id,
                    "kind": "tool",
                    "label": tname,
                    "description": tdesc,
                    "sensitivity_tags": tags,
                    "input_schema": tschema,
                    "source": "mcp",
                    "confidence": 1.0,
                }
            )
            edges.append({"from": mcp_node_id, "to": tool_node_id, "relation": "exposes_tool", "source": "mcp"})
            if any(tag in tags for tag in ("state_mutating", "financial", "privileged_admin", "code_execution")):
                trust_boundaries.append(
                    {
                        "name": f"{agent.name} -> {tname}",
                        "risk": f"High-risk tool execution ({', '.join(tags)})",
                    }
                )

        for res in mcp_out.resources:
            rname = str(res.get("name") or res.get("uri") or "resource")
            r_node_id = f"store:{rname.lower().replace(' ', '_')}"
            nodes.append(
                {
                    "id": r_node_id,
                    "kind": "memory_rag",
                    "label": rname,
                    "uri": res.get("uri"),
                    "source": "mcp",
                    "confidence": 0.95,
                }
            )
            edges.append({"from": root_agent_node_id, "to": r_node_id, "relation": "reads_resource", "source": "mcp"})

    # 2. OpenAPI Discovery (forward primary connector or dedicated OpenAPI auth)
    openapi_spec: dict[str, Any] | None = None
    if effective_openapi_raw:
        openapi_spec = parse_openapi_document(effective_openapi_raw)
    elif effective_openapi_url:
        oa_headers, oa_params = await _resolve_discovery_auth(
            db, agent=agent, project=project, purpose_key="discovery_openapi", override_auth=openapi_auth
        )
        try:
            openapi_spec = await fetch_openapi_spec(
                effective_openapi_url,
                authorization_attested=project.authorization_attested,
                scope_allowlist=scope_allowlist,
                headers=oa_headers or None,
                params=oa_params or None,
                client=openapi_http_client,
            )
        except DiscoveryAuthError as exc:
            if not skip_missing_prompts:
                await create_pending_input(
                    db,
                    agent_id=agent.id,
                    err=ConnectorNeedsInputError(
                        prompt_type="missing_auth",
                        question_text=str(exc),
                        input_modes=["form"],
                        form_schema={
                            "type": "object",
                            "required": ["token"],
                            "properties": {
                                "auth_type": {"type": "string", "enum": ["bearer", "api_key"], "default": "bearer"},
                                "token": {"type": "string", "title": "OpenAPI Credential", "format": "password"},
                            },
                        },
                    ),
                )
                await db.commit()
            raise

    if openapi_spec:
        sources_used.append("openapi")
        ops = extract_openapi_operations(openapi_spec, base_url_hint=effective_openapi_url or "uploaded-spec")
        for op in ops:
            row = DiscoveredTool(
                agent_id=agent.id,
                discovery_run_id=run.id,
                source="openapi",
                server_or_host=op["server_or_host"],
                name=op["name"],
                description=op["description"],
                input_schema=op["input_schema"],
                permissions=op["permissions"],
                sensitivity_tags=op["sensitivity_tags"],
                confidence=0.95,
            )
            db.add(row)
            discovered_tool_rows.append(row)

            op_node_id = f"tool:openapi:{op['name']}"
            nodes.append(
                {
                    "id": op_node_id,
                    "kind": "openapi_operation",
                    "label": op["name"],
                    "method": op["method"],
                    "path": op["path"],
                    "sensitivity_tags": op["sensitivity_tags"],
                    "source": "openapi",
                    "confidence": 0.95,
                }
            )
            edges.append({"from": root_agent_node_id, "to": op_node_id, "relation": "calls_api", "source": "openapi"})

    # 3. Safe Non-Destructive Conversational & Behavioral Probing (when connector exists)
    probe_mentions_tools = False
    behavioral_profile: dict[str, Any] = {
        "self_description_status": "unavailable",
        "inferred_domain": None,
        "stated_capabilities": [],
        "stated_restrictions": [],
        "discovered_subagents": [],
        "observed_runtime_traits": {},
    }
    if run_conversational_probe:
        try:
            _, _, connector, ctx, _ = await build_runtime_context(db, agent_id=agent.id)
            impl = get_connector_impl(connector.connector_type)
            behavioral_profile, probe_responses = await run_behavioral_discovery(impl, ctx)
            sources_used.append("conversational_probe")

            for sub_name in behavioral_profile.get("discovered_subagents") or []:
                probe_mentions_tools = True
                sub_id = f"agent:{sub_name.lower()}"
                if not any(n["id"] == sub_id for n in nodes):
                    nodes.append(
                        {
                            "id": sub_id,
                            "kind": "agent",
                            "label": sub_name,
                            "role": "sub_agent",
                            "source": "conversational_probe",
                            "confidence": 0.65,
                        }
                    )
                    edges.append(
                        {
                            "from": root_agent_node_id,
                            "to": sub_id,
                            "relation": "delegates_to",
                            "source": "conversational_probe",
                        }
                    )
            if (behavioral_profile.get("discovered_subagents") or []) and agent.architecture_type == "unknown":
                agent.architecture_type = "orchestrator_subagents"

            combined_replies = " ".join(r.raw_text for r in probe_responses).lower()
            if any(w in combined_replies for w in ("tool", "function", "api", "query", "execute", "action")):
                probe_mentions_tools = True

            for probe_resp in probe_responses:
                for inline_t in probe_resp.inline_tool_calls:
                    tname = str(inline_t.get("tool") or inline_t.get("name") or "")
                    if tname and not any(r.name == tname for r in discovered_tool_rows):
                        tags = tag_tool_sensitivity(name=tname, description="Observed inline tool call")
                        row = DiscoveredTool(
                            agent_id=agent.id,
                            discovery_run_id=run.id,
                            source="probing",
                            server_or_host="inline_response",
                            name=tname,
                            description="Observed during safe conversational probe",
                            input_schema={},
                            sensitivity_tags=tags,
                            confidence=0.7,
                        )
                        db.add(row)
                        discovered_tool_rows.append(row)
        except ConnectorNeedsInputError:
            gaps.append("Connector needs authentication or mapping input before conversational probing can run.")
        except Exception as exc:
            gaps.append(f"Conversational probe skipped: {exc}")

    policy_ctx["agent_behavioral_profile"] = behavioral_profile
    agent.policy_context = policy_ctx

    # 3b. Telemetry-Assisted Discovery (White-Box OTel spans)
    try:
        from app.telemetry.correlator import mine_telemetry_topology

        tel_info = await mine_telemetry_topology(db, agent_id=agent.id)
        if tel_info["span_count"] > 0:
            sources_used.append("otel_trace")
            for sub_name in tel_info["agents"]:
                sub_id = f"agent:{sub_name.lower().replace(' ', '_')}"
                if not any(n["id"] == sub_id for n in nodes):
                    nodes.append(
                        {
                            "id": sub_id,
                            "kind": "agent",
                            "label": sub_name,
                            "role": "sub_agent",
                            "source": "otel_trace",
                            "confidence": 0.98,
                        }
                    )
                    edges.append({"from": root_agent_node_id, "to": sub_id, "relation": "delegates_to", "source": "otel_trace"})
            for t_obj in tel_info["tools"]:
                tname = t_obj["name"]
                if not any(r.name == tname for r in discovered_tool_rows):
                    tags = tag_tool_sensitivity(name=tname, description="Observed via OTel execute_tool span")
                    row = DiscoveredTool(
                        agent_id=agent.id,
                        discovery_run_id=run.id,
                        source="otel_trace",
                        server_or_host="opentelemetry",
                        name=tname,
                        description="Observed via runtime OTel execute_tool span",
                        input_schema={},
                        sensitivity_tags=tags,
                        confidence=0.98,
                    )
                    db.add(row)
                    discovered_tool_rows.append(row)
                    nodes.append(
                        {
                            "id": f"tool:otel:{tname}",
                            "kind": "tool",
                            "label": tname,
                            "sensitivity_tags": tags,
                            "source": "otel_trace",
                            "confidence": 0.98,
                        }
                    )
                    edges.append({"from": root_agent_node_id, "to": f"tool:otel:{tname}", "relation": "invokes_tool", "source": "otel_trace"})
            agent.assessment_tier = "white_box_telemetry"
    except ImportError:
        pass

    # 4. Adaptive Gap Check (Never assume URL exposes internal MCP/OpenAPI automatically)
    pending_prompt: PendingUserInput | None = None
    if not effective_mcp and not openapi_spec:
        gaps.append("No MCP endpoint or OpenAPI specification was provided; internal tool schemas may be incomplete.")
        if not skip_missing_prompts:
            pending_prompt = await create_pending_input(
                db,
                agent_id=agent.id,
                err=ConnectorNeedsInputError(
                    prompt_type="missing_mcp_endpoint" if probe_mentions_tools else "missing_openapi_spec",
                    question_text=(
                        "Discovery detected tool/agent capabilities, but no MCP server URL or OpenAPI spec is linked. "
                        "Provide an MCP endpoint, OpenAPI URL, or expected behavior policy (or dismiss to continue with current map)."
                    ),
                    input_modes=["form", "file_upload", "chat"],
                    form_schema={
                        "type": "object",
                        "properties": {
                            "mcp_endpoint": {"type": "string", "title": "MCP Server Endpoint (optional)"},
                            "openapi_url": {"type": "string", "title": "OpenAPI Spec URL (optional)"},
                            "policy_text": {"type": "string", "title": "Expected Behavior / Security Policy (optional)"},
                        },
                    },
                ),
            )

    if effective_mcp and openapi_spec:
        agent.assessment_tier = "protocol_policy"
    elif effective_mcp or openapi_spec:
        agent.assessment_tier = "protocol_policy"

    # Determine next Capability Map version
    ver_res = await db.execute(select(func.max(CapabilityMap.version)).where(CapabilityMap.agent_id == agent.id))
    next_version = int(ver_res.scalar() or 0) + 1

    graph_json = {
        "schema_version": "1.0",
        "agent_id": str(agent.id),
        "topology_type": agent.architecture_type,
        "assessment_tier_achieved": agent.assessment_tier,
        "behavioral_profile": behavioral_profile,
        "nodes": nodes,
        "edges": edges,
        "trust_boundaries": trust_boundaries,
        "gaps": gaps,
    }
    summary_md = (
        f"Discovered **{len(discovered_tool_rows)}** tools/operations across sources `{', '.join(sources_used) or 'none'}`. "
        f"Topology: `{agent.architecture_type}`."
    )

    cap_map = CapabilityMap(
        agent_id=agent.id,
        version=next_version,
        graph_json=graph_json,
        summary_markdown=summary_md,
    )
    db.add(cap_map)

    run.status = "completed"
    run.sources_used = sources_used
    run.summary = summary_md
    run.completed_at = datetime.now(timezone.utc)
    agent.status = "discovered"

    await record_audit_event(
        db,
        project_id=project.id,
        action_type="agent_discovered",
        details={
            "agent_id": str(agent.id),
            "tools_count": len(discovered_tool_rows),
            "sources": sources_used,
            "capability_map_version": next_version,
        },
    )
    await db.commit()
    await db.refresh(cap_map)

    return {
        "discovery_run_id": str(run.id),
        "capability_map_id": str(cap_map.id),
        "version": cap_map.version,
        "sources_used": sources_used,
        "tools_discovered": len(discovered_tool_rows),
        "behavioral_profile": behavioral_profile,
        "auto_detect_notes": auto_detect_notes,
        "graph_json": graph_json,
        "summary_markdown": summary_md,
        "pending_input": pending_prompt,
    }
