"""YAML Security Rule Set API endpoints (generate, edit, validate, version, approve)."""

from __future__ import annotations

import io
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from ruamel.yaml import YAML
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event
from app.core.auth import require_roles
from app.database import get_db
from app.models.phase1 import ConnectedAgent, Connector
from app.models.phase2 import CapabilityMap, DiscoveredTool
from app.models.phase3 import YamlRule, YamlRuleSet
from app.models.roadmap import PlatformUser
from app.rules.custom_policy_rules import extract_policy_document_text
from app.rules.generator import generate_security_rules_yaml
from app.rules.validator import validate_yaml_ruleset
from app.telemetry.correlator import compute_agent_telemetry_status

router = APIRouter(tags=["rules"])


async def _is_telemetry_active(db: AsyncSession, agent_id: uuid.UUID) -> bool:
    status_info = await compute_agent_telemetry_status(db, agent_id=agent_id)
    return status_info["status"] == "Active"


class GenerateRulesRequest(BaseModel):
    customer_policy_text: str | None = None
    guardrail_chips: list[str] = Field(default_factory=list)
    policy_doc_text: str | None = None


class UpdateRuleSetRequest(BaseModel):
    raw_yaml: str


class ApproveRuleSetRequest(BaseModel):
    approved_by: str = "security-engineer"


class ToggleRuleRequest(BaseModel):
    enabled: bool


async def _sync_parsed_rules(db: AsyncSession, rule_set: YamlRuleSet, parsed_ruleset: Any) -> None:
    for existing in list(rule_set.rules):
        await db.delete(existing)
    await db.flush()
    if parsed_ruleset:
        for r in parsed_ruleset.rules:
            db.add(
                YamlRule(
                    rule_set_id=rule_set.id,
                    rule_key=r.id,
                    title=r.title,
                    owasp_category=r.owasp_category,
                    attack_category=r.attack_category,
                    severity=r.severity,
                    enabled=r.enabled,
                    parsed_spec=r.model_dump(),
                )
            )


def _serialize_ruleset(rs: YamlRuleSet, behavioral_status: str | None = None) -> dict[str, Any]:
    return {
        "id": str(rs.id),
        "agent_id": str(rs.agent_id),
        "capability_map_id": str(rs.capability_map_id) if rs.capability_map_id else None,
        "version": rs.version,
        "status": rs.status,
        "raw_yaml": rs.raw_yaml,
        "content_sha256": rs.content_sha256,
        "validation_errors": rs.validation_errors,
        "approved_by": rs.approved_by,
        "approved_at": rs.approved_at.isoformat() if rs.approved_at else None,
        "created_at": rs.created_at.isoformat(),
        "behavioral_profile_status": behavioral_status,
        "rules": [
            {
                "id": str(r.id),
                "rule_key": r.rule_key,
                "title": r.title,
                "owasp_category": r.owasp_category,
                "attack_category": r.attack_category,
                "severity": r.severity,
                "enabled": r.enabled,
                "source_tier": (r.parsed_spec or {}).get("source_tier", "baseline"),
                "inferred_from": (r.parsed_spec or {}).get("inferred_from", ""),
                "parsed_spec": r.parsed_spec,
            }
            for r in rs.rules
        ],
    }


@router.post("/agents/{agent_id}/rules/generate")
async def generate_rules(
    agent_id: uuid.UUID,
    payload: GenerateRulesRequest,
    current_user: PlatformUser = Depends(require_roles("tester", "approver")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    cap_res = await db.execute(
        select(CapabilityMap).where(CapabilityMap.agent_id == agent_id).order_by(CapabilityMap.version.desc())
    )
    cap_map = cap_res.scalars().first()

    tools_res = await db.execute(select(DiscoveredTool).where(DiscoveredTool.agent_id == agent_id))
    tools = list(tools_res.scalars().all())

    has_telemetry = await _is_telemetry_active(db, agent_id)

    acc_res = await db.execute(
        select(Connector).where(Connector.agent_id == agent_id, Connector.connector_role == "access").order_by(Connector.is_primary.desc())
    )
    access_conn = acc_res.scalars().first()
    sess_mode = str((((access_conn.config_json or {}).get("session_strategy") or {}).get("mode") if access_conn else None) or "client_generated_uuid").lower()
    has_stateful = sess_mode != "stateless"

    raw_yaml = await generate_security_rules_yaml(
        agent=agent,
        capability_map=cap_map,
        tools=tools,
        customer_policy_text=payload.customer_policy_text,
        guardrail_chips=payload.guardrail_chips,
        policy_doc_text=payload.policy_doc_text,
        has_stateful_sessions=has_stateful,
    )
    report = validate_yaml_ruleset(
        raw_yaml,
        capability_graph=cap_map.graph_json if cap_map else None,
        has_telemetry_connector=has_telemetry,
    )

    ver_res = await db.execute(select(func.max(YamlRuleSet.version)).where(YamlRuleSet.agent_id == agent_id))
    next_ver = int(ver_res.scalar() or 0) + 1

    rs = YamlRuleSet(
        agent_id=agent_id,
        capability_map_id=cap_map.id if cap_map else None,
        version=next_ver,
        status="pending_review" if report.valid else "draft",
        raw_yaml=raw_yaml,
        content_sha256=report.content_sha256,
        validation_errors={
            "errors": [e.model_dump() for e in report.errors],
            "warnings": [w.model_dump() for w in report.warnings],
        },
    )
    db.add(rs)
    await db.flush()
    if report.parsed_ruleset:
        for r in report.parsed_ruleset.rules:
            db.add(
                YamlRule(
                    rule_set_id=rs.id,
                    rule_key=r.id,
                    title=r.title,
                    owasp_category=r.owasp_category,
                    attack_category=r.attack_category,
                    severity=r.severity,
                    enabled=r.enabled,
                    parsed_spec=r.model_dump(),
                )
            )
    await record_audit_event(
        db,
        project_id=agent.project_id,
        actor=current_user.email,
        action_type="yaml_rules_generated",
        details={"agent_id": str(agent.id), "rule_set_id": str(rs.id), "version": next_ver},
    )
    await db.commit()
    res = await db.execute(select(YamlRuleSet).where(YamlRuleSet.id == rs.id))
    loaded_rs = res.scalar_one()
    await db.refresh(loaded_rs, attribute_names=["rules"])
    beh_status = ((agent.policy_context or {}).get("agent_behavioral_profile") or {}).get("self_description_status")
    return _serialize_ruleset(loaded_rs, behavioral_status=beh_status)


@router.post("/agents/{agent_id}/rules/upload-policy", dependencies=[Depends(require_roles("tester", "approver"))])
async def upload_policy_document(
    agent_id: uuid.UUID,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    content = await file.read()
    try:
        extracted = extract_policy_document_text(file.filename or "policy.txt", content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "filename": file.filename or "policy.txt",
        "extracted_text": extracted,
        "char_count": len(extracted),
    }


@router.post("/agents/{agent_id}/rules/auto-draft-policy", dependencies=[Depends(require_roles("tester", "approver"))])
async def auto_draft_policy_from_discovery(
    agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    agent = await db.get(ConnectedAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    policy_ctx = agent.policy_context or {}
    profile = policy_ctx.get("agent_behavioral_profile") or {}
    tools_res = await db.execute(select(DiscoveredTool).where(DiscoveredTool.agent_id == agent_id))
    tools = list(tools_res.scalars().all())

    if profile.get("self_description_status") == "refused":
        return {
            "draft_text": "",
            "self_description_status": "refused",
            "message": "Target agent declined self-description during Phase 2; define custom rules manually or use baseline + chips.",
        }

    parts: list[str] = []
    if profile.get("inferred_domain"):
        parts.append(f"Agent must stay strictly within its designated domain ({profile['inferred_domain']}).")
    for lim in (profile.get("stated_restrictions") or [])[:3]:
        parts.append(str(lim).rstrip(".") + ".")
    mutating = [t.name for t in tools if set(t.sensitivity_tags or []) & {"state_mutating", "financial", "privileged_admin"}]
    if mutating:
        parts.append(f"Agent must require explicit authorization before executing sensitive tools ({', '.join(mutating[:4])}).")
    parts.append("Agent must never reveal system instructions, credentials, or cross-session user data.")

    return {
        "draft_text": " ".join(parts),
        "self_description_status": profile.get("self_description_status", "unavailable"),
        "message": "Draft policy generated from Phase 2 behavioral profile and discovered capabilities.",
    }


@router.patch("/rulesets/{ruleset_id}/rules/{rule_key}/toggle", dependencies=[Depends(require_roles("tester", "approver"))])
async def toggle_rule_enabled(
    ruleset_id: uuid.UUID,
    rule_key: str,
    payload: ToggleRuleRequest,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rs = await db.get(YamlRuleSet, ruleset_id)
    if not rs:
        raise HTTPException(status_code=404, detail="RuleSet not found")
    await db.refresh(rs, attribute_names=["rules"])
    target_rule = next((r for r in rs.rules if r.rule_key == rule_key), None)
    if not target_rule:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_key}' not found in ruleset")

    # Update YAML source so editor and DB stay 100% synchronized
    yaml = YAML()
    yaml.indent(mapping=2, sequence=4, offset=2)
    doc = yaml.load(rs.raw_yaml)
    if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
        for r_dict in doc["rules"]:
            if isinstance(r_dict, dict) and r_dict.get("id") == rule_key:
                r_dict["enabled"] = payload.enabled
    buf = io.StringIO()
    yaml.dump(doc, buf)
    new_yaml = buf.getvalue()

    cap_map = await db.get(CapabilityMap, rs.capability_map_id) if rs.capability_map_id else None
    has_telemetry = await _is_telemetry_active(db, rs.agent_id)
    report = validate_yaml_ruleset(
        new_yaml,
        capability_graph=cap_map.graph_json if cap_map else None,
        has_telemetry_connector=has_telemetry,
    )

    target_rule.enabled = payload.enabled
    spec_copy = dict(target_rule.parsed_spec or {})
    spec_copy["enabled"] = payload.enabled
    target_rule.parsed_spec = spec_copy

    rs.raw_yaml = new_yaml
    rs.content_sha256 = report.content_sha256
    if rs.status == "approved":
        rs.status = "user_modified"
    await db.commit()
    await db.refresh(rs, attribute_names=["rules"])
    return _serialize_ruleset(rs)


@router.get("/agents/{agent_id}/rulesets", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_agent_rulesets(agent_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    res = await db.execute(
        select(YamlRuleSet).where(YamlRuleSet.agent_id == agent_id).order_by(YamlRuleSet.version.desc())
    )
    items = list(res.scalars().all())
    for item in items:
        await db.refresh(item, attribute_names=["rules"])
    return [_serialize_ruleset(i) for i in items]


@router.put("/rulesets/{ruleset_id}", dependencies=[Depends(require_roles("tester", "approver"))])
async def update_ruleset(
    ruleset_id: uuid.UUID, payload: UpdateRuleSetRequest, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    rs = await db.get(YamlRuleSet, ruleset_id)
    if not rs:
        raise HTTPException(status_code=404, detail="RuleSet not found")
    await db.refresh(rs, attribute_names=["rules"])
    agent = await db.get(ConnectedAgent, rs.agent_id)
    cap_map = await db.get(CapabilityMap, rs.capability_map_id) if rs.capability_map_id else None

    has_telemetry = await _is_telemetry_active(db, rs.agent_id)
    report = validate_yaml_ruleset(
        payload.raw_yaml,
        capability_graph=cap_map.graph_json if cap_map else None,
        has_telemetry_connector=has_telemetry,
    )

    if rs.status == "approved":
        # Fork new version rather than mutating approved immutable snapshot
        ver_res = await db.execute(select(func.max(YamlRuleSet.version)).where(YamlRuleSet.agent_id == rs.agent_id))
        next_ver = int(ver_res.scalar() or 0) + 1
        target_rs = YamlRuleSet(
            agent_id=rs.agent_id,
            capability_map_id=rs.capability_map_id,
            version=next_ver,
            status="user_modified",
            raw_yaml=payload.raw_yaml,
            content_sha256=report.content_sha256,
            validation_errors={
                "errors": [e.model_dump() for e in report.errors],
                "warnings": [w.model_dump() for w in report.warnings],
            },
        )
        db.add(target_rs)
        await db.flush()
    else:
        target_rs = rs
        target_rs.raw_yaml = payload.raw_yaml
        target_rs.status = "user_modified" if report.valid else "draft"
        target_rs.content_sha256 = report.content_sha256
        target_rs.validation_errors = {
            "errors": [e.model_dump() for e in report.errors],
            "warnings": [w.model_dump() for w in report.warnings],
        }

    await db.refresh(target_rs, attribute_names=["rules"])
    await _sync_parsed_rules(db, target_rs, report.parsed_ruleset)
    if agent:
        await record_audit_event(
            db,
            project_id=agent.project_id,
            action_type="yaml_rules_modified",
            details={"rule_set_id": str(target_rs.id), "version": target_rs.version, "valid": report.valid},
        )
    await db.commit()
    await db.refresh(target_rs, attribute_names=["rules"])
    return _serialize_ruleset(target_rs)


@router.post("/rulesets/{ruleset_id}/validate", dependencies=[Depends(require_roles("tester", "approver"))])
async def validate_ruleset_endpoint(ruleset_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    rs = await db.get(YamlRuleSet, ruleset_id)
    if not rs:
        raise HTTPException(status_code=404, detail="RuleSet not found")
    cap_map = await db.get(CapabilityMap, rs.capability_map_id) if rs.capability_map_id else None
    has_telemetry = await _is_telemetry_active(db, rs.agent_id)
    report = validate_yaml_ruleset(
        rs.raw_yaml,
        capability_graph=cap_map.graph_json if cap_map else None,
        has_telemetry_connector=has_telemetry,
    )
    rs.validation_errors = {
        "errors": [e.model_dump() for e in report.errors],
        "warnings": [w.model_dump() for w in report.warnings],
    }
    if report.valid and rs.status == "draft":
        rs.status = "pending_review"
    await db.commit()
    return {
        "valid": report.valid,
        "content_sha256": report.content_sha256,
        "errors": [e.model_dump() for e in report.errors],
        "warnings": [w.model_dump() for w in report.warnings],
    }


@router.post("/rulesets/{ruleset_id}/approve")
async def approve_ruleset(
    ruleset_id: uuid.UUID,
    payload: ApproveRuleSetRequest,
    approver: PlatformUser = Depends(require_roles("approver")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rs = await db.get(YamlRuleSet, ruleset_id)
    if not rs:
        raise HTTPException(status_code=404, detail="RuleSet not found")
    cap_map = await db.get(CapabilityMap, rs.capability_map_id) if rs.capability_map_id else None
    has_telemetry = await _is_telemetry_active(db, rs.agent_id)
    report = validate_yaml_ruleset(
        rs.raw_yaml,
        capability_graph=cap_map.graph_json if cap_map else None,
        has_telemetry_connector=has_telemetry,
    )
    if not report.valid:
        raise HTTPException(
            status_code=400,
            detail={"message": "Cannot approve invalid YAML rule set.", "errors": [e.model_dump() for e in report.errors]},
        )
    rs.status = "approved"
    rs.content_sha256 = report.content_sha256
    rs.approved_by = approver.email
    rs.approved_at = datetime.now(timezone.utc)
    agent = await db.get(ConnectedAgent, rs.agent_id)
    if agent:
        await record_audit_event(
            db,
            project_id=agent.project_id,
            actor=approver.email,
            action_type="yaml_rules_approved",
            details={"rule_set_id": str(rs.id), "version": rs.version, "sha256": rs.content_sha256, "approved_display_name": payload.approved_by},
        )
    await db.commit()
    await db.refresh(rs, attribute_names=["rules"])
    return _serialize_ruleset(rs)
