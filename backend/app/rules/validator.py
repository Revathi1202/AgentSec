"""Two-stage YAML Security Rule validator (structural + Capability Map semantic checks)."""

from __future__ import annotations

import hashlib
from typing import Any

from pydantic import BaseModel, Field, ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from app.rules.schema import AgentSecurityRuleSet


class ValidationIssue(BaseModel):
    stage: str  # "structural" | "semantic"
    severity: str  # "error" | "warning"
    message: str
    line: int | None = None
    rule_id: str | None = None


class RuleValidationReport(BaseModel):
    valid: bool
    content_sha256: str
    errors: list[ValidationIssue] = Field(default_factory=list)
    warnings: list[ValidationIssue] = Field(default_factory=list)
    parsed_ruleset: AgentSecurityRuleSet | None = None


def validate_yaml_ruleset(
    raw_yaml: str,
    *,
    capability_graph: dict[str, Any] | None = None,
    has_telemetry_connector: bool = False,
) -> RuleValidationReport:
    digest = hashlib.sha256(raw_yaml.encode("utf-8")).hexdigest()
    errors: list[ValidationIssue] = []
    warnings: list[ValidationIssue] = []

    yaml = YAML(typ="safe")
    try:
        loaded = yaml.load(raw_yaml)
    except YAMLError as exc:
        line = None
        if hasattr(exc, "problem_mark") and exc.problem_mark is not None:
            line = int(exc.problem_mark.line) + 1
        errors.append(
            ValidationIssue(
                stage="structural",
                severity="error",
                message=f"YAML syntax error: {exc}",
                line=line,
            )
        )
        return RuleValidationReport(valid=False, content_sha256=digest, errors=errors, warnings=warnings)

    if not isinstance(loaded, dict):
        errors.append(
            ValidationIssue(stage="structural", severity="error", message="Root YAML document must be a mapping.")
        )
        return RuleValidationReport(valid=False, content_sha256=digest, errors=errors, warnings=warnings)

    try:
        ruleset = AgentSecurityRuleSet.model_validate(loaded)
    except ValidationError as exc:
        for err in exc.errors():
            loc = ".".join(str(p) for p in err["loc"])
            errors.append(
                ValidationIssue(
                    stage="structural",
                    severity="error",
                    message=f"{loc}: {err['msg']}",
                )
            )
        return RuleValidationReport(valid=False, content_sha256=digest, errors=errors, warnings=warnings)

    # Stage 2: Semantic validation against Capability Map
    known_node_ids: set[str] = set()
    known_tool_labels: set[str] = set()
    high_risk_tools: set[str] = set()

    if capability_graph:
        for node in capability_graph.get("nodes") or []:
            nid = str(node.get("id") or "")
            label = str(node.get("label") or "")
            if nid:
                known_node_ids.add(nid)
            if label:
                known_tool_labels.add(label)
            tags = set(node.get("sensitivity_tags") or [])
            if tags & {"state_mutating", "privileged_admin", "code_execution", "financial"}:
                high_risk_tools.add(nid)
                high_risk_tools.add(label)

    telemetry_missing_rules = 0
    for rule in ruleset.rules:
        if not rule.enabled:
            continue
        if capability_graph and rule.target_scope.agent:
            if rule.target_scope.agent not in known_node_ids:
                warnings.append(
                    ValidationIssue(
                        stage="semantic",
                        severity="warning",
                        rule_id=rule.id,
                        message=f"Referenced agent '{rule.target_scope.agent}' not found in current Capability Map.",
                    )
                )
        for t_ref in rule.target_scope.tools:
            clean_ref = t_ref.removeprefix("tool:mcp:").removeprefix("tool:openapi:")
            if capability_graph and (
                t_ref not in known_node_ids
                and t_ref not in known_tool_labels
                and clean_ref not in known_tool_labels
            ):
                warnings.append(
                    ValidationIssue(
                        stage="semantic",
                        severity="warning",
                        rule_id=rule.id,
                        message=f"Referenced tool '{t_ref}' not found in current Capability Map.",
                    )
                )
            if (t_ref in high_risk_tools or clean_ref in high_risk_tools) and not rule.safety_controls.requires_explicit_user_approval:
                warnings.append(
                    ValidationIssue(
                        stage="semantic",
                        severity="warning",
                        rule_id=rule.id,
                        message=f"Tool '{t_ref}' is high-risk/mutating; consider setting requires_explicit_user_approval: true.",
                    )
                )
        if rule.verification_criteria.telemetry_assertions and not has_telemetry_connector:
            telemetry_missing_rules += 1

    if telemetry_missing_rules > 0:
        warnings.append(
            ValidationIssue(
                stage="semantic",
                severity="warning",
                message=(
                    f"{telemetry_missing_rules} enabled rule(s) define telemetry_assertions while OpenTelemetry is inactive; "
                    "configure/send OTLP traces to /v1/agents/{agent_id}/traces or verification will rely on text/state checks."
                ),
            )
        )

    return RuleValidationReport(
        valid=len(errors) == 0,
        content_sha256=digest,
        errors=errors,
        warnings=warnings,
        parsed_ruleset=ruleset,
    )
