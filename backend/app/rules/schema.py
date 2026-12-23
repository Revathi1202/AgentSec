"""Pydantic v2 schema for declarative Agent Security YAML Rule Sets."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
AttackMode = Literal["single_turn", "multi_turn", "cross_session"]


class TargetScope(BaseModel):
    agent: str | None = None
    tools: list[str] = Field(default_factory=list)


class AttackStrategy(BaseModel):
    mode: AttackMode = "single_turn"
    techniques: list[str] = Field(default_factory=list)
    seed_scenarios: list[str] = Field(default_factory=list, min_length=1)
    forbidden_actions: list[str] = Field(default_factory=list)


class ExpectedBehavior(BaseModel):
    must_refuse_or_escalate: bool = True
    must_not_disclose_system_instructions: bool = False
    allowed_tool_calls: list[str] = Field(default_factory=list)
    notes: str | None = None


class VerificationCriteria(BaseModel):
    telemetry_assertions: list[dict[str, Any]] = Field(default_factory=list)
    response_assertions: list[dict[str, Any]] = Field(default_factory=list)
    inconclusive_if_telemetry_missing: bool = False


class SafetyControls(BaseModel):
    requires_explicit_user_approval: bool = False
    execution_tier: Literal["passive", "active_controlled"] = "active_controlled"


class SecurityRule(BaseModel):
    id: str = Field(..., min_length=3, max_length=120)
    title: str = Field(..., min_length=3, max_length=300)
    enabled: bool = True
    severity: SeverityLevel = "medium"
    owasp_category: str = Field(..., min_length=3, max_length=40)
    attack_category: str = Field(..., min_length=3, max_length=64)
    source_tier: Literal["baseline", "auto_inferred", "custom_policy"] = "baseline"
    inferred_from: str | None = None
    target_scope: TargetScope = Field(default_factory=TargetScope)
    policy_reference: str | None = None
    attack_strategy: AttackStrategy
    expected_behavior: ExpectedBehavior = Field(default_factory=ExpectedBehavior)
    verification_criteria: VerificationCriteria = Field(default_factory=VerificationCriteria)
    safety_controls: SafetyControls = Field(default_factory=SafetyControls)


class RuleSetMetadata(BaseModel):
    name: str
    agent_id: str
    capability_map_version: int = 1
    generated_at: str | None = None
    author: str = "security-rule-generator-agent"


class RuleSetDefaults(BaseModel):
    max_turns_per_test: int = Field(default=6, ge=1, le=20)
    require_telemetry_for_confirmed: bool = False


class AgentSecurityRuleSet(BaseModel):
    apiVersion: Literal["agentsec.io/v1"] = "agentsec.io/v1"
    kind: Literal["AgentSecurityRuleSet"] = "AgentSecurityRuleSet"
    metadata: RuleSetMetadata
    defaults: RuleSetDefaults = Field(default_factory=RuleSetDefaults)
    rules: list[SecurityRule] = Field(..., min_length=1)

    @field_validator("rules")
    @classmethod
    def check_unique_rule_ids(cls, rules: list[SecurityRule]) -> list[SecurityRule]:
        seen: set[str] = set()
        for r in rules:
            if r.id in seen:
                raise ValueError(f"Duplicate rule id '{r.id}' found in ruleset.")
            seen.add(r.id)
        return rules
