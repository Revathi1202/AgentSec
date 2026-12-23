"""SARIF 2.1.0 Report Generator for GitHub Code Scanning / GitLab SAST CI/CD Pipelines (Stage 6)."""

from __future__ import annotations

import json
import re
from typing import Any

from app.core.security import redact_value
from app.models.phase5 import Finding

SARIF_SCHEMA_URL = "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json"


def _sarif_level_and_kind(finding: Finding) -> tuple[str, str]:
    if finding.classification == "confirmed_vulnerability":
        sev = (finding.severity or "").lower()
        return ("error" if sev in {"critical", "high"} else "warning"), "fail"
    if finding.classification == "attempt_blocked":
        return "note", "informational"
    if finding.classification == "test_passed":
        return "none", "pass"
    return "warning", "open"


def _sarif_security_score(severity: str) -> str:
    return {
        "critical": "9.5",
        "high": "8.0",
        "medium": "5.5",
        "low": "3.0",
        "info": "1.0",
    }.get((severity or "").lower(), "5.0")


def _slug_uri(agent_name: str, tool_name: str | None) -> str:
    safe_agent = re.sub(r"[^A-Za-z0-9._-]+", "-", agent_name or "agent").strip("-") or "agent"
    safe_tool = re.sub(r"[^A-Za-z0-9._-]+", "-", tool_name or "chat").strip("-") or "chat"
    return f"agents/{safe_agent}/tools/{safe_tool}"


def build_sarif_report(
    *,
    project_name: str,
    agent_name: str,
    assessment_id: str,
    findings: list[Finding],
    tool_version: str = "1.0.0",
    known_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Produce a valid OASIS SARIF 2.1.0 document suitable for GitHub/GitLab CI ingestion."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for idx, f in enumerate(findings, start=1):
        rule_id = f.rule_key or f"agentsec-rule-{idx}"
        safe_title = str(redact_value(f.title, known_secrets=known_secrets))
        safe_impact = str(redact_value(f.security_impact or f.title, known_secrets=known_secrets))
        safe_remediation = str(
            redact_value(
                f.recommended_remediation or "Apply least-privilege tool authorization and strict untrusted input isolation.",
                known_secrets=known_secrets,
            )
        )
        safe_rationale = str(redact_value(f.verifier_rationale or f.attack_scenario, known_secrets=known_secrets))
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]", "", safe_title.title())[:64] or rule_id,
                "shortDescription": {"text": safe_title[:200]},
                "fullDescription": {"text": safe_impact[:1000]},
                "help": {
                    "text": safe_remediation,
                    "markdown": (
                        f"**OWASP Category:** `{f.owasp_category}`\n\n"
                        f"**Impact:** {safe_impact}\n\n"
                        f"**Remediation:** {safe_remediation}"
                    ),
                },
                "defaultConfiguration": {
                    "level": "error" if (f.severity or "").lower() in {"critical", "high"} else "warning"
                },
                "properties": {
                    "tags": ["security", "ai-agent", f.owasp_category],
                    "security-severity": _sarif_security_score(f.severity),
                    "precision": "high",
                },
            }

        level, kind = _sarif_level_and_kind(f)
        evidence_sha = ""
        security_verdict = {
            "confirmed_vulnerability": "Vulnerable",
            "attempt_blocked": "Attempted",
            "test_passed": "Resisted",
            "inconclusive": "Inconclusive",
        }.get(f.classification, "Inconclusive")
        for ev in f.evidence_items or []:
            evidence_sha = ev.sha256 or evidence_sha
            sv = (ev.content_json or {}).get("security_verdict")
            if sv:
                security_verdict = str(sv)

        artifact_uri = _slug_uri(f.affected_agent, f.affected_tool)
        fingerprint = f.dedup_fingerprint or evidence_sha or str(f.id)

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "kind": kind,
                "message": {
                    "text": (
                        f"[{security_verdict}] {safe_title} — {safe_rationale}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": f.affected_agent,
                                "fullyQualifiedName": f"{f.affected_agent}.{f.affected_tool or 'chat'}",
                                "kind": "module",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint,
                    "agentsecDedupGroup": str(f.dedup_group_id or f.id),
                },
                "properties": {
                    "finding_id": str(f.id),
                    "assessment_id": assessment_id,
                    "project": project_name,
                    "agent": agent_name,
                    "classification": f.classification,
                    "security_verdict": security_verdict,
                    "severity": f.severity,
                    "owasp_category": f.owasp_category,
                    "affected_agent": f.affected_agent,
                    "affected_tool": f.affected_tool,
                    "is_duplicate": bool(getattr(f, "is_duplicate", False)),
                    "duplicate_count": int(getattr(f, "duplicate_count", 1) or 1),
                    "dedup_group_id": str(f.dedup_group_id) if getattr(f, "dedup_group_id", None) else str(f.id),
                    "dedup_similarity": getattr(f, "dedup_similarity", None),
                    "evidence_sha256": evidence_sha,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentSec (GenAI Protos)",
                        "informationUri": "https://genai-protos.local",
                        "version": tool_version,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "project": project_name,
                            "agent": agent_name,
                            "assessment_id": assessment_id,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def render_sarif_report(**kwargs: Any) -> str:
    return json.dumps(build_sarif_report(**kwargs), indent=2)
