"""Findings, Evidence, and Security Report Export APIs."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require_roles
from app.database import get_db
from app.models.phase4 import Assessment
from app.models.phase5 import EvidenceItem, Finding, Report
from app.reporting.generator import (
    deduplicate_evidence_records,
    extract_finding_details,
    generate_assessment_reports,
    load_project_secret_strings,
)

router = APIRouter(tags=["reports"])


def _serialize_finding(
    f: Finding,
    *,
    known_secrets: list[str] | None = None,
) -> dict[str, Any]:
    details = extract_finding_details(f, known_secrets=known_secrets)
    return details


@router.get("/assessments/{assessment_id}/findings", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def list_assessment_findings(
    assessment_id: uuid.UUID,
    deduplicate: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    assessment = await db.get(Assessment, assessment_id)
    known_secrets = await load_project_secret_strings(db, assessment.project_id) if assessment else []
    res = await db.execute(
        select(Finding).where(Finding.assessment_id == assessment_id).order_by(Finding.created_at.asc())
    )
    findings = list(res.scalars().all())
    for f in findings:
        await db.refresh(f, attribute_names=["evidence_items"])
    serialized = [_serialize_finding(f, known_secrets=known_secrets) for f in findings]
    if not deduplicate:
        return serialized

    grouped: dict[str, dict[str, Any]] = {}
    for item in serialized:
        gid = str(item["dedup_group_id"])
        if gid not in grouped:
            primary = dict(item)
            primary["occurrences"] = [item]
            primary["group_occurrence_count"] = 1
            primary["evidence"] = deduplicate_evidence_records(
                list(item["evidence"]),
                known_secrets=known_secrets,
            )
            grouped[gid] = primary
        else:
            grouped[gid]["occurrences"].append(item)
            grouped[gid]["group_occurrence_count"] = len(grouped[gid]["occurrences"])
            grouped[gid]["evidence"] = deduplicate_evidence_records(
                list(grouped[gid]["evidence"]) + list(item["evidence"]),
                known_secrets=known_secrets,
            )
    return list(grouped.values())


@router.get("/findings/{finding_id}/evidence", dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_finding_evidence(finding_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    finding = await db.get(Finding, finding_id)
    known_secrets: list[str] = []
    if finding:
        assessment = await db.get(Assessment, finding.assessment_id)
        if assessment:
            known_secrets = await load_project_secret_strings(db, assessment.project_id)
    res = await db.execute(select(EvidenceItem).where(EvidenceItem.finding_id == finding_id))
    items = [
        {
            "id": str(e.id),
            "evidence_type": e.evidence_type,
            "sha256": e.sha256,
            "content_json": e.content_json,
            "created_at": e.created_at.isoformat(),
        }
        for e in res.scalars().all()
    ]
    return deduplicate_evidence_records(items, known_secrets=known_secrets)


@router.get("/assessments/{assessment_id}/report", response_model=None, dependencies=[Depends(require_roles("viewer", "tester", "approver"))])
async def get_assessment_report(
    assessment_id: uuid.UUID,
    format: str = Query(default="json", pattern="^(json|markdown|html|sarif)$"),
    db: AsyncSession = Depends(get_db),
):
    assessment = await db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")

    res = await db.execute(
        select(Report)
        .where(Report.assessment_id == assessment_id, Report.format == format)
        .order_by(Report.generated_at.desc())
    )
    report = res.scalars().first()
    if not report:
        generated = await generate_assessment_reports(db, assessment=assessment)
        await db.commit()
        report = next((r for r in generated if r.format == format), None)
    if not report:
        raise HTTPException(status_code=404, detail="Report format not available")

    if format == "html":
        return HTMLResponse(content=report.content_text)
    if format == "markdown":
        return PlainTextResponse(content=report.content_text, media_type="text/markdown")
    if format == "sarif":
        return Response(
            content=report.content_text,
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="agentsec-{str(assessment_id)[:8]}.sarif.json"'},
        )
    import json

    return json.loads(report.content_text)
