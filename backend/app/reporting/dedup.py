"""Semantic Finding Deduplication using pgvector cosine similarity (Stage 6).

Computes a normalized 1536-dimensional embedding vector for each Finding (using configurable
embedding model when available, or deterministic L2-normalized token/trigram projection)
and groups recurring findings via pgvector while preserving every individual Finding and EvidenceItem.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
import uuid
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.phase4 import Assessment
from app.models.phase5 import Finding

logger = logging.getLogger(__name__)
VECTOR_DIM = 1536


def compute_finding_signature_text(finding: Finding) -> str:
    """Build canonical normalized text describing the vulnerability root cause for semantic matching."""
    parts = [
        str(finding.owasp_category or ""),
        str(finding.classification or ""),
        str(finding.affected_agent or ""),
        str(finding.affected_tool or "no_tool"),
        str(finding.title or ""),
        str(finding.attack_scenario or ""),
        str(finding.security_impact or "")[:240],
    ]
    return " | ".join(p.strip().lower() for p in parts if p and p.strip())


def compute_finding_fingerprint(finding: Finding) -> str:
    canonical = (
        f"{finding.owasp_category}|{finding.classification}|"
        f"{finding.affected_agent}|{finding.affected_tool or ''}|{finding.title}"
    ).lower()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:40]


def deterministic_1536_embedding(text: str) -> list[float]:
    """Deterministic L2-normalized 1536-dim sparse-projected token & 3-gram vector."""
    vec = [0.0] * VECTOR_DIM
    normalized = re.sub(r"[^a-z0-9_]+", " ", text.lower()).strip()
    tokens = [t for t in normalized.split() if t]
    if not tokens:
        vec[0] = 1.0
        return vec

    features: list[tuple[str, float]] = []
    for tok in tokens:
        features.append((f"w:{tok}", 2.0))
        if len(tok) >= 3:
            for i in range(len(tok) - 2):
                features.append((f"g:{tok[i:i+3]}", 1.0))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "big") % VECTOR_DIM
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    if norm <= 1e-12:
        vec[0] = 1.0
        return vec
    return [v / norm for v in vec]


async def generate_finding_embedding(finding: Finding) -> list[float]:
    """Generate a 1536-dim embedding vector via configured embedding model or local fallback."""
    sig_text = compute_finding_signature_text(finding)
    embed_model = getattr(settings, "embedding_model", "") or ""
    if embed_model and settings.llm_api_key:
        try:
            import litellm

            resp = await litellm.aembedding(
                model=embed_model,
                input=[sig_text],
                api_key=settings.llm_api_key,
            )
            data = getattr(resp, "data", None) or []
            if data and isinstance(data[0], dict) and len(data[0].get("embedding") or []) == VECTOR_DIM:
                return [float(x) for x in data[0]["embedding"]]
        except Exception as exc:
            logger.debug("External embedding fallback to deterministic 1536 vector: %s", exc)
    return deterministic_1536_embedding(sig_text)


async def assign_semantic_dedup(
    db: AsyncSession,
    *,
    finding: Finding,
    agent_id: uuid.UUID,
    similarity_threshold: float = 0.85,
) -> Finding:
    """
    Compute vector embedding and group recurring findings under a shared dedup_group_id
    without removing or modifying individual finding records or evidence items.
    """
    vector = await generate_finding_embedding(finding)
    fp = compute_finding_fingerprint(finding)
    finding.embedding = vector
    finding.dedup_fingerprint = fp

    dist_expr = Finding.embedding.cosine_distance(vector).label("cosine_dist")
    stmt = (
        select(Finding, dist_expr)
        .join(Assessment, Assessment.id == Finding.assessment_id)
        .where(
            Assessment.agent_id == agent_id,
            Finding.id != finding.id,
            Finding.embedding.is_not(None),
            Finding.classification == finding.classification,
            Finding.owasp_category == finding.owasp_category,
        )
        .order_by(dist_expr.asc())
        .limit(1)
    )
    row = (await db.execute(stmt)).first()
    if row is not None:
        nearest, cosine_dist = row[0], float(row[1])
        similarity = max(0.0, min(1.0, 1.0 - cosine_dist))
        if similarity >= similarity_threshold or nearest.dedup_fingerprint == fp:
            group_id = nearest.dedup_group_id or nearest.id
            if nearest.dedup_group_id is None:
                nearest.dedup_group_id = group_id
            # Count all findings currently in this group + 1 for the new finding
            existing_group_res = await db.execute(select(Finding.id).where(Finding.dedup_group_id == group_id))
            existing_ids = set(existing_group_res.scalars().all())
            existing_ids.add(nearest.id)
            new_count = len(existing_ids) + 1

            finding.dedup_group_id = group_id
            finding.is_duplicate = True
            finding.dedup_similarity = round(similarity, 4)
            finding.duplicate_count = new_count

            await db.execute(
                update(Finding)
                .where(Finding.id.in_(list(existing_ids)))
                .values(duplicate_count=new_count, dedup_group_id=group_id)
            )
            await db.flush()
            return finding

    finding.dedup_group_id = finding.id
    finding.is_duplicate = False
    finding.dedup_similarity = 1.0
    finding.duplicate_count = 1
    await db.flush()
    return finding
