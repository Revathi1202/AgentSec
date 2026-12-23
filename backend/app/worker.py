"""ARQ background worker and Redis Pub/Sub helpers for asynchronous assessment execution."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

import redis.asyncio as aioredis
from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from sqlalchemy import select

from app.config import settings
from app.core.audit import record_audit_event
from app.database import AsyncSessionLocal
from app.models import phase1 as _m_phase1  # noqa: F401
from app.models import phase2 as _m_phase2  # noqa: F401
from app.models import phase3 as _m_phase3  # noqa: F401
from app.models import phase4 as _m_phase4  # noqa: F401
from app.models import phase5 as _m_phase5  # noqa: F401
from app.models import phase7 as _m_phase7  # noqa: F401
from app.models import roadmap as _m_roadmap  # noqa: F401
from app.models.phase4 import Assessment, WorkflowRun, WorkflowTask

logger = logging.getLogger(__name__)
_IN_PROCESS_RUNNING: set[str] = set()


def get_redis_settings() -> RedisSettings:
    return RedisSettings.from_dsn(settings.redis_url)


async def has_active_arq_worker() -> bool:
    """Return True when an external ARQ worker is actively recording health checks in Redis."""
    try:
        client = aioredis.from_url(settings.redis_url)
        try:
            keys = await client.keys("arq:*health-check*")
            return bool(keys)
        finally:
            await client.aclose()
    except Exception:
        return False


async def dispatch_queued_assessments_if_idle() -> None:
    """Fallback dispatcher: run queued assessments in-process when no external ARQ worker is alive."""
    if await has_active_arq_worker():
        return
    async with AsyncSessionLocal() as db:
        res = await db.execute(
            select(Assessment)
            .where(Assessment.status == "queued")
            .order_by(Assessment.started_at.asc())
            .limit(3)
        )
        queued_items = list(res.scalars().all())
    for item in queued_items:
        aid = str(item.id)
        if aid in _IN_PROCESS_RUNNING:
            continue
        async with AsyncSessionLocal() as db:
            wf_res = await db.execute(select(WorkflowRun).where(WorkflowRun.assessment_id == item.id))
            wf = wf_res.scalars().first()
            skip_hr = bool(((wf.state_checkpoint if wf else None) or {}).get("skip_high_risk", False))
        _IN_PROCESS_RUNNING.add(aid)
        try:
            await run_assessment_job({}, aid, skip_high_risk=skip_hr)
        finally:
            _IN_PROCESS_RUNNING.discard(aid)


async def publish_assessment_event(assessment_id: str, event: dict[str, Any]) -> None:
    """Publish progress/task event both to Redis Pub/Sub (cross-process) and in-process bus."""
    try:
        from app.orchestrator.engine import event_bus

        await event_bus.publish(assessment_id, event)
    except Exception:
        pass

    try:
        client = aioredis.from_url(settings.redis_url)
        try:
            await client.publish(f"assessment:events:{assessment_id}", json.dumps(event, default=str))
        finally:
            await client.aclose()
    except Exception as exc:
        logger.debug("Redis publish skipped: %s", exc)


async def enqueue_assessment_job(assessment_id: str, *, skip_high_risk: bool = False) -> str:
    """Enqueue an assessment run onto the Redis/ARQ queue and return the job ID."""
    pool: ArqRedis = await create_pool(get_redis_settings())
    try:
        job = await pool.enqueue_job(
            "run_assessment_job",
            assessment_id,
            skip_high_risk=skip_high_risk,
            _job_id=f"assess-{assessment_id}-{uuid.uuid4().hex[:8]}",
        )
        return str(job.job_id) if job else f"assess-{assessment_id}"
    finally:
        await pool.aclose()


async def mark_assessment_abort_flag(assessment_id: str, job_id: str | None = None) -> None:
    """Set Redis abort signal so running ARQ worker halts immediately before the next turn."""
    try:
        client = aioredis.from_url(settings.redis_url)
        try:
            await client.set(f"assessment:abort:{assessment_id}", "1", ex=3600)
        finally:
            await client.aclose()
    except Exception as exc:
        logger.debug("Could not set Redis abort key: %s", exc)

    if job_id:
        try:
            from arq.jobs import Job

            pool = await create_pool(get_redis_settings())
            try:
                job = Job(job_id, pool)
                await job.abort(timeout=0.05)
            finally:
                await pool.aclose()
        except Exception as exc:
            logger.debug("ARQ job abort signal noted: %s", exc)


async def run_assessment_job(ctx: dict[str, Any], assessment_id: str, skip_high_risk: bool = False) -> dict[str, Any]:
    """ARQ worker entrypoint executing planned attacks, verification, lifecycle hooks, and reports."""
    aid = uuid.UUID(assessment_id)
    redis_client = ctx.get("redis")

    async with AsyncSessionLocal() as db:
        assessment = await db.get(Assessment, aid)
        if not assessment:
            return {"status": "missing", "assessment_id": assessment_id}

        if assessment.status in {"aborted", "completed", "failed", "running"}:
            return {"status": assessment.status, "assessment_id": assessment_id}

        wf_res = await db.execute(select(WorkflowRun).where(WorkflowRun.assessment_id == aid))
        workflow_run = wf_res.scalars().first()
        if not workflow_run:
            assessment.status = "failed"
            assessment.error_message = "Missing WorkflowRun record"
            assessment.completed_at = datetime.now(timezone.utc)
            await db.commit()
            return {"status": "failed", "error": assessment.error_message}

        assessment.status = "running"
        workflow_run.current_phase = "planning_attacks"
        await db.commit()
        await publish_assessment_event(assessment_id, {"type": "status_update", "status": "running"})

        try:
            from app.attacks.runner import run_planned_attacks_and_verify

            summary = await run_planned_attacks_and_verify(
                db,
                assessment=assessment,
                workflow_run=workflow_run,
                skip_high_risk=skip_high_risk,
                redis_client=redis_client,
            )
            await publish_assessment_event(
                assessment_id,
                {"type": "status_update", "status": assessment.status, "summary": summary},
            )
            return summary
        except Exception as exc:
            logger.exception("Assessment background job failed for %s", assessment_id)
            await db.rollback()
            failed_assessment = await db.get(Assessment, aid)
            if failed_assessment and failed_assessment.status != "aborted":
                failed_assessment.status = "failed"
                failed_assessment.error_message = str(exc)
                failed_assessment.completed_at = datetime.now(timezone.utc)
                wf_res2 = await db.execute(select(WorkflowRun).where(WorkflowRun.assessment_id == aid))
                wf2 = wf_res2.scalars().first()
                if wf2:
                    wf2.current_phase = "failed"
                    db.add(
                        WorkflowTask(
                            workflow_run_id=wf2.id,
                            sequence_no=998,
                            task_level="action",
                            assigned_agent="orchestrator",
                            title="Background Assessment Execution Failed",
                            status="failed",
                            error_message=str(exc),
                            completed_at=datetime.now(timezone.utc),
                        )
                    )
                await record_audit_event(
                    db,
                    project_id=failed_assessment.project_id,
                    action_type="assessment_failed",
                    details={"assessment_id": assessment_id, "error": str(exc)},
                )
                await db.commit()
                await publish_assessment_event(
                    assessment_id,
                    {"type": "status_update", "status": "failed", "error": str(exc)},
                )
            return {"status": "failed", "assessment_id": assessment_id, "error": str(exc)}


class WorkerSettings:
    """ARQ Worker configuration: run via `arq app.worker.WorkerSettings`."""

    functions = [run_assessment_job]
    redis_settings = get_redis_settings()
    job_timeout = settings.assessment_timeout_seconds
    max_tries = 1
