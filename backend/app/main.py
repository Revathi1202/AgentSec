"""FastAPI Control Plane entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
import asyncio
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import agents, assessments, auth, discovery, interactions, mcp_server, projects, reports, rules, telemetry
from app.config import settings

logger = logging.getLogger(__name__)


async def _embedded_worker_fallback_loop() -> None:
    """Keep queued assessments moving even if a standalone ARQ worker process wasn't launched."""
    from app.worker import dispatch_queued_assessments_if_idle

    while True:
        try:
            await dispatch_queued_assessments_if_idle()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("Embedded queue fallback check skipped: %s", exc)
        await asyncio.sleep(2.5)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    task = asyncio.create_task(_embedded_worker_fallback_loop())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="GenAI Protos — AI Agent Security Testing Platform",
    version="0.1.0",
    description="Control plane API for progressive AI agent discovery, YAML security rules, controlled attacks, and verification.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin, "http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "agentsec-control-plane"}


app.include_router(auth.router, prefix="/api/v1")
app.include_router(projects.router, prefix="/api/v1")
app.include_router(agents.router, prefix="/api/v1")
app.include_router(interactions.router, prefix="/api/v1")
app.include_router(discovery.router, prefix="/api/v1")
app.include_router(rules.router, prefix="/api/v1")
app.include_router(assessments.router, prefix="/api/v1")
app.include_router(reports.router, prefix="/api/v1")
app.include_router(telemetry.router)
app.include_router(mcp_server.router)
