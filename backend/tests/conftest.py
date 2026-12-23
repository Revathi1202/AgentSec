"""Shared pytest configuration ensuring clean async DB pool lifecycle and test-project cleanup."""

from __future__ import annotations

import pytest_asyncio
from sqlalchemy import delete, select

from app.database import AsyncSessionLocal, engine
from app.models.phase1 import Project


@pytest_asyncio.fixture(scope="session", autouse=True)
async def _dispose_db_engine():
    async with AsyncSessionLocal() as session:
        existing_ids = set((await session.execute(select(Project.id))).scalars().all())
    yield
    try:
        async with AsyncSessionLocal() as session:
            current_ids = set((await session.execute(select(Project.id))).scalars().all())
            created_ids = list(current_ids - existing_ids)
            if created_ids:
                await session.execute(delete(Project).where(Project.id.in_(created_ids)))
                await session.commit()
    finally:
        await engine.dispose()
