"""Shared auth test helper for obtaining real JWT headers for viewer/tester/approver roles."""

from __future__ import annotations

from sqlalchemy import select

from app.core.auth import create_access_token, ensure_default_users
from app.database import AsyncSessionLocal
from app.models.roadmap import PlatformUser


async def get_role_headers(role: str = "approver") -> dict[str, str]:
    email_map = {
        "approver": "approver@agentsec.local",
        "tester": "tester@agentsec.local",
        "viewer": "viewer@agentsec.local",
    }
    email = email_map[role]
    async with AsyncSessionLocal() as db:
        await ensure_default_users(db)
        user = (await db.execute(select(PlatformUser).where(PlatformUser.email == email))).scalars().first()
        assert user is not None
        token = create_access_token(user)
    return {"Authorization": f"Bearer {token}"}
