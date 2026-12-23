"""Authentication (HMAC-SHA256 JWT + scrypt) and backend-enforced RBAC (viewer | tester | approver)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Callable

from fastapi import Depends, Header, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.roadmap import PlatformUser, RevokedToken

VALID_ROLES = frozenset({"viewer", "tester", "approver"})

DEFAULT_DEV_USERS: tuple[tuple[str, str, str, str], ...] = (
    ("approver@agentsec.local", "Approver Lead", "approver", "Approver#2026"),
    ("tester@agentsec.local", "Security Tester", "tester", "Tester#2026"),
    ("viewer@agentsec.local", "Security Viewer", "viewer", "Viewer#2026"),
)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def create_access_token(user: PlatformUser, *, ttl_seconds: int = 8 * 3600) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(settings.jwt_secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict:
    try:
        h_b64, p_b64, s_b64 = token.split(".", 2)
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(settings.jwt_secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
        actual_sig = _b64url_decode(s_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ValueError("Invalid token signature")
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        if int(payload.get("exp") or 0) < int(time.time()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Invalid or expired authentication token: {exc}") from exc


async def ensure_default_users(db: AsyncSession) -> None:
    """Seed initial viewer/tester/approver dev accounts once if platform_users is empty."""
    existing = (await db.execute(select(PlatformUser.id).limit(1))).first()
    if existing:
        return
    for email, full_name, role, pw in DEFAULT_DEV_USERS:
        db.add(
            PlatformUser(
                email=email,
                full_name=full_name,
                role=role,
                password_hash=hash_password(pw),
                is_active=True,
            )
        )
    await db.commit()


async def get_current_user(
    authorization: str | None = Header(default=None),
    token: str | None = Query(default=None, include_in_schema=False),
    db: AsyncSession = Depends(get_db),
) -> PlatformUser:
    raw_token = None
    if authorization and authorization.lower().startswith("bearer "):
        raw_token = authorization.split(" ", 1)[1].strip()
    elif token:
        raw_token = token.strip()

    if not raw_token:
        if not settings.auth_required:
            await ensure_default_users(db)
            u = (await db.execute(select(PlatformUser).where(PlatformUser.role == "approver"))).scalars().first()
            if u:
                return u
        raise HTTPException(status_code=401, detail="Authentication required. Provide Bearer token.")

    payload = decode_access_token(raw_token)
    jti = str(payload.get("jti") or "")
    if jti:
        revoked = await db.get(RevokedToken, jti)
        if revoked is not None:
            raise HTTPException(status_code=401, detail="Token has been logged out / revoked.")

    user_id = uuid.UUID(str(payload["sub"]))
    user = await db.get(PlatformUser, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Authenticated user not found or inactive.")
    return user


def require_roles(*allowed_roles: str) -> Callable[..., PlatformUser]:
    """Dependency enforcing backend RBAC across viewer, tester, and approver roles."""
    allowed = set(allowed_roles)

    async def _dep(user: PlatformUser = Depends(get_current_user)) -> PlatformUser:
        if user.role not in allowed:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{user.role}' lacks permission for this action. Required role: {sorted(allowed)}.",
            )
        return user

    return _dep
