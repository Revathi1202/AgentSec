"""Authentication (login, logout, current user) and Approver RBAC user management endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event
from app.core.auth import (
    VALID_ROLES,
    create_access_token,
    decode_access_token,
    ensure_default_users,
    get_current_user,
    hash_password,
    require_roles,
    verify_password,
)
from app.database import get_db
from app.models.roadmap import PlatformUser, RevokedToken

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3)
    password: str = Field(..., min_length=1)


class CreateUserRequest(BaseModel):
    email: str = Field(..., min_length=3)
    full_name: str = Field(..., min_length=1)
    role: str = Field(default="tester")
    password: str = Field(..., min_length=6)


def _user_dict(u: PlatformUser) -> dict[str, Any]:
    return {
        "id": str(u.id),
        "email": u.email,
        "full_name": u.full_name,
        "role": u.role,
        "is_active": u.is_active,
        "created_at": u.created_at.isoformat(),
    }


@router.post("/login")
async def login(payload: LoginRequest, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    await ensure_default_users(db)
    res = await db.execute(select(PlatformUser).where(PlatformUser.email == payload.email.strip().lower()))
    user = res.scalars().first()
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    token = create_access_token(user)
    await record_audit_event(
        db,
        project_id=None,
        actor=user.email,
        action_type="user_login",
        details={"role": user.role},
    )
    await db.commit()
    return {"access_token": token, "token_type": "bearer", "user": _user_dict(user)}


@router.post("/logout")
async def logout(
    authorization: str | None = Header(default=None),
    user: PlatformUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    if authorization and authorization.lower().startswith("bearer "):
        raw_token = authorization.split(" ", 1)[1].strip()
        decoded = decode_access_token(raw_token)
        jti = str(decoded.get("jti") or "")
        exp = datetime.fromtimestamp(int(decoded["exp"]), tz=timezone.utc)
        if jti and await db.get(RevokedToken, jti) is None:
            db.add(RevokedToken(jti=jti, expires_at=exp))
    await record_audit_event(db, project_id=None, actor=user.email, action_type="user_logout", details={"role": user.role})
    await db.commit()
    return {"status": "logged_out"}


@router.get("/me")
async def get_me(user: PlatformUser = Depends(get_current_user)) -> dict[str, Any]:
    return _user_dict(user)


@router.get("/users")
async def list_users(
    _approver: PlatformUser = Depends(require_roles("approver")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    await ensure_default_users(db)
    res = await db.execute(select(PlatformUser).order_by(PlatformUser.created_at.asc()))
    return [_user_dict(u) for u in res.scalars().all()]


@router.post("/users", status_code=201)
async def create_user(
    payload: CreateUserRequest,
    approver: PlatformUser = Depends(require_roles("approver")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    role = payload.role.strip().lower()
    if role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail=f"Invalid role '{role}'. Must be one of {sorted(VALID_ROLES)}.")
    email = payload.email.strip().lower()
    existing = (await db.execute(select(PlatformUser).where(PlatformUser.email == email))).scalars().first()
    if existing:
        raise HTTPException(status_code=409, detail="User with that email already exists.")
    u = PlatformUser(
        email=email,
        full_name=payload.full_name.strip(),
        role=role,
        password_hash=hash_password(payload.password),
        is_active=True,
    )
    db.add(u)
    await record_audit_event(
        db,
        project_id=None,
        actor=approver.email,
        action_type="user_created",
        details={"new_user_email": email, "role": role},
    )
    await db.commit()
    await db.refresh(u)
    return _user_dict(u)
