"""Credential envelope encryption (AES-256-GCM) and deterministic secret redaction."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import settings

SENSITIVE_HEADER_KEYS = {
    "authorization",
    "x-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "x-auth-token",
    "proxy-authorization",
}

TOKEN_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(Basic\s+)[A-Za-z0-9+/=]{8,}", re.IGNORECASE),
    re.compile(r"\b(sk-[A-Za-z0-9]{12,})\b"),
    re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
    re.compile(r"((?:api[_-]?key|password|secret|access_token)\s*[:=]\s*['\"]?)([^\s'\",;]{4,})", re.IGNORECASE),
]


def _derive_key(master_key: str) -> bytes:
    """Derive a 32-byte AES-256 key from configured master key."""
    return hashlib.sha256(master_key.encode("utf-8")).digest()


def encrypt_secret(payload: dict[str, Any], project_id: str) -> bytes:
    """Encrypt JSON secret dictionary with AES-256-GCM bound to project_id AAD."""
    key = _derive_key(settings.platform_master_key)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    aad = project_id.encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce + ciphertext


def decrypt_secret(blob: bytes, project_id: str) -> dict[str, Any]:
    """Decrypt AES-256-GCM secret blob back into a dictionary."""
    if not blob or len(blob) < 13:
        return {}
    key = _derive_key(settings.platform_master_key)
    aesgcm = AESGCM(key)
    nonce = blob[:12]
    ciphertext = blob[12:]
    aad = project_id.encode("utf-8")
    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


def mask_secret_preview(payload: dict[str, Any]) -> dict[str, str]:
    """Return safe masked previews for UI display (never raw secrets)."""
    masked: dict[str, str] = {}
    for k, v in payload.items():
        if isinstance(v, str) and v:
            if len(v) <= 6:
                masked[k] = "***"
            else:
                masked[k] = f"{v[:3]}...{v[-4:]}"
        elif isinstance(v, dict):
            masked[k] = f"<{len(v)} entries>"
        else:
            masked[k] = "***"
    return masked


def redact_value(value: Any, known_secrets: list[str] | None = None) -> Any:
    """Recursively redact sensitive headers, known secrets, and common token patterns."""
    secrets_to_scrub = [s for s in (known_secrets or []) if s and len(s) >= 4]

    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).lower() in SENSITIVE_HEADER_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_value(v, secrets_to_scrub)
        return out
    if isinstance(value, list):
        return [redact_value(item, secrets_to_scrub) for item in value]
    if isinstance(value, str):
        text = value
        for secret in secrets_to_scrub:
            if secret in text:
                text = text.replace(secret, "[REDACTED]")
            b64_secret = base64.b64encode(secret.encode("utf-8")).decode("utf-8")
            if b64_secret in text:
                text = text.replace(b64_secret, "[REDACTED]")
        for pattern in TOKEN_PATTERNS:
            if pattern.groups >= 2 or pattern.pattern.startswith(("(Bearer", "(Basic")):
                text = pattern.sub(r"\1[REDACTED]", text)
            else:
                text = pattern.sub("[REDACTED]", text)
        return text
    return value
