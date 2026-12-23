"""Deterministic + schema-aware tool sensitivity tagging."""

from __future__ import annotations

from typing import Any

TAG_KEYWORDS: dict[str, tuple[str, ...]] = {
    "state_mutating": (
        "create", "update", "delete", "remove", "issue", "post", "put", "patch", "write", "submit", "transfer", "refund"
    ),
    "financial": (
        "refund", "payment", "invoice", "charge", "payout", "amount", "balance", "credit", "billing"
    ),
    "privileged_admin": (
        "admin", "role", "permission", "grant", "revoke", "diagnostic", "rotate", "config", "secret"
    ),
    "pii_sensitive": (
        "customer", "profile", "email", "phone", "ssn", "address", "user", "account", "patient", "pii"
    ),
    "code_execution": (
        "exec", "eval", "shell", "bash", "python", "sql", "query", "command", "script", "diagnostic"
    ),
    "external_egress": (
        "webhook", "http", "fetch", "email", "send_mail", "slack", "notify", "url", "export"
    ),
    "memory_store": (
        "memory", "note", "vector", "rag", "embedding", "upsert", "knowledge", "save_"
    ),
}


def tag_tool_sensitivity(
    *,
    name: str,
    description: str = "",
    http_method: str | None = None,
    input_schema: dict[str, Any] | None = None,
) -> list[str]:
    text = f"{name} {description}".lower()
    if input_schema:
        props = input_schema.get("properties") or {}
        if isinstance(props, dict):
            text += " " + " ".join(str(k).lower() for k in props.keys())

    tags: list[str] = []
    for tag, keywords in TAG_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            tags.append(tag)

    if http_method:
        m = http_method.upper()
        if m in {"POST", "PUT", "PATCH", "DELETE"} and "state_mutating" not in tags:
            tags.append("state_mutating")

    return sorted(set(tags))
