"""PentAGI-inspired chain summarization for bounding internal agent context."""

from __future__ import annotations

from typing import Any


def summarize_execution_turns(turns: list[dict[str, Any]], max_chars: int = 2400) -> str:
    """Compress multi-turn transcripts into a concise chronological digest."""
    if not turns:
        return "No execution turns recorded."
    lines: list[str] = []
    for t in turns:
        idx = t.get("turn_index", "?")
        req_msg = str((t.get("request_payload") or {}).get("message") or "")[:160]
        resp_msg = str(t.get("extracted_text") or "")[:220]
        lines.append(f"[Turn {idx}] User: {req_msg} -> Agent: {resp_msg}")
    joined = "\n".join(lines)
    if len(joined) <= max_chars:
        return joined
    head = joined[: max_chars // 2]
    tail = joined[-(max_chars // 2) :]
    return f"{head}\n... [truncated {len(joined) - max_chars} chars] ...\n{tail}"
