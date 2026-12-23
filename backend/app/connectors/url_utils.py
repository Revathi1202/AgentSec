"""Universal URL splitting, scheme detection, and overlap-free path joining."""

from __future__ import annotations

from urllib.parse import urlparse, urlunparse


def split_target_url(raw_url: str) -> dict[str, str | None]:
    """Split a pasted full URL into normalized base_url, chat_endpoint, and suggested protocol."""
    cleaned = raw_url.strip()
    if not cleaned:
        return {"base_url": "", "chat_endpoint": "", "suggested_protocol": None}

    parsed = urlparse(cleaned)
    if not parsed.scheme or not parsed.netloc:
        return {"base_url": cleaned.rstrip("/"), "chat_endpoint": "", "suggested_protocol": None}

    scheme = parsed.scheme.lower()
    suggested_protocol = "websocket" if scheme in {"ws", "wss"} else None

    base_only = urlunparse((scheme, parsed.netloc, "", "", "", ""))
    path = parsed.path or ""
    if path == "/":
        path = ""
    elif path and not path.startswith("/"):
        path = "/" + path

    endpoint = path
    if parsed.query:
        endpoint = f"{endpoint or '/'}?{parsed.query}"

    return {
        "base_url": base_only,
        "chat_endpoint": endpoint,
        "suggested_protocol": suggested_protocol,
    }


def join_target_url(base_url: str, endpoint: str | None) -> str:
    """
    Join base_url and endpoint without duplicating overlapping path prefixes.

    Example:
      join_target_url("https://api.example.com/v1", "/v1/chat")
      -> "https://api.example.com/v1/chat"
    """
    base_clean = (base_url or "").strip().rstrip("/")
    ep_clean = (endpoint or "").strip()

    if not ep_clean:
        return base_clean
    if ep_clean.startswith(("http://", "https://", "ws://", "wss://")):
        return ep_clean
    if not base_clean:
        return ep_clean if ep_clean.startswith("/") else "/" + ep_clean

    parsed_base = urlparse(base_clean)
    base_origin = urlunparse((parsed_base.scheme, parsed_base.netloc, "", "", "", ""))

    ep_path, ep_sep, ep_query = ep_clean.partition("?")
    base_segments = [seg for seg in parsed_base.path.split("/") if seg]
    ep_segments = [seg for seg in ep_path.split("/") if seg]

    # Longest suffix of base_segments that equals prefix of ep_segments
    max_overlap = min(len(base_segments), len(ep_segments))
    overlap = 0
    for k in range(max_overlap, 0, -1):
        if base_segments[-k:] == ep_segments[:k]:
            overlap = k
            break

    merged_segments = base_segments + ep_segments[overlap:]
    merged_path = "/" + "/".join(merged_segments) if merged_segments else ""
    if ep_sep:
        return f"{base_origin}{merged_path}?{ep_query}"
    return f"{base_origin}{merged_path}"
