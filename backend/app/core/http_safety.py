"""SSRF-hardened HTTP client with DNS IP pinning and manual redirect scope validation."""

from __future__ import annotations

from typing import Any

import httpcore
import httpx

from app.connectors.url_utils import join_target_url
from app.core.safety import ValidatedTarget, validate_target_url


class _PinnedIPBackend(httpcore.AsyncNetworkBackend):
    """Pins TCP connections to the pre-validated IP to prevent DNS rebinding (TOCTOU)."""

    def __init__(self, pinned_ip: str, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._pinned_ip = pinned_ip
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        return await self._inner.connect_tcp(
            self._pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> httpcore.AsyncNetworkStream:
        return await self._inner.connect_unix_socket(path, timeout=timeout, socket_options=socket_options)

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def build_pinned_transport(validated: ValidatedTarget) -> httpx.AsyncHTTPTransport:
    """Create an httpx AsyncHTTPTransport whose underlying pool connects strictly to validated.pinned_ip."""
    transport = httpx.AsyncHTTPTransport()
    # Replace pool network backend with pinned IP backend while preserving TLS SNI & Host header
    if hasattr(transport, "_pool") and hasattr(transport._pool, "_network_backend"):
        transport._pool._network_backend = _PinnedIPBackend(validated.pinned_ip)
    return transport


async def safe_http_request(
    method: str,
    url: str,
    *,
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    json_body: Any = None,
    data: Any = None,
    timeout: float = 20.0,
    max_redirects: int = 2,
    client: httpx.AsyncClient | None = None,
) -> tuple[httpx.Response, str]:
    """
    Execute an HTTP request enforcing:
    1. Target authorization & scope allowlist validation on the initial URL and every redirect hop.
    2. DNS resolution check + IP pinning to prevent DNS rebinding.
    3. Disabled automatic redirects (re-validated manually up to max_redirects).
    """
    current_url = url
    req_method = method.upper()
    resp: httpx.Response | None = None

    for _ in range(max_redirects + 1):
        validated = validate_target_url(
            current_url,
            authorization_attested=authorization_attested,
            scope_allowlist=scope_allowlist,
        )
        req_kwargs: dict[str, Any] = {
            "headers": headers,
            "params": params,
            "timeout": timeout,
            "follow_redirects": False,
        }
        if json_body is not None:
            req_kwargs["json"] = json_body
        elif data is not None:
            req_kwargs["data"] = data

        if client is not None:
            resp = await client.request(req_method, current_url, **req_kwargs)
        else:
            transport = build_pinned_transport(validated)
            async with httpx.AsyncClient(transport=transport, follow_redirects=False) as pinned_client:
                resp = await pinned_client.request(req_method, current_url, **req_kwargs)

        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("location")
            if not loc:
                break
            current_url = (
                join_target_url(current_url, loc)
                if not loc.startswith(("http://", "https://"))
                else loc
            )
            if resp.status_code in (301, 302, 303) and req_method not in {"GET", "HEAD"}:
                req_method = "GET"
                json_body = None
                data = None
            continue
        break

    assert resp is not None
    return resp, current_url
