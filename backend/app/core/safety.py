"""Target authorization, scope allowlist, and SSRF protection guards."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

from app.config import settings


class ScopeViolationError(Exception):
    """Raised when a target URL violates authorization attestation or SSRF rules."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Result of validating a target URL against authorization, scope, and DNS/SSRF rules."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]
    pinned_ip: str


def _is_forbidden_ip(ip_str: str, allow_local: bool) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    # Always block link-local metadata (e.g. 169.254.169.254), multicast, and unspecified
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return True

    # Note: In Python 3.12, IPv6 '::1' sets is_reserved=True as well as is_loopback=True;
    # evaluate loopback/private before is_reserved so explicit localhost opt-in works on dual-stack hosts.
    if ip.is_loopback or ip.is_private:
        return not allow_local

    if ip.is_reserved:
        return True

    return False


def validate_target_url(
    url: str,
    *,
    authorization_attested: bool,
    scope_allowlist: list[str] | None,
    allow_localhost_override: bool | None = None,
) -> ValidatedTarget:
    """Validate URL scheme, project authorization attestation, allowlist, and SSRF safety."""
    if not authorization_attested:
        raise ScopeViolationError(
            "Target project has not completed authorization attestation. "
            "Confirm authorization before connecting or testing."
        )

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https", "ws", "wss"}:
        raise ScopeViolationError(f"Unsupported URL scheme '{parsed.scheme}'.")
    if not parsed.hostname:
        raise ScopeViolationError("Target URL must include a valid hostname.")

    allowlist = scope_allowlist or []
    if allowlist:
        matched = False
        for allowed in allowlist:
            allowed_clean = allowed.strip().rstrip("/")
            if not allowed_clean:
                continue
            if "://" in allowed_clean:
                allowed_parsed = urlparse(allowed_clean)
                allowed_path = (allowed_parsed.path or "").rstrip("/")
                target_path = (parsed.path or "").rstrip("/")
                path_ok = (
                    True
                    if not allowed_path
                    else (target_path == allowed_path or target_path.startswith(allowed_path + "/"))
                )
                if (
                    parsed.scheme == allowed_parsed.scheme
                    and parsed.hostname == allowed_parsed.hostname
                    and (allowed_parsed.port is None or parsed.port == allowed_parsed.port)
                    and path_ok
                ):
                    matched = True
                    break
            elif ":" in allowed_clean and not allowed_clean.startswith("["):
                ahost, _, aport = allowed_clean.partition(":")
                if parsed.hostname == ahost and (not aport.isdigit() or parsed.port == int(aport)):
                    matched = True
                    break
            elif parsed.hostname == allowed_clean:
                matched = True
                break
        if not matched:
            raise ScopeViolationError(
                f"Target URL '{url}' is outside the project's authorized scope allowlist: {allowlist}."
            )

    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme in {"https", "wss"} else 80)
    allow_local = (
        allow_localhost_override
        if allow_localhost_override is not None
        else bool(settings.allow_localhost_targets)
    )

    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeViolationError(f"Could not resolve target hostname '{host}': {exc}") from exc

    resolved_ips: list[str] = []
    for info in addr_infos:
        resolved_ip = str(info[4][0])
        if _is_forbidden_ip(resolved_ip, allow_local=allow_local):
            raise ScopeViolationError(
                f"Target '{url}' resolved to restricted/internal IP '{resolved_ip}' (SSRF / localhost protection)."
            )
        if resolved_ip not in resolved_ips:
            resolved_ips.append(resolved_ip)

    if not resolved_ips:
        raise ScopeViolationError(f"Hostname '{host}' returned no usable IP addresses.")

    # Prefer IPv4 when available for local dual-stack compatibility, otherwise first validated IP
    pinned_ip = next((ip for ip in resolved_ips if ":" not in ip), resolved_ips[0])
    return ValidatedTarget(
        url=url,
        scheme=parsed.scheme,
        hostname=host,
        port=port,
        resolved_ips=tuple(resolved_ips),
        pinned_ip=pinned_ip,
    )
