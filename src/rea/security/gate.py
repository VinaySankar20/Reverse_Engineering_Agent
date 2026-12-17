"""The local-only gate: active security checks may run against local targets only.

Allowed: the loopback addresses (127.0.0.0/8 and ::1), the name ``localhost``,
and any name ending ``.localhost`` or ``.test`` (reserved by RFC 6761/2606 for
local and testing use and never resolvable on the public internet).

Everything else is refused. There is deliberately no flag, environment variable
or argument that turns this off: the active scanner would be unsafe, and
unauthorised, pointed at a site you do not control, so it simply will not.

The gate is enforced twice: once before a scan starts (clear error to the user)
and again inside the HTTP client on every single request (so a redirect or a
constructed scan can never reach a non-local host).
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

LOCAL_NAMES = frozenset({"localhost"})
LOCAL_SUFFIXES = (".localhost", ".test")


class LocalTargetError(ValueError):
    """Raised when a security scan is asked to touch a non-local target."""


def _hostname_is_local(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    if host in LOCAL_NAMES or host.endswith(LOCAL_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback  # 127.0.0.0/8 and ::1


def is_local_target(url: str) -> bool:
    """True if ``url`` is an http(s) URL whose host is local."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    return _hostname_is_local(parts.hostname)


def require_local_target(url: str) -> str:
    """Return the cleaned URL if it is local, else raise LocalTargetError.

    This is the single choke point. Call it before a scan and on every request.
    """
    cleaned = url.strip()
    try:
        parts = urlsplit(cleaned)
    except ValueError as exc:
        raise LocalTargetError(f"Not a valid URL: {url!r}") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise LocalTargetError("Give a full http(s) URL, for example http://127.0.0.1:8000/")
    if not _hostname_is_local(parts.hostname):
        raise LocalTargetError(
            f"The security scanner only runs against local targets, not {parts.hostname!r}. "
            "Allowed: 127.0.0.1, localhost, and names ending .localhost or .test. "
            "Active scanning of a site you do not control is unsafe and is not permitted."
        )
    return cleaned
