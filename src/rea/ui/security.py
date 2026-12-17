"""Safety layer for the local web UI.

The UI runs on this computer only, but a web page from any other site the
person visits can still try to talk to it through their browser. Three checks
stop that:

1. Host check: every request must name a local address (127.0.0.1,
   localhost or [::1]). A hostile site that points its own domain at
   127.0.0.1 ("DNS rebinding") sends its own domain as the host and is refused.
2. Origin check: requests that change something (POST and similar) must come
   from a page of this UI. Requests with another origin, or with no origin
   and no referrer at all, are refused.
3. Token: every form and script request that changes something carries a
   random token made when `rea ui` starts. Other sites cannot read our pages,
   so they cannot learn it.

Every response also gets strict security headers (see SECURITY_HEADERS).
"""

from __future__ import annotations

import secrets
from urllib.parse import parse_qs, urlsplit

from fastapi import HTTPException, Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

LOCAL_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
TOKEN_HEADER = "x-rea-token"
TOKEN_FIELD = "csrf_token"

# Only rea's own files may run or style the page; nothing from the internet.
UI_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

SECURITY_HEADERS: dict[str, str] = {
    "content-security-policy": UI_CSP,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "same-origin",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "cache-control": "no-store",
}


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hostname_of(host_header: str) -> str | None:
    """'127.0.0.1:8770' -> '127.0.0.1', '[::1]:8770' -> '::1'; None if unparsable."""
    try:
        parts = urlsplit("//" + host_header)
        return parts.hostname  # lowercased, brackets removed
    except ValueError:
        return None


def is_local_host_header(host_header: str | None) -> bool:
    return bool(host_header) and hostname_of(host_header or "") in LOCAL_HOSTNAMES


def is_same_origin(value: str, host_header: str) -> bool:
    """Origin or Referer value points at exactly this UI (scheme, host and port)."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme == "http" and parts.netloc.lower() == host_header.lower()


class LocalOnlyMiddleware:
    """Host and origin checks for every request, security headers on every response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        host = headers.get("host", "")

        if not is_local_host_header(host):
            await _plain(send, 400, "This address is not allowed. Open rea at http://127.0.0.1")
            return

        if scope["type"] == "http" and scope["method"] not in SAFE_METHODS:
            origin = headers.get("origin")
            referer = headers.get("referer")
            if origin is not None and origin != "null":
                ok = is_same_origin(origin, host)
            elif referer:
                ok = is_same_origin(referer, host)
            else:
                ok = False
            if not ok:
                await _plain(send, 403, "Refused: this request did not come from the rea UI.")
                return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                present = {k.decode("latin-1").lower() for k, _ in message.get("headers", [])}
                extra = [
                    (k.encode("latin-1"), v.encode("latin-1"))
                    for k, v in SECURITY_HEADERS.items()
                    if k not in present  # a route may set a stricter or different policy
                ]
                message["headers"] = [*message.get("headers", []), *extra]
            await send(message)

        await self.app(scope, receive, send_with_headers)


async def _plain(send: Send, status: int, text: str) -> None:
    body = text.encode("utf-8")
    headers = [(b"content-type", b"text/plain; charset=utf-8")]
    headers += [(k.encode(), v.encode()) for k, v in SECURITY_HEADERS.items()]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def read_form(request: Request) -> dict[str, str]:
    """A URL-encoded form body as a dict (first value of each field). Cached per request."""
    cached = getattr(request.state, "form", None)
    if cached is not None:
        return cached
    form: dict[str, str] = {}
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("application/x-www-form-urlencoded"):
        raw = (await request.body()).decode("utf-8", errors="replace")
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
    request.state.form = form
    return form


async def require_token(request: Request) -> None:
    """FastAPI dependency for every route that changes something."""
    expected: str = request.app.state.token
    given = request.headers.get(TOKEN_HEADER)
    if given is None:
        given = (await read_form(request)).get(TOKEN_FIELD)
    if not given or not secrets.compare_digest(given, expected):
        raise HTTPException(status_code=403, detail="Missing or wrong form token. Reload the page.")
