"""A small HTTP client for the security checks.

It wraps httpx and adds the things the checks need and the safety rules the
scanner must keep:

* every request is re-checked by the local-only gate, so a redirect or a
  constructed URL can never leave the local machine;
* the total number of requests is capped, so a check cannot loop forever;
* response bodies are capped in size;
* each exchange is returned in a plain dataclass, and `exchange_data` turns it
  into a dict for Evidence. Masking is applied again at storage, but the client
  never keeps request bodies and only keeps a capped slice of the response.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from rea.security.gate import require_local_target

USER_AGENT = "rea-secscan/0.4 (local security check; +https://github.com/)"
DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_REQUESTS = 300
DEFAULT_MAX_BODY = 200_000


class RequestBudgetError(RuntimeError):
    """Raised when a scan has used its whole request budget."""


@dataclass
class Exchange:
    method: str
    url: str
    status: int | None = None
    reason: str = ""
    response_headers: dict[str, str] = field(default_factory=dict)
    set_cookie: list[str] = field(default_factory=list)
    body: str = ""
    truncated: bool = False
    elapsed_ms: int = 0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None

    def header(self, name: str) -> str | None:
        return self.response_headers.get(name.lower())


class SecurityHttpClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        max_body: int = DEFAULT_MAX_BODY,
    ) -> None:
        self.base_url = require_local_target(base_url)
        self.max_requests = max_requests
        self.max_body = max_body
        self.count = 0
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,  # we inspect redirects ourselves; never auto-follow off-host
            headers={"User-Agent": USER_AGENT},
            trust_env=False,  # ignore system proxies: stay on the local machine
        )

    def __enter__(self) -> SecurityHttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def resolve(self, path_or_url: str) -> str:
        return urljoin(self.base_url, path_or_url)

    def request(self, method: str, path_or_url: str, **kw: object) -> Exchange:
        url = self.resolve(path_or_url)
        require_local_target(url)  # the per-request gate: never leaves local
        if self.count >= self.max_requests:
            raise RequestBudgetError(
                f"security scan stopped after {self.max_requests} requests (budget reached)"
            )
        self.count += 1
        try:
            resp = self._client.request(method, url, **kw)  # type: ignore[arg-type]
        except httpx.HTTPError as exc:
            return Exchange(method=method.upper(), url=url, error=f"{type(exc).__name__}: {exc}")
        body = resp.text or ""
        truncated = len(body) > self.max_body
        return Exchange(
            method=method.upper(),
            url=url,
            status=resp.status_code,
            reason=resp.reason_phrase,
            response_headers={k.lower(): v for k, v in resp.headers.items()},
            set_cookie=resp.headers.get_list("set-cookie"),
            body=body[: self.max_body],
            truncated=truncated,
            elapsed_ms=int(resp.elapsed.total_seconds() * 1000),
        )

    def get(self, path_or_url: str, **kw: object) -> Exchange:
        return self.request("GET", path_or_url, **kw)


def exchange_data(ex: Exchange, *, include_body: bool = False, body_chars: int = 600) -> dict:
    """A dict describing an exchange, for Evidence.data. Storage masks it again."""
    data: dict[str, object] = {
        "method": ex.method,
        "url": ex.url,
        "status": ex.status,
        "response_headers": ex.response_headers,
    }
    if ex.set_cookie:
        data["set_cookie"] = ex.set_cookie
    if ex.error:
        data["error"] = ex.error
    if include_body and ex.body:
        snippet = ex.body[:body_chars]
        data["body_excerpt"] = snippet + ("…" if len(ex.body) > body_chars else "")
    return data
