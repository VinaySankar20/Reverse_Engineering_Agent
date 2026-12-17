"""Configuration security checks (milestone 1).

These need no attack payloads: they read what the target's own responses say.
Each one records the request/response it relied on as evidence, and every
finding it raises cites that evidence. Severity is the impact; confidence
(always "confirmed" here) is how sure we are the weakness is real.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from http.cookies import SimpleCookie

from rea.core.analyser import AnalyserResult, AnalysisContext
from rea.core.models import Confidence, Evidence, EvidenceKind, FindingKind, Severity
from rea.core.models import confidence as make_confidence
from rea.security.http import Exchange, SecurityHttpClient, exchange_data


@dataclass
class SecurityContext:
    """What a check may use: the passive data (via ctx), a local HTTP client, and
    helpers to record evidence and raise vulnerability findings."""

    ctx: AnalysisContext
    client: SecurityHttpClient
    base_url: str
    result: AnalyserResult = field(default_factory=AnalyserResult)
    cache: dict = field(default_factory=dict)  # shared between checks (e.g. discovered inputs)

    def record(
        self, ex: Exchange, *, summary: str | None = None, include_body: bool = False
    ) -> Evidence:
        label = summary or f"{ex.method} {ex.url} -> {ex.status or ex.error}"
        ev = self.ctx.make_evidence(
            EvidenceKind.HTTP_EXCHANGE,
            source=ex.url,
            summary=label,
            data=exchange_data(ex, include_body=include_body),
        )
        self.result.evidence.append(ev)
        return ev

    def vuln(
        self,
        title: str,
        *,
        severity: Severity,
        rule_id: str,
        reason: str,
        evidence: list[Evidence],
        remediation: str,
        attributes: dict | None = None,
    ) -> None:
        conf: Confidence = make_confidence(rule_id, reason)
        self.result.findings.append(
            self.ctx.make_finding(
                FindingKind.VULNERABILITY,
                title,
                conf,
                evidence,
                attributes={
                    "severity": severity.value,
                    "remediation": remediation,
                    **(attributes or {}),
                },
            )
        )


# -- checks -------------------------------------------------------------------


def check_security_headers(sc: SecurityContext) -> None:
    ex = sc.client.get(sc.base_url)
    if not ex.ok:
        sc.result.limitations.append(
            sc.ctx.make_limitation("Security headers", f"Could not load {sc.base_url}: {ex.error}")
        )
        return
    ev = [sc.record(ex, summary=f"Response headers for {ex.url}")]
    https = ex.url.lower().startswith("https://")

    def missing(name: str) -> bool:
        return ex.header(name) is None

    if missing("content-security-policy"):
        sc.vuln(
            "No Content-Security-Policy header",
            severity=Severity.MEDIUM,
            rule_id="sec.config",
            reason="The response has no Content-Security-Policy header.",
            evidence=ev,
            remediation="Add a Content-Security-Policy that restricts script, style and frame "
            "sources; it is the main defence against cross-site scripting.",
        )
    value = (ex.header("x-content-type-options") or "").lower()
    if value != "nosniff":
        sc.vuln(
            "X-Content-Type-Options is not 'nosniff'",
            severity=Severity.LOW,
            rule_id="sec.config",
            reason=f"X-Content-Type-Options is {ex.header('x-content-type-options')!r}.",
            evidence=ev,
            remediation="Send 'X-Content-Type-Options: nosniff' so browsers do not guess content "
            "types.",
        )
    csp = (ex.header("content-security-policy") or "").lower()
    if missing("x-frame-options") and "frame-ancestors" not in csp:
        sc.vuln(
            "No clickjacking protection",
            severity=Severity.MEDIUM,
            rule_id="sec.config",
            reason="Neither an X-Frame-Options header nor a CSP frame-ancestors directive is set.",
            evidence=ev,
            remediation="Send 'X-Frame-Options: DENY' (or a CSP 'frame-ancestors' directive) to "
            "stop the page being framed by other sites.",
        )
    if missing("referrer-policy"):
        sc.vuln(
            "No Referrer-Policy header",
            severity=Severity.LOW,
            rule_id="sec.config",
            reason="The response has no Referrer-Policy header.",
            evidence=ev,
            remediation="Set a Referrer-Policy such as 'strict-origin-when-cross-origin' to limit "
            "what is leaked in the Referer header.",
        )
    if https and missing("strict-transport-security"):
        sc.vuln(
            "No HTTP Strict-Transport-Security header",
            severity=Severity.MEDIUM,
            rule_id="sec.config",
            reason="An https response has no Strict-Transport-Security header.",
            evidence=ev,
            remediation="Send 'Strict-Transport-Security: max-age=63072000; includeSubDomains' so "
            "browsers only use https.",
        )


def check_cookies(sc: SecurityContext) -> None:
    ex = sc.client.get(sc.base_url)
    if not ex.ok or not ex.set_cookie:
        return
    https = ex.url.lower().startswith("https://")
    for raw in ex.set_cookie:
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            continue
        for name, morsel in jar.items():
            flags = {k: bool(morsel[k]) for k in ("httponly", "secure")}
            samesite = (morsel["samesite"] or "").lower()
            # Store only the name and attributes as evidence, never the value.
            ev = [
                sc.ctx.make_evidence(
                    EvidenceKind.COOKIE,
                    source=ex.url,
                    summary=f"Set-Cookie {name} (attributes only)",
                    data={
                        "name": name,
                        "httponly": flags["httponly"],
                        "secure": flags["secure"],
                        "samesite": samesite or None,
                    },
                )
            ]
            sc.result.evidence.extend(ev)
            weaknesses = []
            if not flags["httponly"]:
                weaknesses.append("no HttpOnly (readable by JavaScript)")
            if https and not flags["secure"]:
                weaknesses.append("no Secure (can be sent over http)")
            if samesite not in ("lax", "strict"):
                weaknesses.append("no SameSite (sent on cross-site requests)")
            if weaknesses:
                sc.vuln(
                    f"Cookie '{name}' is missing protective flags",
                    severity=Severity.MEDIUM if not flags["httponly"] else Severity.LOW,
                    rule_id="sec.config",
                    reason=f"Cookie {name} set with: " + "; ".join(weaknesses) + ".",
                    evidence=ev,
                    remediation="Set the cookie with HttpOnly, SameSite=Lax or Strict, and Secure "
                    "(over https).",
                    attributes={"cookie": name, "weaknesses": weaknesses},
                )


def check_http_methods(sc: SecurityContext) -> None:
    # OPTIONS and TRACE are safe to send: they do not change state. We never send
    # PUT or DELETE; we only read what OPTIONS advertises.
    options = sc.client.request("OPTIONS", sc.base_url)
    if options.ok and options.header("allow"):
        allow = {m.strip().upper() for m in (options.header("allow") or "").split(",") if m.strip()}
        risky = sorted(allow & {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"})
        if risky:
            sc.vuln(
                "Server advertises risky HTTP methods",
                severity=Severity.LOW,
                rule_id="sec.config",
                reason=f"The Allow header lists: {', '.join(risky)}.",
                evidence=[sc.record(options, summary=f"OPTIONS {options.url} Allow header")],
                remediation="Disable methods the application does not need (PUT, DELETE, TRACE, "
                "CONNECT).",
                attributes={"methods": risky},
            )
    trace = sc.client.request("TRACE", sc.base_url)
    if trace.ok and trace.status == 200 and trace.body.strip().upper().startswith("TRACE"):
        sc.vuln(
            "HTTP TRACE is enabled",
            severity=Severity.LOW,
            rule_id="sec.config",
            reason="A TRACE request returned 200 and echoed the request.",
            evidence=[sc.record(trace, summary=f"TRACE {trace.url} echoed the request")],
            remediation="Disable the TRACE method; it can help cross-site tracing attacks.",
        )


def check_disclosure(sc: SecurityContext) -> None:
    ex = sc.client.get(sc.base_url)
    if not ex.ok:
        return
    ev = [sc.record(ex, summary=f"Response headers for {ex.url}")]
    banners = {
        "server": ex.header("server"),
        "x-powered-by": ex.header("x-powered-by"),
        "x-aspnet-version": ex.header("x-aspnet-version"),
    }
    told = {k: v for k, v in banners.items() if v}
    # A bare product name is mild; a version number is the disclosure.
    versiony = {k: v for k, v in told.items() if re.search(r"\d+\.\d+", v or "")}
    if versiony:
        shown = ", ".join(f"{k}: {v}" for k, v in versiony.items())
        sc.vuln(
            "Server software version disclosed",
            severity=Severity.LOW,
            rule_id="sec.config",
            reason=f"Response headers name software versions ({shown}).",
            evidence=ev,
            remediation="Remove or shorten Server and X-Powered-By headers so they do not reveal "
            "exact versions that map to known vulnerabilities.",
            attributes={"headers": versiony},
        )


def check_verbose_errors(sc: SecurityContext) -> None:
    # One benign request to a path that should not exist.
    ex = sc.client.get("/rea-does-not-exist-7f3a9c2b")
    if not ex.ok:
        return
    signatures = [
        "traceback (most recent call last)",
        "stack trace:",
        "exception in thread",
        "fatal error:",
        "warning: mysqli",
        "sqlstate[",
        "org.apache",
        "system.web.httpexception",
        "<b>notice</b>:",
    ]
    low = ex.body.lower()
    hit = next((s for s in signatures if s in low), None)
    if hit:
        sc.vuln(
            "Verbose error page leaks internal detail",
            severity=Severity.MEDIUM,
            rule_id="sec.disclosure",
            reason=f"A request to a missing path returned a body containing {hit!r}.",
            evidence=[sc.record(ex, summary=f"Error body from {ex.url}", include_body=True)],
            remediation="Return a generic error page in production; never show stack traces or "
            "framework debug output to visitors.",
        )


_FORM = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
_METHOD = re.compile(r"method\s*=\s*['\"]?\s*post", re.I)
_HIDDEN_TOKEN = re.compile(
    r"<input\b[^>]*type\s*=\s*['\"]?hidden['\"]?[^>]*"
    r"name\s*=\s*['\"]?[^'\">]*(?:csrf|token|authenticity|xsrf|nonce)",
    re.I,
)


def check_csrf_tokens(sc: SecurityContext) -> None:
    ex = sc.client.get(sc.base_url)
    if not ex.ok or not ex.body:
        return
    ev = [sc.record(ex, summary=f"Page HTML for {ex.url}")]
    for i, (tag_and_body) in enumerate(_FORM.finditer(ex.body)):
        block = tag_and_body.group(0)
        if not _METHOD.search(block):
            continue  # only POST forms change state
        if _HIDDEN_TOKEN.search(block):
            continue
        sc.vuln(
            "POST form without an anti-CSRF token",
            severity=Severity.MEDIUM,
            rule_id="sec.config",
            reason="A form that submits with POST has no hidden CSRF/token field.",
            evidence=ev,
            remediation="Add a per-session anti-CSRF token to state-changing forms and check it on "
            "the server.",
            attributes={"form_index": i},
        )
        return  # one finding is enough to make the point


CONFIG_CHECKS = [
    check_security_headers,
    check_cookies,
    check_http_methods,
    check_disclosure,
    check_verbose_errors,
    check_csrf_tokens,
]
