"""More active injection checks (milestone 3): command injection, SSTI, open
redirect and CRLF/header injection.

Like the other injection checks, they fuzz inputs discovered on the target with
benign, non-destructive payloads and raise a finding only when the response
demonstrates the weakness: an echoed marker (command injection), an evaluated
expression (template injection), an off-site redirect (open redirect), or an
injected response header (CRLF). Local targets only; the HTTP client enforces
that on every request.
"""

from __future__ import annotations

from secrets import token_hex
from urllib.parse import urlsplit

from rea.core.models import Severity
from rea.security.checks import SecurityContext
from rea.security.injection import _send, _where, discover_points

# Parameter names that commonly control a redirect; open redirect is tested only there.
REDIRECT_PARAMS = {
    "next",
    "url",
    "redirect",
    "redir",
    "return",
    "returnurl",
    "return_url",
    "dest",
    "destination",
    "continue",
    "go",
    "to",
}
_OPEN_REDIRECT_HOST = "rea-open-redirect.example"


# Command injection is proven by shell *arithmetic*: 54709 * 3 = 164127, a value
# that only appears if the shell ran it, never from mere reflection of the payload.
_CI_EXPR = "$((54709*3))"
_CI_NEEDLE = "164127"


def check_command_injection(sc: SecurityContext) -> None:
    for point in discover_points(sc):
        baseline = dict(point.params).get(point.param, "")
        for sep in ("; echo ", "| echo ", "&& echo ", "`echo ", "$(echo "):
            ex = _send(sc, point, f"{baseline}{sep}{_CI_EXPR}")
            # The computed result only appears if the shell ran it; reflection shows the
            # literal expression instead, so the needle alone proves execution.
            if ex.ok and _CI_NEEDLE in ex.body:
                sc.vuln(
                    "Command injection",
                    severity=Severity.CRITICAL,
                    rule_id="sec.demonstrated",
                    reason=f"A shell command injected into {_where(point)} ran: the server "
                    f"returned {_CI_NEEDLE}, the computed result of an injected echo.",
                    evidence=[
                        sc.record(
                            ex, summary=f"Injected command output from {ex.url}", include_body=True
                        )
                    ],
                    remediation="Never pass input to a shell. Call programs with an argument list "
                    "(no shell), and validate input against an allow-list.",
                    attributes={"parameter": point.param, "method": point.method},
                )
                break


def check_ssti(sc: SecurityContext) -> None:
    # 31337 * 2 = 62674, a product unlikely to appear by chance.
    needle = "62674"
    for point in discover_points(sc):
        for payload in ("rea{{31337*2}}", "rea${31337*2}", "rea#{31337*2}"):
            ex = _send(sc, point, payload)
            if ex.ok and needle in ex.body:
                sc.vuln(
                    "Server-side template injection",
                    severity=Severity.HIGH,
                    rule_id="sec.demonstrated",
                    reason=f"A template expression injected into {_where(point)} was evaluated "
                    f"(the server returned {needle} for 31337*2).",
                    evidence=[
                        sc.record(
                            ex,
                            summary=f"Template expression evaluated at {ex.url}",
                            include_body=True,
                        )
                    ],
                    remediation="Do not put user input into templates. Render with a fixed "
                    "template and pass input only as escaped data.",
                    attributes={"parameter": point.param, "method": point.method},
                )
                break


def check_open_redirect(sc: SecurityContext) -> None:
    for point in discover_points(sc):
        if point.param.lower() not in REDIRECT_PARAMS:
            continue
        payload = f"https://{_OPEN_REDIRECT_HOST}/"
        ex = _send(sc, point, payload)
        location = ex.header("location") or ""
        if (
            ex.status in (301, 302, 303, 307, 308)
            and urlsplit(location).netloc == _OPEN_REDIRECT_HOST
        ):
            sc.vuln(
                "Open redirect",
                severity=Severity.MEDIUM,
                rule_id="sec.demonstrated",
                reason=f"{_where(point)} redirected to an external site supplied in the request "
                f"({location}).",
                evidence=[sc.record(ex, summary=f"Off-site redirect from {ex.url}")],
                remediation="Redirect only to an allow-list of paths, or to relative paths; never "
                "to a full URL taken from input.",
                attributes={"parameter": point.param, "method": point.method},
            )


def check_crlf_injection(sc: SecurityContext) -> None:
    for point in discover_points(sc):
        header = f"x-rea-crlf-{token_hex(3)}"
        baseline = dict(point.params).get(point.param, "en")
        payload = f"{baseline}\r\n{header}: injected"
        ex = _send(sc, point, payload)
        if ex.ok and ex.header(header) is not None:
            sc.vuln(
                "CRLF / HTTP response header injection",
                severity=Severity.HIGH,
                rule_id="sec.demonstrated",
                reason=f"A newline-separated header injected into {_where(point)} appeared as a "
                "real response header.",
                evidence=[sc.record(ex, summary=f"Injected response header from {ex.url}")],
                remediation="Strip or reject CR and LF in values that reach response headers; use "
                "a framework API that encodes header values.",
                attributes={"parameter": point.param, "method": point.method},
            )


ADVANCED_CHECKS = [
    check_command_injection,
    check_ssti,
    check_open_redirect,
    check_crlf_injection,
]
