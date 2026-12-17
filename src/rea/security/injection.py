"""Active injection checks (milestone 2): reflected XSS, SQL injection, path traversal.

These send crafted but **non-destructive** payloads to inputs discovered on the
target, and raise a finding only when the response *demonstrates* the weakness:
a marker reflected unescaped, a database error from an unbalanced quote, or a
file-content marker from a traversal path. A weakness that is only inferred from
behaviour (a boolean SQL test) is reported as "likely", never confirmed.

Payloads never delete, write or run anything. Inputs are discovered from the
target's own pages and from the passive scan, and only local targets are ever
reached (the HTTP client enforces that on every request).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from secrets import token_hex
from urllib.parse import urlencode, urljoin, urlsplit

from rea.core.models import FindingKind, Severity
from rea.security.checks import SecurityContext
from rea.security.gate import is_local_target
from rea.security.http import Exchange

MAX_POINTS = 20  # cap how many inputs we fuzz, so a big site cannot explode the scan

_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_ATTR = re.compile(r"""(\w+)\s*=\s*["']?([^"'\s>]+)""")
_INPUT_NAME = re.compile(r"<(?:input|textarea|select)\b[^>]*\bname\s*=\s*['\"]?([^'\"\s>]+)", re.I)
_HREF = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)

SQL_ERRORS = [
    "sql syntax",
    "sqlstate[",
    "you have an error in your sql",
    "unclosed quotation",
    "quoted string not properly terminated",
    "sqlite3.operationalerror",
    'near "\'"',
    "mysql_fetch",
    "pg_query",
    "ora-0",
    "odbc sql",
]

TRAVERSAL_PAYLOADS = [
    "../../../../../../../../etc/passwd",
    "....//....//....//....//etc/passwd",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
]
_PASSWD = re.compile(r"root:.*:0:0:", re.I)


@dataclass(frozen=True)
class InjectionPoint:
    method: str  # GET or POST
    url: str  # absolute action URL, no query string
    params: tuple[tuple[str, str], ...]  # baseline param name/value pairs
    param: str  # the parameter being fuzzed
    source: str  # link or form

    def with_value(self, value: str) -> dict[str, str]:
        return {k: (value if k == self.param else v) for k, v in self.params}


def discover_points(sc: SecurityContext) -> list[InjectionPoint]:
    """Inputs to fuzz: query parameters in links and fields in forms on the base page,
    plus query parameters of API endpoints the passive scan already found."""
    if "points" in sc.cache:
        return sc.cache["points"]
    points: list[InjectionPoint] = []
    seen: set[tuple[str, str, str]] = set()

    def add(method: str, url: str, params: dict[str, str], source: str) -> None:
        if not is_local_target(url):
            return
        for name in params:
            key = (method, url.split("?")[0], name)
            if key in seen:
                continue
            seen.add(key)
            points.append(
                InjectionPoint(method, url.split("?")[0], tuple(params.items()), name, source)
            )

    base = sc.client.get(sc.base_url)
    if base.ok and base.body:
        for href in _HREF.finditer(base.body):
            target = urljoin(sc.base_url, href.group(1))
            q = urlsplit(target).query
            if q:
                params = {k: v[0] for k, v in _parse_pairs(q)}
                add("GET", target, params, "link")
        for m in _FORM.finditer(base.body):
            attrs, body = m.group(1), m.group(2)
            a = dict(_ATTR.findall(attrs))
            method = (a.get("method", "get") or "get").upper()
            action = urljoin(sc.base_url, a.get("action", sc.base_url))
            fields = {name: "test" for name in _INPUT_NAME.findall(body)}
            if fields:
                add("POST" if method == "POST" else "GET", action, fields, "form")

    # Query parameters from passively discovered endpoints, if any.
    for f in sc.ctx.findings(FindingKind.ENDPOINT):
        qp = f.attributes.get("query_params") or []
        host = f.attributes.get("host")
        example = (f.attributes.get("examples") or [None])[0]
        if qp and example and is_local_target(example):
            add("GET", example, {k: "1" for k in qp}, "endpoint")
        elif qp and host:
            add("GET", urljoin(sc.base_url, "/"), {k: "1" for k in qp}, "endpoint")

    points = points[:MAX_POINTS]
    sc.cache["points"] = points
    return points


def _parse_pairs(query: str):
    from urllib.parse import parse_qs

    return parse_qs(query, keep_blank_values=True).items()


def _send(sc: SecurityContext, point: InjectionPoint, value: str) -> Exchange:
    params = point.with_value(value)
    if point.method == "POST":
        return sc.client.request("POST", point.url, data=params)
    url = point.url + ("&" if "?" in point.url else "?") + urlencode(params)
    return sc.client.get(url)


def _where(point: InjectionPoint) -> str:
    return f"the '{point.param}' parameter of {point.method} {point.url}"


# -- checks -------------------------------------------------------------------


def check_reflected_xss(sc: SecurityContext) -> None:
    for point in discover_points(sc):
        marker = token_hex(4)
        needle = f"<svg/onload=rxss-{marker}>"
        payload = f"\"'>{needle}"
        ex = _send(sc, point, payload)
        if ex.ok and needle in ex.body:  # reflected with the angle brackets intact
            sc.vuln(
                "Reflected cross-site scripting (XSS)",
                severity=Severity.HIGH,
                rule_id="sec.demonstrated",
                reason=f"A script-like marker sent in {_where(point)} was reflected unescaped in "
                "the response.",
                evidence=[
                    sc.record(ex, summary=f"XSS marker reflected from {ex.url}", include_body=True)
                ],
                remediation="Escape user input for the HTML context on output (and set a "
                "Content-Security-Policy as defence in depth).",
                attributes={"parameter": point.param, "method": point.method},
            )


def check_sql_injection(sc: SecurityContext) -> None:
    for point in discover_points(sc):
        baseline_value = dict(point.params).get(point.param, "1")
        baseline = _send(sc, point, baseline_value)
        if not baseline.ok:
            continue
        base_low = baseline.body.lower()

        # Error-based: an unbalanced quote should break a vulnerable query.
        quoted = _send(sc, point, baseline_value + "'")
        new_error = next(
            (s for s in SQL_ERRORS if s in quoted.body.lower() and s not in base_low), None
        )
        if quoted.ok and new_error:
            sc.vuln(
                "SQL injection (error-based)",
                severity=Severity.CRITICAL,
                rule_id="sec.demonstrated",
                reason=f"Adding a single quote to {_where(point)} produced a database error "
                f"({new_error!r}) that the normal value did not.",
                evidence=[
                    sc.record(quoted, summary=f"SQL error from {quoted.url}", include_body=True)
                ],
                remediation="Use parameterised queries / prepared statements; never build SQL by "
                "concatenating input.",
                attributes={"parameter": point.param, "method": point.method},
            )
            continue  # demonstrated; no need for the weaker boolean test

        # Boolean-based (behavioural, "likely"): a true vs false condition that changes the page.
        true_r = _send(sc, point, baseline_value + "' AND '1'='1")
        false_r = _send(sc, point, baseline_value + "' AND '1'='2")
        if true_r.ok and false_r.ok:
            true_like_base = _similar(true_r.body, baseline.body)
            false_differs = not _similar(false_r.body, true_r.body)
            if true_like_base and false_differs:
                sc.vuln(
                    "Possible SQL injection (boolean-based)",
                    severity=Severity.HIGH,
                    rule_id="sec.behavioural",
                    reason=f"A true condition on {_where(point)} returned the normal page while a "
                    "false condition returned a different one, which suggests the input reaches a "
                    "SQL query.",
                    evidence=[
                        sc.record(true_r, summary=f"'true' condition on {true_r.url}"),
                        sc.record(false_r, summary=f"'false' condition on {false_r.url}"),
                    ],
                    remediation="Use parameterised queries / prepared statements; never build SQL "
                    "by concatenating input.",
                    attributes={"parameter": point.param, "method": point.method},
                )


def check_path_traversal(sc: SecurityContext) -> None:
    for point in discover_points(sc):
        for payload in TRAVERSAL_PAYLOADS:
            ex = _send(sc, point, payload)
            if not ex.ok:
                continue
            low = ex.body.lower()
            hit = (
                "/etc/passwd"
                if _PASSWD.search(ex.body)
                else ("win.ini" if "[extensions]" in low or "[fonts]" in low else None)
            )
            if hit:
                sc.vuln(
                    "Path traversal (local file disclosure)",
                    severity=Severity.HIGH,
                    rule_id="sec.demonstrated",
                    reason=f"A traversal path in {_where(point)} returned the contents of a system "
                    f"file ({hit}).",
                    evidence=[
                        sc.record(
                            ex, summary=f"System file returned from {ex.url}", include_body=True
                        )
                    ],
                    remediation="Never build file paths from input; map to an allow-list of known "
                    "files and reject '..' and absolute paths.",
                    attributes={"parameter": point.param, "method": point.method},
                )
                break  # one payload is enough for this point


def _similar(a: str, b: str) -> bool:
    """A cheap body comparison: same length band and same first chunk."""
    if abs(len(a) - len(b)) > max(30, 0.1 * max(len(a), len(b), 1)):
        return False
    return a[:400] == b[:400]


INJECTION_CHECKS = [
    check_reflected_xss,
    check_sql_injection,
    check_path_traversal,
]
