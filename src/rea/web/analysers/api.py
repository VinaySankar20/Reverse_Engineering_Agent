"""Services (grouped by domain) and API endpoints (similar URLs merged).

GET /api/users/123 and GET /api/users/456  ->  GET /api/users/{id}
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage, register
from rea.core.masking import is_slug
from rea.core.models import (
    Evidence,
    EvidenceKind,
    Finding,
    FindingKind,
    RelationshipType,
    TargetKind,
    confidence,
)
from rea.web.shapes import merge_shapes
from rea.web.urls import host_of, site_of

API_RESOURCE_TYPES = {"xhr", "fetch", "eventsource", "websocket"}
MAX_EVIDENCE = 20

_MASKED = re.compile(r"\[MASKED:(\w+)\]")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_HEX = re.compile(r"[0-9a-f]{12,}", re.I)
_TOKENISH = re.compile(r"(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{16,}")


def path_template(path: str) -> str:
    """Replace the variable parts of a URL path with placeholders."""
    out = []
    for raw in path.split("/"):
        seg = unquote(raw)
        if not seg:
            out.append(seg)
        elif m := _MASKED.fullmatch(seg):
            out.append("{" + m[1] + "}")
        elif seg.isdigit():
            out.append("{id}")
        elif _UUID.fullmatch(seg):
            out.append("{uuid}")
        elif _DATE.fullmatch(seg):
            out.append("{date}")
        elif _HEX.fullmatch(seg):
            out.append("{hash}")
        elif _TOKENISH.fullmatch(seg) and not is_slug(seg):
            out.append("{token}")
        else:
            out.append(seg)
    return "/".join(out) or "/"


def endpoint_key(method: str, url: str) -> tuple[str, str, str, tuple[str, ...]]:
    parts = urlsplit(url)
    params = tuple(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}))
    return method.upper(), (parts.hostname or "").lower(), path_template(parts.path), params


def is_api_call(d: dict[str, Any]) -> bool:
    if d.get("is_navigation"):
        return False
    mime = d.get("mime") or ""
    return (
        d.get("resource_type") in API_RESOURCE_TYPES
        or "json" in mime
        or str(d.get("method", "GET")).upper() not in ("GET", "HEAD", "OPTIONS")
    )


def _auth_scheme(d: dict[str, Any]) -> str | None:
    value = (d.get("request_headers") or {}).get("authorization")
    if not value:
        return None
    first = str(value).split(" ", 1)[0]
    return first if not first.startswith("[MASKED") else "present (scheme hidden)"


def _merged_shape(shapes: list[Any]) -> Any:
    shapes = [s for s in shapes if s is not None]
    if not shapes:
        return None
    merged = shapes[0]
    for s in shapes[1:]:
        merged = merge_shapes(merged, s)
    return merged


@register
class ApiAnalyser(Analyser):
    name = "web.api"
    version = "0.2.0"  # behaviour changed after the first public-site scan
    stage = Stage.ANALYSE
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        result = AnalyserResult()
        requests = ctx.evidence(EvidenceKind.REQUEST)
        home_site = site_of(host_of(ctx.target.locator))

        services = self._services(ctx, requests, home_site)
        result.findings.extend(services.values())

        groups: dict[tuple[str, str, str, tuple[str, ...]], list[Evidence]] = defaultdict(list)
        for ev in requests:
            if is_api_call(ev.data) and ev.data.get("url"):
                groups[endpoint_key(ev.data["method"], ev.data["url"])].append(ev)

        for (method, host, template, params), evs in sorted(groups.items()):
            finding = self._endpoint(ctx, method, host, template, params, evs, home_site)
            result.findings.append(finding)
            service = services.get(site_of(host))
            if service:
                result.relationships.append(
                    ctx.make_relationship(
                        finding,
                        service,
                        RelationshipType.PART_OF,
                        confidence("observed.direct", f"{host} belongs to {site_of(host)}"),
                        [evs[0]],
                    )
                )

        if not groups:
            result.limitations.append(
                ctx.make_limitation(
                    "API calls",
                    "No API-style requests (fetch/XHR or JSON) were seen while loading the pages. "
                    "The site may load data only after user actions, which rea never performs.",
                )
            )
        result.limitations.append(
            ctx.make_limitation(
                "API coverage",
                "Only API calls made while pages loaded were seen. Calls triggered by clicks, "
                "logins or form submissions are not observed, by design.",
            )
        )
        return result

    def _services(
        self, ctx: AnalysisContext, requests: list[Evidence], home_site: str
    ) -> dict[str, Finding]:
        by_site: dict[str, list[Evidence]] = defaultdict(list)
        for ev in requests:
            host = ev.data.get("host") or host_of(ev.data.get("url", ""))
            if host:
                by_site[site_of(host)].append(ev)
        out: dict[str, Finding] = {}
        for site, evs in sorted(by_site.items()):
            first_party = site == home_site
            hosts = sorted({e.data.get("host") for e in evs if e.data.get("host")})
            types = Counter(e.data.get("resource_type") for e in evs)
            # Prefer evidence that covers each host and resource type.
            sample: list[Evidence] = []
            seen: set[tuple[Any, Any]] = set()
            for e in evs:
                key = (e.data.get("host"), e.data.get("resource_type"))
                if key not in seen:
                    seen.add(key)
                    sample.append(e)
            sample = (sample + [e for e in evs if e not in sample])[:MAX_EVIDENCE]
            party = "first party" if first_party else "third party"
            out[site] = ctx.make_finding(
                FindingKind.SERVICE,
                site,
                confidence(
                    "observed.direct",
                    f"{len(evs)} request(s) to {', '.join(hosts)} were observed ({party}).",
                ),
                sample,
                attributes={
                    "party": party,
                    "first_party": first_party,
                    "site": site,
                    "hosts": hosts,
                    "request_count": len(evs),
                    "resource_types": dict(types),
                    "methods": sorted({e.data.get("method") for e in evs}),
                },
            )
        return out

    def _endpoint(
        self,
        ctx: AnalysisContext,
        method: str,
        host: str,
        template: str,
        params: tuple[str, ...],
        evs: list[Evidence],
        home_site: str,
    ) -> Finding:
        data = [e.data for e in evs]
        first_party = site_of(host) == home_site
        mimes = sorted({d.get("mime") for d in data if d.get("mime")})
        durations = [d["duration_ms"] for d in data if d.get("duration_ms") is not None]
        style = (
            "graphql"
            if "graphql" in template.lower()
            else "json"
            if any("json" in m for m in mimes)
            else "other"
        )
        req_shape = _merged_shape([(d.get("request_body_shape") or {}).get("shape") for d in data])
        resp_shape = _merged_shape(
            [(d.get("response_body_shape") or {}).get("shape") for d in data]
        )
        title = f"{method} {template}" + ("" if first_party else f" ({host})")
        query = f"?{'&'.join(params)}" if params else ""
        distinct = sorted({d["url"] for d in data})
        reason = f"Seen {len(evs)} time(s) in network traffic"
        if len(distinct) > 1:
            reason += f"; {len(distinct)} different URLs merged into one pattern"
        return ctx.make_finding(
            FindingKind.ENDPOINT,
            title,
            confidence("observed.direct", reason + "."),
            evs[:MAX_EVIDENCE],
            attributes={
                "method": method,
                "host": host,
                "first_party": first_party,
                "path_template": template,
                "query_params": list(params),
                "pattern": f"{template}{query}",
                "examples": distinct[:5],
                "count": len(evs),
                "statuses": sorted({d.get("status") for d in data if d.get("status") is not None}),
                "mimes": mimes,
                "style": style,
                "auth_schemes": sorted({a for d in data if (a := _auth_scheme(d))}),
                "avg_duration_ms": round(sum(durations) / len(durations), 1) if durations else None,
                "request_shape": req_shape,
                "response_shape": resp_shape,
                "resource_types": sorted({d.get("resource_type") for d in data}),
            },
        )


@register
class SourceMapAnalyser(Analyser):
    name = "web.sourcemaps"
    version = "0.2.0"  # behaviour changed after the first public-site scan
    stage = Stage.ANALYSE
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        result = AnalyserResult()
        by_map: dict[str, list[Evidence]] = defaultdict(list)
        for ev in ctx.evidence(EvidenceKind.SOURCEMAP_REF):
            by_map[ev.data.get("map_url", "")].append(ev)
        for map_url, evs in sorted(by_map.items()):
            name = map_url.rsplit("/", 1)[-1] if "/" in map_url else map_url
            result.findings.append(
                ctx.make_finding(
                    FindingKind.EXPOSURE,
                    f"Source map linked: {name}",
                    confidence(
                        "observed.direct",
                        f"{evs[0].data.get('script')} links to it ({evs[0].data.get('via')}).",
                    ),
                    evs,
                    attributes={
                        "map_url": map_url,
                        "scripts": sorted({e.data.get("script") for e in evs}),
                        "via": sorted({e.data.get("via") for e in evs}),
                        "downloaded": False,
                        "note": "Public source maps can reveal original source code. "
                        "rea recorded the link only and did not download it.",
                    },
                )
            )
        return result
