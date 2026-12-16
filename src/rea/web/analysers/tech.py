"""Technology detection: match fingerprint patterns against stored evidence.

Every detection cites the exact evidence that matched (a header, a script URL,
a JS global ...). Technologies that are only *implied* by the fingerprint data
cite their parent's evidence and score lower; implied backend technologies
(databases, languages, servers ...) are always guesses.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage, register
from rea.core.models import (
    Evidence,
    EvidenceKind,
    Finding,
    FindingKind,
    RelationshipType,
    TargetKind,
    confidence,
)
from rea.fingerprints import (
    FingerprintDB,
    FingerprintsMissingError,
    Pattern,
    Technology,
    load_installed,
    resolve_version,
)
from rea.web.analysers.rules import FP_COOKIE_NAME_ONLY, FP_IMPLIED, FP_MATCH

# Categories (as named in webappanalyzer's categories.json) that describe the hidden
# server side. A technology in one of these is a guess unless it was seen directly.
BACKEND_CATEGORIES = frozenset(
    {
        "Caching",
        "CI",
        "Containers",
        "Database managers",
        "Databases",
        "Development",
        "Hosting",
        "Hosting panels",
        "IaaS",
        "Load balancers",
        "Media servers",
        "Network storage",
        "Operating systems",
        "PaaS",
        "Programming languages",
        "Reverse proxies",
        "Search engines",
        "Web frameworks",
        "Web server extensions",
        "Web servers",
    }
)
MAX_EVIDENCE = 15
# Evidence that comes from the site's own responses about itself. Anything else
# (text inside scripts or HTML, script URLs, DOM, JS globals) is an indirect clue.
DIRECT_FIELDS = frozenset({"headers", "cookies", "meta", "url"})
MSG_UNSUPPORTED = (
    "have fingerprint checks rea never runs: DNS records and TLS certificate "
    "issuer (not collected), active probes (they would request URLs the site does "
    "not link to) and visible-text patterns (page text is not stored)."
)
MSG_COOKIES = (
    "Some fingerprints expect specific cookie values. rea never stores cookie "
    "values, so those detections rely on the cookie name alone and score lower."
)
MSG_BACKEND = (
    "Server-side components (databases, languages, internal services) are only "
    "visible when the site reveals them in headers, cookies or scripts. Anything "
    "implied without such evidence is marked as a guess, and other backend parts "
    "may exist unseen."
)


def is_backend(tech: Technology) -> bool:
    return any(c in BACKEND_CATEGORIES for c in tech.categories)


@dataclass(frozen=True)
class Match:
    field: str
    pattern: str
    evidence_id: str
    confidence: int
    version: str | None
    detail: str
    unverified: bool = False  # cookie value pattern that could not be checked


def _version(p: Pattern, m: Any) -> str | None:
    def group(i: int) -> str:
        try:
            return m.group(i) or ""
        except (IndexError, AttributeError):
            return ""

    return resolve_version(p.version, group)


def _short(value: str, n: int = 60) -> str:
    return value if len(value) <= n else value[: n - 1] + "…"


class EvidenceIndex:
    """Evidence arranged for fast lookups by the matcher."""

    def __init__(self, evidence: list[Evidence]) -> None:
        self.by_id = {e.id: e for e in evidence}
        self.headers: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self.cookies: dict[str, list[str]] = defaultdict(list)
        self.meta: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self.scripts: list[tuple[str, str]] = []
        self.js: dict[str, list[tuple[str, str | None, str]]] = defaultdict(list)
        self.dom: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)
        self.content: dict[str, list[tuple[list[str], str, str]]] = defaultdict(list)
        self.urls: list[tuple[str, str]] = []
        self.xhr: list[tuple[str, str]] = []
        self.robots: list[tuple[str, str]] = []
        seen_src: set[str] = set()
        for e in evidence:
            d = e.data
            match e.kind:
                case EvidenceKind.HEADER:
                    self.headers[str(d.get("name", "")).lower()].append(
                        (str(d.get("value", "")), e.id)
                    )
                case EvidenceKind.COOKIE:
                    self.cookies[str(d.get("name", "")).lower()].append(e.id)
                case EvidenceKind.META:
                    for key in ("name", "property", "http_equiv"):
                        if d.get(key):
                            self.meta[str(d[key]).lower()].append(
                                (str(d.get("content") or ""), e.id)
                            )
                case EvidenceKind.SCRIPT:
                    src = d.get("src")
                    if src and src not in seen_src:
                        seen_src.add(src)
                        self.scripts.append((src, e.id))
                case EvidenceKind.JS_GLOBAL:
                    self.js[str(d.get("name"))].append((str(d.get("type")), d.get("value"), e.id))
                case EvidenceKind.DOM if d.get("element") == "selector":
                    self.dom[str(d.get("selector"))].append((d, e.id))
                case EvidenceKind.CONTENT_MATCH:
                    self.content[str(d.get("probe"))].append(
                        (list(d.get("groups") or []), str(d.get("excerpt") or ""), e.id)
                    )
                case EvidenceKind.PAGE:
                    if d.get("final_url"):
                        self.urls.append((str(d["final_url"]), e.id))
                case EvidenceKind.REQUEST if d.get("resource_type") in ("xhr", "fetch"):
                    if d.get("host"):
                        self.xhr.append((str(d["host"]), e.id))
                case EvidenceKind.ROBOTS:
                    self.robots.append(("\n".join(d.get("disallow") or []), e.id))
                case _:
                    pass


def match_technology(tech: Technology, idx: EvidenceIndex) -> list[Match]:
    out: list[Match] = []

    def text_field(fname: str, items: list[tuple[str, str]], label: str) -> None:
        for p in getattr(tech, fname):
            for value, ev in items:
                m = p.regex.search(value)
                if m:
                    out.append(
                        Match(
                            fname,
                            p.raw,
                            ev,
                            p.confidence,
                            _version(p, m),
                            f"{label} {_short(value)!r}",
                        )
                    )

    for name, pats in tech.headers.items():
        for value, ev in idx.headers.get(name, []):
            for p in pats:
                m = p.regex.search(value)
                if m:
                    out.append(
                        Match(
                            "headers",
                            p.raw,
                            ev,
                            p.confidence,
                            _version(p, m),
                            f"header {name}: {_short(value)!r}",
                        )
                    )
    for name, pats in tech.meta.items():
        for value, ev in idx.meta.get(name, []):
            for p in pats:
                m = p.regex.search(value)
                if m:
                    out.append(
                        Match(
                            "meta",
                            p.raw,
                            ev,
                            p.confidence,
                            _version(p, m),
                            f"meta {name} = {_short(value)!r}",
                        )
                    )
    for name, pats in tech.cookies.items():
        for ev in idx.cookies.get(name.lower(), []):
            unverified = not all(p.is_presence for p in pats)
            conf = max(p.confidence for p in pats)
            out.append(
                Match(
                    "cookies",
                    f"cookie:{name}",
                    ev,
                    conf,
                    None,
                    f"cookie named {name!r}",
                    unverified=unverified,
                )
            )
    for path, pats in tech.js.items():
        for _kind, value, ev in idx.js.get(path, []):
            for p in pats:
                if p.is_presence:
                    out.append(Match("js", p.raw, ev, p.confidence, None, f"window.{path} exists"))
                elif value is not None:
                    m = p.regex.search(value)
                    if m:
                        out.append(
                            Match(
                                "js",
                                p.raw,
                                ev,
                                p.confidence,
                                _version(p, m),
                                f"window.{path} = {_short(value)!r}",
                            )
                        )
    for check in tech.dom:
        for data, ev in idx.dom.get(check.selector, []):
            if check.text is not None:
                m = check.text.regex.search(str(data.get("text") or ""))
                if m:
                    out.append(
                        Match(
                            "dom",
                            check.selector,
                            ev,
                            check.text.confidence,
                            _version(check.text, m),
                            f"element {check.selector} text",
                        )
                    )
            if check.attributes:
                attrs = data.get("attributes") or {}
                for attr, p in check.attributes.items():
                    if attr in attrs:
                        m = p.regex.search(str(attrs[attr]))
                        if m:
                            out.append(
                                Match(
                                    "dom",
                                    f"{check.selector}[{attr}]",
                                    ev,
                                    p.confidence,
                                    _version(p, m),
                                    f"element {check.selector} [{attr}]",
                                )
                            )
            if check.properties:
                present = set(data.get("properties") or [])
                for prop, p in check.properties.items():
                    # Property values are never read, so only "exists" checks can match.
                    if prop in present and p.is_presence:
                        out.append(
                            Match(
                                "dom",
                                f"{check.selector}.{prop}",
                                ev,
                                p.confidence,
                                None,
                                f"element {check.selector} has JS property {prop}",
                            )
                        )
            if check.text is None and not check.attributes and not check.properties:
                conf = check.exists.confidence if check.exists else 100
                out.append(
                    Match("dom", check.selector, ev, conf, None, f"element {check.selector} exists")
                )

    text_field("scriptSrc", idx.scripts, "script")
    text_field("url", idx.urls, "page URL")
    text_field("xhr", idx.xhr, "XHR host")
    text_field("robots", idx.robots, "robots.txt")
    for fname in ("html", "scripts", "css"):
        for i, p in enumerate(getattr(tech, fname)):
            for groups, excerpt, ev in idx.content.get(f"{tech.name}|{fname}|{i}", []):

                def group(n: int, g: list[str] = groups) -> str:
                    return g[n - 1] if 0 < n <= len(g) else ""

                out.append(
                    Match(
                        fname,
                        p.raw,
                        ev,
                        p.confidence,
                        resolve_version(p.version, group),
                        f"{fname} text {_short(excerpt, 50)!r}",
                    )
                )
    return out


def combined_confidence(matches: list[Match]) -> int:
    best: dict[tuple[str, str], int] = {}
    for m in matches:
        key = (m.field, m.pattern)
        best[key] = max(best.get(key, 0), m.confidence)
    return min(100, sum(best.values()))


def pick_version(matches: list[Match]) -> tuple[str | None, list[str]]:
    counts = Counter(m.version for m in matches if m.version)
    if not counts:
        return None, []
    ordered = [v for v, _ in counts.most_common()]
    return ordered[0], ordered


@register
class TechAnalyser(Analyser):
    name = "web.tech"
    version = "0.2.0"  # behaviour changed after the first public-site scan
    stage = Stage.ANALYSE
    target_kinds = frozenset({TargetKind.WEBSITE})

    def __init__(self, db: FingerprintDB | None = None) -> None:
        self.db = db

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        result = AnalyserResult()
        db = self.db
        if db is None:
            try:
                db = load_installed()
            except FingerprintsMissingError as exc:
                result.limitations.append(
                    ctx.make_limitation(
                        "Technology fingerprints", f"{exc} No technologies were detected."
                    )
                )
                return result

        idx = EvidenceIndex(ctx.evidence())
        direct: dict[str, list[Match]] = {}
        for tech in db.technologies.values():
            matches = match_technology(tech, idx)
            if matches:
                direct[tech.name] = matches

        # requires / requiresCategory: drop detections whose prerequisite is missing.
        changed = True
        while changed:
            changed = False
            detected_cats = {c for n in direct for c in db.technologies[n].cats}
            for name in list(direct):
                tech = db.technologies[name]
                if any(r not in direct for r in tech.requires) or any(
                    c not in detected_cats for c in tech.requires_category
                ):
                    del direct[name]
                    changed = True
        # excludes
        for name in list(direct):
            for ex in db.technologies[name].excludes if name in direct else []:
                direct.pop(ex, None)

        findings: dict[str, Finding] = {}
        for name, matches in sorted(direct.items()):
            findings[name] = self._direct_finding(ctx, db.technologies[name], matches, idx)

        # implies (breadth first; chains allowed, cycles ignored)
        queue = list(findings)
        while queue:
            parent_name = queue.pop(0)
            parent = findings[parent_name]
            for implied, imp_conf in db.technologies[parent_name].implies:
                if implied in findings or implied not in db.technologies:
                    continue
                tech = db.technologies[implied]
                score = round(min(parent.confidence.score, 75) * imp_conf / 100)
                reason = (
                    f"Not seen directly; implied by {parent_name} according to the "
                    f"fingerprint data."
                )
                rule = "inferred.backend" if is_backend(tech) else FP_IMPLIED.id
                if rule == "inferred.backend":
                    reason += " It is a server-side component, so this is a guess."
                f = ctx.make_finding(
                    FindingKind.TECHNOLOGY,
                    implied,
                    confidence(rule, reason, score),
                    parent.evidence_ids,
                    attributes=self._attrs(tech, None, [], [], implied_by=parent_name),
                )
                findings[implied] = f
                queue.append(implied)
                result.relationships.append(
                    ctx.make_relationship(
                        parent, f, RelationshipType.IMPLIES, f.confidence, parent.evidence_ids
                    )
                )

        result.findings = list(findings.values())
        self._limitations(ctx, db, result, direct)
        return result

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _attrs(
        tech: Technology,
        version: str | None,
        versions: list[str],
        matches: list[Match],
        implied_by: str | None = None,
        combined: int | None = None,
    ) -> dict[str, Any]:
        return {
            "version": version,
            "versions_seen": versions,
            "categories": tech.categories,
            "website": tech.website,
            "cpe": tech.cpe,
            "backend": is_backend(tech),
            "implied_by": implied_by,
            "fingerprint_confidence": combined,
            "matched_by": sorted({m.field for m in matches}),
            "matches": list(dict.fromkeys(m.detail for m in matches))[:8],
        }

    def _direct_finding(
        self, ctx: AnalysisContext, tech: Technology, matches: list[Match], idx: EvidenceIndex
    ) -> Finding:
        verified = [m for m in matches if not m.unverified]
        details = "; ".join(dict.fromkeys(m.detail for m in matches))
        version, versions = pick_version(verified)
        if not verified:
            conf = confidence(
                FP_COOKIE_NAME_ONLY.id,
                f"Only a cookie name matched ({details}); its value could not be checked.",
                min(FP_COOKIE_NAME_ONLY.score, combined_confidence(matches)),
            )
            combined = combined_confidence(matches)
        else:
            combined = combined_confidence(verified)
            kinds = {m.field for m in verified}
            if combined >= 100:
                score = 95 if len(kinds) >= 2 else FP_MATCH.score
            else:
                score = round(0.9 * combined)
            conf = confidence(
                FP_MATCH.id,
                f"Matched {_short(details, 220)} (fingerprint confidence {combined}%).",
                score,
            )
            if is_backend(tech) and not kinds & DIRECT_FIELDS:
                # A server-side claim needs direct evidence (headers, cookies, URLs, meta).
                conf = confidence(
                    "inferred.backend",
                    f"Only indirect clues point to this server-side technology: "
                    f"{_short(details, 160)}. The site's own headers, cookies and URLs do not "
                    "show it, so it stays a guess.",
                    score,
                )
        evidence = list(dict.fromkeys(m.evidence_id for m in matches))[:MAX_EVIDENCE]
        return ctx.make_finding(
            FindingKind.TECHNOLOGY,
            tech.name,
            conf,
            evidence,
            attributes=self._attrs(tech, version, versions, matches, combined=combined),
        )

    @staticmethod
    def _limitations(
        ctx: AnalysisContext,
        db: FingerprintDB,
        result: AnalyserResult,
        direct: dict[str, list[Match]],
    ) -> None:
        lim = result.limitations
        commit = db.manifest.get("commit")
        if commit:
            result.scan_ext = {
                "fingerprints": {
                    k: db.manifest.get(k)
                    for k in ("source", "commit", "commit_date", "licence", "technologies")
                }
            }
        if db.patterns_failed:
            lim.append(
                ctx.make_limitation(
                    "Fingerprint patterns skipped",
                    f"{db.patterns_failed} of {db.patterns_total} fingerprint patterns use regular "
                    "expression features Python does not support, so they were not checked.",
                )
            )
        unsupported = sum(1 for t in db.technologies.values() if t.unsupported)
        if unsupported:
            lim.append(
                ctx.make_limitation(
                    "Checks not run",
                    f"{unsupported} technologies {MSG_UNSUPPORTED}",
                )
            )
        if any(m.unverified for ms in direct.values() for m in ms):
            lim.append(
                ctx.make_limitation(
                    "Cookie values",
                    MSG_COOKIES,
                )
            )
        lim.append(
            ctx.make_limitation(
                "Hidden backend",
                MSG_BACKEND,
            )
        )
