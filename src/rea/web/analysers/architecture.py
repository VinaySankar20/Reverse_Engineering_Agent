"""Likely architecture: groups findings into components and links them.

Components are findings too (kind "architecture"), so each one cites evidence
and carries a confidence. Links between components are relationships:

* What the browser was seen doing (loading pages, calling APIs, contacting
  third parties) is observed directly.
* How the server side is wired together (web server -> application -> data
  store) is never visible from outside, so those links are always guesses.
"""

from __future__ import annotations

import itertools
from typing import Any

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage, register
from rea.core.models import (
    EvidenceKind,
    Finding,
    FindingKind,
    RelationshipType,
    TargetKind,
    confidence,
)
from rea.web.analysers.rules import ARCH_COMPONENT

# Layer -> (display title, categories). Order matters: a technology goes in the first
# layer that lists one of its categories.
SERVER_LAYERS: list[tuple[str, str, frozenset[str]]] = [
    ("server", "Web server", frozenset({"Web servers", "Web server extensions"})),
    (
        "edge",
        "Edge / CDN / proxy",
        frozenset({"CDN", "Reverse proxies", "Load balancers"}),
    ),
    (
        "app",
        "Application",
        frozenset(
            {
                "CMS",
                "Web frameworks",
                "Ecommerce",
                "Blogs",
                "Static site generator",
                "Page builders",
                "LMS",
                "Wikis",
                "Message boards",
                "DMS",
                "CRM",
            }
        ),
    ),
    ("runtime", "Language / runtime", frozenset({"Programming languages", "Operating systems"})),
    (
        "data",
        "Data store",
        frozenset(
            {"Databases", "Database managers", "Caching", "Search engines", "Network storage"}
        ),
    ),
    ("hosting", "Hosting", frozenset({"Hosting", "PaaS", "IaaS", "Containers", "Hosting panels"})),
]
CLIENT_CATEGORIES = frozenset(
    {
        "JavaScript frameworks",
        "JavaScript libraries",
        "UI frameworks",
        "Font scripts",
        "JavaScript graphics",
        "Mobile frameworks",
        "Rich text editors",
        "Video players",
        "Maps",
        "Widgets",
        "Ecommerce frontends",
        "Analytics",
        "Tag managers",
        "Cookie compliance",
        "Advertising",
        "Live chat",
        "RUM",
        "A/B Testing",
        "Miscellaneous",
    }
)
SITE_RESPONSE_FIELDS = frozenset({"headers", "cookies"})
# Front-to-back order of server-side components.
CHAIN = ["edge", "server", "app", "runtime", "data"]
MAX_EVIDENCE = 20


def layer_of(categories: list[str]) -> str | None:
    for layer, _title, cats in SERVER_LAYERS:
        if any(c in cats for c in categories):
            return layer
    if any(c in CLIENT_CATEGORIES for c in categories):
        return "client"
    return None


def _member(f: Finding) -> dict[str, Any]:
    return {
        "finding_id": f.id,
        "title": f.title,
        "version": f.attributes.get("version"),
        "label": f.confidence.label.value,
        "score": f.confidence.score,
    }


def _evidence(findings: list[Finding]) -> list[str]:
    ids: list[str] = []
    for f in findings:
        for e in f.evidence_ids:
            if e not in ids:
                ids.append(e)
    return ids[:MAX_EVIDENCE]


@register
class ArchitectureAnalyser(Analyser):
    name = "web.architecture"
    version = "0.2.0"  # behaviour changed after the first public-site scan
    stage = Stage.SUMMARISE
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        result = AnalyserResult()
        techs = ctx.findings(FindingKind.TECHNOLOGY)
        endpoints = ctx.findings(FindingKind.ENDPOINT)
        services = ctx.findings(FindingKind.SERVICE)
        pages = ctx.evidence(EvidenceKind.PAGE)
        if not pages:
            return result

        by_layer: dict[str, list[Finding]] = {}
        for t in techs:
            layer = layer_of(t.attributes.get("categories") or [])
            # A CDN or host seen only through a script URL serves *those files*, not the
            # site itself; it already appears as a third-party service. It belongs to the
            # site's edge or hosting only if the site's own responses show it.
            if layer in ("edge", "hosting") and not (
                set(t.attributes.get("matched_by") or []) & SITE_RESPONSE_FIELDS
                or t.attributes.get("implied_by")
            ):
                layer = None
            if layer:
                by_layer.setdefault(layer, []).append(t)

        def component(
            layer: str,
            title: str,
            members: list[Finding],
            evidence: list[str],
            conf: Any,
            extra: dict[str, Any] | None = None,
        ) -> Finding:
            f = ctx.make_finding(
                FindingKind.ARCHITECTURE,
                title,
                conf,
                evidence,
                attributes={
                    "layer": layer,
                    "members": [_member(m) for m in members],
                    **(extra or {}),
                },
            )
            result.findings.append(f)
            return f

        def from_members(layer: str, title: str, members: list[Finding]) -> Finding:
            best = max(members, key=lambda m: m.confidence.score)
            conf = confidence(
                ARCH_COMPONENT.id,
                f"Based on {best.title} ({best.confidence.label.value}, {best.confidence.score}).",
                best.confidence.score,
            )
            return component(layer, title, members, _evidence(members), conf)

        # The visitor's browser, with client-side technologies inside it.
        page_ids = [p.id for p in pages][:MAX_EVIDENCE]
        browser = component(
            "browser",
            "Visitor's browser",
            by_layer.get("client", []),
            page_ids,
            confidence("observed.direct", f"rea loaded {len(pages)} page(s) in a browser."),
        )

        # Server-side layers.
        nodes: dict[str, Finding] = {}
        for layer, title, _cats in SERVER_LAYERS:
            if by_layer.get(layer):
                nodes[layer] = from_members(layer, title, by_layer[layer])

        if not any(layer in nodes for layer in ("edge", "server", "app")):
            nodes["server"] = component(
                "server",
                "Web server (product not revealed)",
                [],
                page_ids,
                confidence(
                    "observed.direct",
                    "The site's server answered page requests, but its responses do not name "
                    "the server software.",
                ),
            )

        first_party_eps = [e for e in endpoints if e.attributes.get("first_party")]
        api = None
        if first_party_eps:
            api = component(
                "api",
                f"First-party API ({len(first_party_eps)} endpoints)",
                first_party_eps,
                _evidence(first_party_eps),
                confidence(
                    "observed.direct",
                    "The browser called these endpoints on the site's own domain.",
                ),
                {"styles": sorted({e.attributes.get("style") for e in first_party_eps})},
            )
            json_eps = [e for e in first_party_eps if e.attributes.get("response_shape")]
            if "app" not in nodes:
                nodes["app"] = component(
                    "app",
                    "Application server (type unknown)",
                    [],
                    _evidence(first_party_eps),
                    confidence(
                        "inferred.backend",
                        "Something on the server answers the API calls, but nothing "
                        "reveals what it is.",
                    ),
                )
            if "data" not in nodes and json_eps:
                nodes["data"] = component(
                    "data",
                    "Data store (type unknown)",
                    [],
                    _evidence(json_eps),
                    confidence(
                        "inferred.backend",
                        "The API returns structured records, which usually come from a "
                        "database, but nothing reveals which one (or whether there is "
                        "one).",
                    ),
                )

        # Links: what the browser did is observed; server-side wiring is a guess.
        def link(
            src: Finding, dst: Finding, rel: RelationshipType, conf: Any, evidence: list[str]
        ) -> None:
            result.relationships.append(ctx.make_relationship(src, dst, rel, conf, evidence))

        front = next((nodes[layer] for layer in CHAIN if layer in nodes), None)
        if front is not None:
            link(
                browser,
                front,
                RelationshipType.CALLS,
                confidence("observed.direct", "The browser loaded pages from the site."),
                page_ids,
            )
        if api is not None:
            link(
                browser,
                api,
                RelationshipType.CALLS,
                confidence("observed.direct", "API requests were seen in network traffic."),
                api.evidence_ids,
            )
        # Front to back: edge -> web server -> application (each in front of the next),
        # then the application (or the deepest front layer) uses a runtime and a data store.
        chain = [nodes[layer] for layer in ("edge", "server", "app") if layer in nodes]
        for upper, lower in itertools.pairwise(chain):
            link(
                upper,
                lower,
                RelationshipType.CALLS,
                confidence(
                    "inferred.backend",
                    f"Typical set-up: {upper.title} in front of {lower.title}. "
                    "Server-side wiring is not visible from outside.",
                ),
                _evidence([upper, lower])[:4],
            )
        owner = chain[-1] if chain else None
        for layer in ("runtime", "data"):
            if owner is not None and layer in nodes:
                link(
                    owner,
                    nodes[layer],
                    RelationshipType.USES,
                    confidence(
                        "inferred.backend",
                        f"{owner.title} probably uses {nodes[layer].title}. "
                        "Server-side wiring is not visible from outside.",
                    ),
                    _evidence([owner, nodes[layer]])[:4],
                )
        if api is not None and "app" in nodes:
            link(
                api,
                nodes["app"],
                RelationshipType.HOSTED_ON,
                confidence(
                    "inferred.backend",
                    "The API is most likely served by the application, but this "
                    "cannot be seen from outside.",
                ),
                _evidence([api, nodes["app"]])[:4],
            )
        if "hosting" in nodes and front is not None:
            link(
                front,
                nodes["hosting"],
                RelationshipType.HOSTED_ON,
                confidence("inferred.backend", "The site appears to run on this hosting."),
                _evidence([front, nodes["hosting"]])[:4],
            )

        # Third parties the browser contacted.
        for s in services:
            if s.attributes.get("first_party"):
                continue
            eps = [e for e in endpoints if e.attributes.get("host") in s.attributes["hosts"]]
            node = component(
                "third_party",
                s.title,
                eps,
                s.evidence_ids,
                s.confidence,
                {"hosts": s.attributes["hosts"], "request_count": s.attributes["request_count"]},
            )
            link(
                browser,
                node,
                RelationshipType.CALLS,
                confidence(
                    "observed.direct",
                    f"The browser sent {s.attributes['request_count']} request(s) here.",
                ),
                s.evidence_ids,
            )
        return result
