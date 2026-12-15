"""Architecture placement rules, on synthetic evidence (no browser)."""

from __future__ import annotations

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage
from rea.core.models import EvidenceKind, FindingKind, Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.fingerprints.loader import FingerprintDB, _Parser, parse_technologies
from rea.storage import Store
from rea.web.analysers.api import ApiAnalyser
from rea.web.analysers.architecture import ArchitectureAnalyser
from rea.web.analysers.tech import TechAnalyser

CATS = {1: "CDN", 2: "Security", 3: "Web servers", 4: "JavaScript libraries"}
TECHS = {
    "Script CDN": {"cats": [1], "scriptSrc": [r"cdn\.example\.net"]},
    "Edge CDN": {"cats": [1], "headers": {"x-edge": ""}},
    "HSTS": {"cats": [2], "headers": {"strict-transport-security": ""}},
    "Lib": {"cats": [4], "scriptSrc": [r"lib\.js"]},
}


class _Collected(Analyser):
    name = "synthetic"
    stage = Stage.COLLECT
    target_kinds = frozenset({TargetKind.WEBSITE})

    def __init__(self, headers: list[str]) -> None:
        self.headers = headers

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        ev = [
            ctx.make_evidence(
                EvidenceKind.PAGE,
                "https://site.test/",
                "page",
                {"final_url": "https://site.test/", "status": 200},
            ),
            ctx.make_evidence(
                EvidenceKind.SCRIPT,
                "https://cdn.example.net/lib.js",
                "script",
                {"src": "https://cdn.example.net/lib.js"},
            ),
            ctx.make_evidence(
                EvidenceKind.REQUEST,
                "https://cdn.example.net/lib.js",
                "request",
                {
                    "method": "GET",
                    "url": "https://cdn.example.net/lib.js",
                    "host": "cdn.example.net",
                    "resource_type": "script",
                    "status": 200,
                },
            ),
        ]
        ev += [
            ctx.make_evidence(
                EvidenceKind.HEADER, "https://site.test/", f"header {h}", {"name": h, "value": "1"}
            )
            for h in self.headers
        ]
        return AnalyserResult(evidence=ev)


def _architecture(store: Store, headers: list[str]):
    db = FingerprintDB(parse_technologies(TECHS, CATS, _Parser()), CATS)
    scan = run_pipeline(
        store,
        Target(kind=TargetKind.WEBSITE, locator="https://site.test/"),
        [_Collected(headers), TechAnalyser(db), ApiAnalyser(), ArchitectureAnalyser()],
    )
    findings = store.get_findings(scan.id)
    arch = {f.title: f for f in findings if f.kind == FindingKind.ARCHITECTURE}
    return arch, store.get_relationships(scan.id), findings


def test_script_cdn_and_hsts_are_not_the_sites_edge(store: Store) -> None:
    """Regression (books.toscrape.com): a CDN serving a script, and HSTS, were drawn
    as the site's own edge layer."""
    arch, _rels, findings = _architecture(store, ["strict-transport-security"])
    assert "Edge / CDN / proxy" not in arch
    titles = {f.title for f in findings}
    assert {"Script CDN", "HSTS"} <= titles  # still listed in the tech stack
    assert "example.net" in arch  # the CDN appears as the third party it is


def test_cdn_seen_in_site_headers_is_the_edge(store: Store) -> None:
    arch, _rels, _ = _architecture(store, ["x-edge"])
    members = [m["title"] for m in arch["Edge / CDN / proxy"].attributes["members"]]
    assert members == ["Edge CDN"]


def test_unnamed_web_server_still_shown_and_linked(store: Store) -> None:
    """Regression (books.toscrape.com): no server product revealed meant no server box
    and no link from the browser to the site."""
    arch, rels, _ = _architecture(store, [])
    server = arch["Web server (product not revealed)"]
    assert server.confidence.label.value == "confirmed"
    browser = arch["Visitor's browser"]
    assert any(
        r.source_id == browser.id
        and r.target_id == server.id
        and r.confidence.label.value == "confirmed"
        for r in rels
    )
