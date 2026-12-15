"""Full pipeline (collector + analysers) on the local demo site, with hand-made fixture
fingerprints. Measures detection against the demo site's known answers."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

import pytest

from demo_site import DemoSite, start_demo_site
from detection_eval import evaluate, load_expected, report
from fake_secrets import leaked_secrets
from rea.core.logs import setup_logging
from rea.core.models import Finding, FindingKind, Limitation, Relationship, Scan, Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.fingerprints import load_dir
from rea.storage import Store
from rea.web.pipeline import website_analysers

FIXTURE_FP = Path(__file__).parent / "fixtures" / "fingerprints"


@dataclass
class Analysed:
    scan: Scan
    findings: list[Finding]
    relationships: list[Relationship]
    limitations: list[Limitation]
    evidence_ids: set[str]
    db: Path
    log: Path

    def get(self, kind: FindingKind, title: str) -> Finding:
        return next(f for f in self.findings if f.kind == kind and f.title == title)


@pytest.fixture(scope="module")
def analysed(tmp_path_factory: pytest.TempPathFactory):
    site: DemoSite = start_demo_site()
    tmp = tmp_path_factory.mktemp("analysis")
    db, log = tmp / "scan.db", tmp / "rea.log"
    setup_logging(log)
    try:
        with Store(db) as store:
            scan = run_pipeline(
                store,
                Target(kind=TargetKind.WEBSITE, locator=site.base_url),
                website_analysers(load_dir(FIXTURE_FP)),
                {"delay": 0.2, "max_pages": 5},
            )
            yield Analysed(
                scan,
                store.get_findings(scan.id),
                store.get_relationships(scan.id),
                store.get_limitations(scan.id),
                {e.id for e in store.get_evidence(scan.id)},
                db,
                log,
            )
    finally:
        setup_logging(None)
        site.stop()


def test_scan_completed(analysed: Analysed) -> None:
    assert analysed.scan.status.value == "completed", analysed.limitations


def test_detection_matches_known_answers(analysed: Analysed, capsys) -> None:
    scores = evaluate(analysed.findings)
    text = report(scores)
    with capsys.disabled():
        print("\n--- Detection results vs demo site known answers ---\n" + text)
    assert all(s.perfect for s in scores), text


def test_every_finding_has_existing_evidence(analysed: Analysed) -> None:
    assert analysed.findings
    for f in analysed.findings:
        assert f.evidence_ids, f.title
        assert set(f.evidence_ids) <= analysed.evidence_ids, f.title
    for r in analysed.relationships:
        assert set(r.evidence_ids) <= analysed.evidence_ids
    # And the database agrees: no finding row without at least one evidence link.
    with sqlite3.connect(analysed.db) as conn:
        orphans = conn.execute(
            "SELECT COUNT(*) FROM findings f WHERE NOT EXISTS "
            "(SELECT 1 FROM finding_evidence fe WHERE fe.finding_id = f.id)"
        ).fetchone()[0]
    assert orphans == 0


def test_every_finding_has_documented_confidence(analysed: Analysed) -> None:
    from rea.core.confidence import all_rules

    for f in analysed.findings:
        c = f.confidence
        assert c.rule_id in all_rules() and c.reason and 0 <= c.score <= 100, f.title


def test_implied_backend_is_a_guess_with_relationship(analysed: Analysed) -> None:
    for name, parent in [("PHP", "WordPress"), ("MySQL", "WordPress"), ("Node.js", "Express")]:
        f = analysed.get(FindingKind.TECHNOLOGY, name)
        assert f.confidence.label.value == "guess"
        assert f.confidence.rule_id == "inferred.backend"
        assert f.attributes["implied_by"] == parent
        p = analysed.get(FindingKind.TECHNOLOGY, parent)
        assert any(
            r.source_id == p.id and r.target_id == f.id and r.type.value == "implies"
            for r in analysed.relationships
        )


def test_directly_seen_server_is_confirmed(analysed: Analysed) -> None:
    nginx = analysed.get(FindingKind.TECHNOLOGY, "Nginx")
    assert nginx.attributes["backend"] is True
    assert nginx.confidence.label.value == "confirmed"  # seen in the Server header


def test_two_kinds_of_evidence_score_higher(analysed: Analysed) -> None:
    jq = analysed.get(FindingKind.TECHNOLOGY, "jQuery")
    assert set(jq.attributes["matched_by"]) == {"js", "scriptSrc"}
    assert jq.confidence.score == 95
    assert analysed.get(FindingKind.TECHNOLOGY, "Express").confidence.score == 92


def test_endpoints_merged_with_shapes(analysed: Analysed) -> None:
    users = analysed.get(FindingKind.ENDPOINT, "GET /api/users/{id}")
    a = users.attributes
    assert a["count"] == 10
    assert len(a["examples"]) == 2
    assert a["auth_schemes"] == ["Bearer"]
    assert a["response_shape"]["id"] == "integer"
    assert a["style"] == "json"
    products = analysed.get(FindingKind.ENDPOINT, "GET /api/products")
    assert products.attributes["query_params"] == ["api_key", "category"]
    assert products.attributes["response_shape"]["next"] == "null"
    track = analysed.get(FindingKind.ENDPOINT, "POST /api/track")
    assert set(track.attributes["request_shape"]) == {"event", "email", "password", "card", "ts"}
    # Endpoints belong to their service.
    service = analysed.get(FindingKind.SERVICE, "127.0.0.1")
    assert any(
        r.source_id == users.id and r.target_id == service.id for r in analysed.relationships
    )


def test_limitations_reported(analysed: Analysed) -> None:
    topics = {lim.topic for lim in analysed.limitations}
    assert {
        "Fingerprint patterns skipped",
        "Checks not run",
        "Hidden backend",
        "API coverage",
        "Page limit",
    } <= topics


def test_no_fake_secret_anywhere(analysed: Analysed) -> None:
    assert leaked_secrets(analysed.db.read_bytes()) == []
    assert leaked_secrets(analysed.log.read_text(encoding="utf-8")) == []


def test_expected_file_is_consistent() -> None:
    expected = load_expected()
    assert set(expected) >= {"technologies", "endpoints", "services", "features", "source_maps"}
