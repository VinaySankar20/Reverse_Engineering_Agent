"""End-to-end collector tests against the local demo site (never a live website).

One full scan runs once per module; the tests then check what it did and stored.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

import pytest

from demo_site import PAGES, DemoSite, Hit, start_demo_site
from fake_secrets import leaked_secrets
from rea.core.logs import setup_logging
from rea.core.models import Evidence, EvidenceKind, Limitation, Scan, ScanStatus, Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.storage import Store
from rea.web.collector import WebCollector

DELAY = 0.3


@dataclass
class ScanRun:
    scan: Scan
    evidence: list[Evidence]
    limitations: list[Limitation]
    hits: list[Hit]
    db: Path
    log: Path

    def of(self, kind: EvidenceKind) -> list[Evidence]:
        return [e for e in self.evidence if e.kind == kind]

    def hit_paths(self, method: str | None = None) -> list[str]:
        return [h.path for h in self.hits if method is None or h.method == method]


@pytest.fixture(scope="module")
def site():
    s = start_demo_site()
    yield s
    s.stop()


def _scan(site: DemoSite, tmp: Path, path: str = "/", **settings) -> ScanRun:
    site.clear()
    db, log = tmp / "scan.db", tmp / "rea.log"
    setup_logging(log)
    opts = {"delay": DELAY, "max_pages": 5, "timeout": 20, **settings}
    with Store(db) as store:
        scan = run_pipeline(
            store, Target(kind=TargetKind.WEBSITE, locator=site.url(path)), [WebCollector()], opts
        )
        evidence = store.get_evidence(scan.id)
        limitations = store.get_limitations(scan.id)
    setup_logging(None)  # release the log file
    return ScanRun(scan, evidence, limitations, list(site.hits), db, log)


@pytest.fixture(scope="module")
def run(site: DemoSite, tmp_path_factory: pytest.TempPathFactory) -> ScanRun:
    return _scan(site, tmp_path_factory.mktemp("main"))


# -- safety ---------------------------------------------------------------


def test_scan_completes(run: ScanRun) -> None:
    assert run.scan.status == ScanStatus.COMPLETED, run.limitations


def test_page_limit_respected(run: ScanRun) -> None:
    pages = run.of(EvidenceKind.PAGE)
    assert len(pages) == 5
    loaded_documents = [p for p in run.hit_paths("GET") if p in PAGES]
    assert len(loaded_documents) == 5, loaded_documents
    assert any(lim.topic == "Page limit" for lim in run.limitations)


def test_forms_never_submitted(run: ScanRun) -> None:
    assert run.hit_paths("POST") == ["/api/track"] * 5  # only the page's own analytics ping
    assert "/contact/submit" not in run.hit_paths()
    assert "/api/login" not in run.hit_paths()
    forms = [e for e in run.of(EvidenceKind.DOM) if e.data["element"] == "form"]
    assert {f.data["action"].rsplit("/", 1)[-1] for f in forms} >= {"submit", "login", "search"}
    assert all(f.data["submitted"] is False for f in forms)
    # The contact page really tried to submit itself, and the guard stopped it.
    contact = next(p for p in run.of(EvidenceKind.PAGE) if p.data["final_url"].endswith("/contact"))
    assert contact.data["blocked_submits"] >= 3


def test_robots_and_action_links_respected(run: ScanRun) -> None:
    visited = set(run.hit_paths())
    for forbidden in ["/private/admin", "/logout", "/cart/add", "/terms", "/brochure.pdf"]:
        assert forbidden not in visited, forbidden
    assert "/robots.txt" in visited
    skipped = run.scan.ext["web.collector"]["links_skipped"]
    assert skipped["disallowed by robots.txt"] == 1
    assert skipped["rel=nofollow"] == 1
    assert skipped["looks like an action, not a page"] >= 2


def test_no_guessed_urls(run: ScanRun) -> None:
    """Every path requested is either robots.txt or something the site itself referenced."""
    referenced = set(PAGES) | {
        "/robots.txt",
        "/static/css/bootstrap.min.css",
        "/static/js/jquery-3.6.0.min.js",
        "/static/js/react.production.min.js",
        "/static/js/app.js",
        "/thirdparty/analytics.js",
        "/thirdparty/collect",
        "/api/users/123",
        "/api/users/456",
        "/api/products",
        "/api/track",
        "/api/config",
    }
    assert set(run.hit_paths()) <= referenced, set(run.hit_paths()) - referenced


def test_sourcemaps_recorded_not_downloaded(run: ScanRun) -> None:
    assert not [p for p in run.hit_paths() if p.endswith(".map")]
    refs = run.of(EvidenceKind.SOURCEMAP_REF)
    maps = {r.data["map_url"].rsplit("/", 1)[-1] for r in refs}
    assert maps == {"app.js.map", "bootstrap.min.css.map"}
    assert all(r.data["downloaded"] is False for r in refs)


def test_delay_between_pages(run: ScanRun) -> None:
    times = run.scan.ext["web.collector"]["page_times"]
    gaps = [b - a for a, b in pairwise(times)]
    assert len(gaps) == 4
    assert min(gaps) >= DELAY


# -- what was collected -----------------------------------------------------


def test_page_metadata(run: ScanRun) -> None:
    home = run.of(EvidenceKind.PAGE)[0]
    assert home.data["status"] == 200
    assert home.data["title"] == "Demo Shop"
    headers = {e.data["name"].lower(): e.data["value"] for e in run.of(EvidenceKind.HEADER)}
    assert headers["server"] == "nginx/1.25.3"
    assert headers["x-powered-by"] == "Express"
    assert headers["x-debug-token"] == "[MASKED:header]"
    metas = {e.data["name"]: e.data["content"] for e in run.of(EvidenceKind.META) if e.data["name"]}
    assert metas["generator"] == "WordPress 6.4.2"
    assert metas["csrf-token"] == "[MASKED:value]"
    assert metas["author"] == "Demo team [MASKED:email]"


def test_scripts_and_globals(run: ScanRun) -> None:
    srcs = {
        e.data["src"].rsplit("/", 1)[-1] for e in run.of(EvidenceKind.SCRIPT) if e.data.get("src")
    }
    assert {"jquery-3.6.0.min.js", "react.production.min.js", "app.js", "analytics.js"} <= srcs
    globals_ = {e.data["name"]: e.data for e in run.of(EvidenceKind.JS_GLOBAL)}
    assert globals_["jQuery.fn.jquery"]["value"] == "3.6.0"
    assert globals_["React.version"]["value"] == "18.2.0"
    assert globals_["gtag"]["type"] == "function"
    assert globals_["__INITIAL_STATE__"]["value"] is None  # objects: type only


def test_network_requests(run: ScanRun) -> None:
    reqs = [e.data for e in run.of(EvidenceKind.REQUEST)]
    user = next(r for r in reqs if r["url"].endswith("/api/users/123"))
    assert user["method"] == "GET" and user["status"] == 200
    assert user["resource_type"] == "fetch"
    assert user["duration_ms"] is not None
    assert user["response_body_shape"]["shape"]["id"] == "integer"
    assert user["response_body_shape"]["shape"]["address"] == {"city": "string", "zip": "string"}
    assert user["request_headers"]["authorization"] == "Bearer [MASKED:token]"

    track = next(r for r in reqs if r["url"].endswith("/api/track"))
    assert track["method"] == "POST"
    assert track["request_body_shape"]["shape"] == {
        "event": "string",
        "email": "string",
        "password": "string",
        "card": "string",
        "ts": "integer",
    }
    products = next(r for r in reqs if "/api/products" in r["url"])
    assert "api_key=[MASKED:value]" in products["url"]
    assert "category=shoes" in products["url"]
    assert any(r["host"] == "localhost" for r in reqs), "third-party request missing"


def test_cookies_names_and_attributes_only(run: ScanRun) -> None:
    cookies = {e.data["name"]: e.data for e in run.of(EvidenceKind.COOKIE)}
    assert cookies["session_id"]["http_only"] is True
    assert cookies["session_id"]["same_site"] == "Lax"
    assert cookies["session_id"]["session"] is True
    assert cookies["theme"]["session"] is False
    assert all("value" not in c for c in cookies.values())


def test_page_structure(run: ScanRun) -> None:
    nav = next(e for e in run.of(EvidenceKind.DOM) if e.data["element"] == "navigation")
    assert {"Home", "About", "Contact"} <= {link["text"] for link in nav.data["links"]}
    login = next(
        e
        for e in run.of(EvidenceKind.DOM)
        if e.data["element"] == "form" and e.data["action"].endswith("/api/login")
    )
    assert login.data["has_password"] is True
    assert [f["name"] for f in login.data["fields"]][:3] == ["csrf_token", "email", "password"]


# -- secrets ----------------------------------------------------------------


def test_no_fake_secret_in_database_or_logs(run: ScanRun) -> None:
    db_files = list(run.db.parent.glob(run.db.name + "*"))
    assert db_files == [run.db]
    assert leaked_secrets(run.db.read_bytes()) == []
    assert leaked_secrets(run.log.read_text(encoding="utf-8")) == []
    # And the site really did serve them, so the test is meaningful.
    assert run.of(EvidenceKind.REQUEST)


def test_evidence_is_plain_json(run: ScanRun) -> None:
    for e in run.evidence:
        json.dumps(e.data)


# -- other situations -------------------------------------------------------


def test_redirect_recorded(site: DemoSite, tmp_path: Path) -> None:
    r = _scan(site, tmp_path, "/old-home", max_pages=1)
    page = r.of(EvidenceKind.PAGE)[0]
    assert page.data["final_url"].endswith("/about")
    assert [x["status"] for x in page.data["redirects"]] == [301]
    assert page.data["redirects"][0]["url"].endswith("/old-home")


def test_blocked_site_stops_and_reports(site: DemoSite, tmp_path: Path) -> None:
    r = _scan(site, tmp_path, "/blocked")
    assert r.scan.status == ScanStatus.BLOCKED
    assert "challenge" in (r.scan.stop_reason or "").lower()
    assert r.hit_paths().count("/blocked") == 1
    assert not [p for p in r.hit_paths() if p in PAGES]
    assert any(lim.topic == "Scan stopped" for lim in r.limitations)


def test_unreachable_site_fails(tmp_path: Path) -> None:
    # Nothing listens on port 9 on a normal machine, so the connection is refused.
    db = tmp_path / "x.db"
    with Store(db) as store:
        scan = run_pipeline(
            store,
            Target(kind=TargetKind.WEBSITE, locator="http://127.0.0.1:9/"),
            [WebCollector()],
            {"timeout": 5, "delay": DELAY},
        )
        lims = store.get_limitations(scan.id)
    assert scan.status == ScanStatus.FAILED
    assert any(lim.topic == "Page failed" for lim in lims)


def test_start_url_disallowed_by_robots(site: DemoSite, tmp_path: Path) -> None:
    r = _scan(site, tmp_path, "/private/admin", max_pages=2)
    assert r.hit_paths().count("/private/admin") == 1
    assert any(lim.topic == "robots.txt" for lim in r.limitations)
