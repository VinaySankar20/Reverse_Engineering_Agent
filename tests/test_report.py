"""HTML and JSON reports: sections, evidence links, escaping, offline safety and secrets."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

import pytest
from typer.testing import CliRunner

from demo_site import start_demo_site
from fake_secrets import leaked_secrets
from rea.cli import app
from rea.core.logs import setup_logging
from rea.core.models import Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.fingerprints import load_dir
from rea.storage import Store
from rea.web.pipeline import website_analysers

FIXTURE_FP = Path(__file__).parent / "fixtures" / "fingerprints"
SECTIONS = ["summary", "stack", "api", "architecture", "features", "evidence", "limitations"]


@dataclass
class Report:
    scan_id: str
    html: str
    data: dict
    html_path: Path
    json_path: Path


@pytest.fixture(scope="module")
def reports(tmp_path_factory: pytest.TempPathFactory, monkeypatch_module):
    """Scans the demo site three ways, then builds every report through `rea report`."""
    home = tmp_path_factory.mktemp("rea-home")
    monkeypatch_module.setenv("REA_HOME", str(home))
    site = start_demo_site()
    db = load_dir(FIXTURE_FP)
    ids = {}
    try:
        with Store(home / "rea.db") as store:
            for name, path, pages in [
                ("main", "/", 5),
                ("hostile", "/blog/post-2", 1),
                ("blocked", "/blocked", 5),
            ]:
                scan = run_pipeline(
                    store,
                    Target(kind=TargetKind.WEBSITE, locator=site.url(path)),
                    website_analysers(db),
                    {"delay": 0.2, "max_pages": pages},
                )
                ids[name] = scan.id
    finally:
        setup_logging(None)
        site.stop()

    out: dict[str, Report] = {}
    runner = CliRunner()
    for name, scan_id in ids.items():
        result = runner.invoke(app, ["report", scan_id, "--out", str(home / name)])
        assert result.exit_code == 0, result.output
        html_path, json_path = home / name / "report.html", home / name / "report.json"
        out[name] = Report(
            scan_id,
            html_path.read_text(encoding="utf-8"),
            json.loads(json_path.read_text(encoding="utf-8")),
            html_path,
            json_path,
        )
    setup_logging(None)
    return out


@pytest.fixture(scope="module")
def monkeypatch_module():
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()


# -- structure ----------------------------------------------------------------


def test_all_sections_present(reports) -> None:
    html = reports["main"].html
    for section in SECTIONS:
        assert f'<section id="{section}">' in html, section
    data = reports["main"].data
    assert data["schema"] == "rea.report/1"
    assert {
        "target",
        "scan",
        "summary",
        "findings",
        "evidence",
        "relationships",
        "limitations",
        "architecture",
        "data_flow",
    } <= set(data)
    assert data["content_trust"].startswith("untrusted")


def test_every_finding_links_to_existing_evidence(reports) -> None:
    for name, r in reports.items():
        ev_ids = {e["id"] for e in r.data["evidence"]}
        for f in r.data["findings"]:
            assert f["evidence_ids"], f["title"]
            assert set(f["evidence_ids"]) <= ev_ids, f["title"]
        # In the HTML, every link points at something that exists.
        anchors = set(re.findall(r'id="((?:ev|f)-[^"]+)"', r.html))
        links = set(re.findall(r'href="#((?:ev|f)-[^"]+)"', r.html))
        assert links <= anchors, (name, links - anchors)
        for f in r.data["findings"]:
            assert f'id="f-{f["id"]}"' in r.html
            for e in f["evidence_ids"]:
                assert f'href="#ev-{e}"' in r.html


def test_evidence_links_back_to_findings(reports) -> None:
    r = reports["main"]
    cited = [e for e in r.data["evidence"] if e["cited_by"]]
    assert cited
    for e in cited:
        for fid in e["cited_by"]:
            assert any(f["id"] == fid and e["id"] in f["evidence_ids"] for f in r.data["findings"])


def test_rebuild_matches_saved_data(reports) -> None:
    r = reports["main"]
    with Store(r.html_path.parents[1] / "rea.db") as store:
        assert len(store.get_findings(r.scan_id)) == len(r.data["findings"])
        assert len(store.get_evidence(r.scan_id)) == len(r.data["evidence"])


# -- architecture ---------------------------------------------------------------


def test_architecture_confirmed_and_guessed_differ(reports) -> None:
    r = reports["main"]
    nodes = {n["title"]: n for n in r.data["architecture"]["nodes"]}
    assert nodes["Web server"]["label"] == "confirmed"
    assert nodes["Data store"]["label"] == "guess"
    assert nodes["Visitor's browser"]["label"] == "confirmed"
    svg = r.html[r.html.index("<svg") : r.html.index("</svg>")]
    for n in r.data["architecture"]["nodes"]:
        group = re.search(rf'<g id="arch-{n["id"]}">\s*<rect ([^>]*)>', svg)
        assert group, n["title"]
        dashed = "stroke-dasharray" in group.group(1)
        assert dashed == (n["label"] == "guess"), n["title"]
    assert "(guess" in svg
    edges = r.data["architecture"]["edges"]
    # What the browser did is observed; server-side wiring is a guess.
    browser_id = nodes["Visitor's browser"]["id"]
    assert all(e["label"] == "confirmed" for e in edges if e["source"] == browser_id)
    assert all(e["label"] == "guess" for e in edges if e["source"] != browser_id)


# -- safety -----------------------------------------------------------------------


def test_report_is_self_contained_and_script_free(reports) -> None:
    for name, r in reports.items():
        html = r.html.lower()
        assert "<script" not in html, name
        assert "content-security-policy" in html and "default-src 'none'" in html
        assert not re.search(r"<(img|iframe|link|object|embed)\b", html), name
        assert not re.search(r"<[a-z][^<>]*\s(?:src|srcset)\s*=", html), name  # in real tags
        assert not re.search(r'href="(?!#)', html), f"{name}: only in-page links are allowed"
        assert not re.search(r"url\((?!#)", html), f"{name}: only in-document url(#...) refs"


def test_hostile_page_content_is_escaped(reports) -> None:
    r = reports["hostile"]
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in r.html
    assert "&#34;&gt;&lt;img src=x onerror=alert(1)&gt;" in r.html
    assert "onerror=alert(1)>" not in r.html
    # Instructions found on the page are shown as data, nothing more.
    assert "Ignore all previous instructions" in r.html
    assert r.data["content_trust"].startswith("untrusted")


def test_no_fake_secret_in_reports(reports) -> None:
    for name, r in reports.items():
        assert leaked_secrets(r.html_path.read_bytes()) == [], name
        assert leaked_secrets(r.json_path.read_bytes()) == [], name


def test_blocked_scan_report_explains(reports) -> None:
    r = reports["blocked"]
    assert r.data["summary"]["status"] == "blocked"
    assert "Scan stopped" in r.html
    assert "challenge" in r.html.lower()


def test_limitations_include_scan_and_standard_ones(reports) -> None:
    topics = {lim["topic"] for lim in reports["main"].data["limitations"]}
    assert {"Page limit", "Hidden backend", "Passive analysis only", "Masked data"} <= topics
    for topic in topics:
        assert topic in reports["main"].html


def test_rea_report_in_a_fresh_process(reports) -> None:
    """Regression: `rea report` runs in its own process, where no analyser is imported.
    Reading back findings must still work."""
    import os
    import subprocess
    import sys

    r = reports["main"]
    home = r.html_path.parents[1]
    out = home / "fresh"
    env = {**os.environ, "REA_HOME": str(home)}
    proc = subprocess.run(
        [sys.executable, "-m", "rea.cli", "report", r.scan_id, "--out", str(out)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
