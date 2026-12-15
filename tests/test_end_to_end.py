"""End to end: the real `rea` command line, in separate processes, against the demo site.

Covers the whole user journey: installed fingerprints -> rea scan -> rea list ->
rea report, for a normal site and a blocking one, and then checks every file rea
wrote (database, logs, reports) for the demo site's fake secrets.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from demo_site import start_demo_site
from detection_eval import evaluate, report
from fake_secrets import leaked_secrets
from rea.core.models import Finding

FIXTURE_FP = Path(__file__).parent / "fixtures" / "fingerprints"
FAKE_COMMIT = "f" * 40


def rea(home: Path, *args: str, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "REA_HOME": str(home), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [sys.executable, "-m", "rea.cli", *args],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
    )


@pytest.fixture(scope="module")
def home(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A fresh rea data folder with the fixture fingerprints installed as if by `rea setup`."""
    home = tmp_path_factory.mktemp("rea-home")
    fp_root = home / "fingerprints"
    shutil.copytree(FIXTURE_FP, fp_root / FAKE_COMMIT)
    (fp_root / "current.json").write_text(json.dumps({"commit": FAKE_COMMIT}), encoding="utf-8")
    return home


@pytest.fixture(scope="module")
def site():
    s = start_demo_site()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def scanned(home: Path, site) -> dict[str, subprocess.CompletedProcess[str]]:
    out = {
        "scan": rea(home, "scan", site.base_url, "--delay", "0.5"),
        "blocked": rea(home, "scan", site.url("/blocked")),
    }
    out["list"] = rea(home, "list")
    return out


def _scan_id(output: str) -> str:
    line = next(ln for ln in output.splitlines() if ln.startswith("Scan scan_"))
    return line.split()[1].rstrip(":")


def test_scan_succeeds_and_prints_findings(scanned) -> None:
    r = scanned["scan"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert "completed" in r.stdout
    assert "Pages visited: 5" in r.stdout
    assert "[confirmed  95] jQuery 3.6.0" in r.stdout
    assert "[guess" in r.stdout and "MySQL" in r.stdout
    assert "report.html" in r.stdout and "report.json" in r.stdout


def test_blocked_scan_exit_code(scanned) -> None:
    r = scanned["blocked"]
    assert r.returncode == 3, r.stdout + r.stderr
    assert "blocked" in r.stdout and "challenge" in r.stdout.lower()


def test_list_shows_both_scans(scanned) -> None:
    out = scanned["list"].stdout
    assert scanned["list"].returncode == 0
    assert _scan_id(scanned["scan"].stdout) in out
    assert _scan_id(scanned["blocked"].stdout) in out
    assert "completed" in out and "blocked" in out


def test_report_rebuild_matches_and_detection_is_exact(home: Path, scanned, capsys) -> None:
    scan_id = _scan_id(scanned["scan"].stdout)
    first = json.loads((home / "scans" / scan_id / "report.json").read_text(encoding="utf-8"))
    rebuilt_dir = home / "rebuilt"
    r = rea(home, "report", scan_id, "--out", str(rebuilt_dir))
    assert r.returncode == 0, r.stdout + r.stderr
    again = json.loads((rebuilt_dir / "report.json").read_text(encoding="utf-8"))
    assert [f["id"] for f in again["findings"]] == [f["id"] for f in first["findings"]]
    assert len(again["evidence"]) == len(first["evidence"])

    scores = evaluate([Finding.model_validate(f) for f in again["findings"]])
    with capsys.disabled():
        print("\n--- End-to-end detection vs known answers ---\n" + report(scores))
    assert all(s.perfect for s in scores), report(scores)
    assert again["summary"]["fingerprints"]["commit"] == "fixture"


def test_unknown_scan_id(home: Path, scanned) -> None:
    r = rea(home, "report", "scan_unknown")
    assert r.returncode == 2
    assert "No scan with id" in r.stderr + r.stdout


def test_no_fake_secret_in_any_file_rea_wrote(home: Path, scanned) -> None:
    checked = 0
    for path in home.rglob("*"):
        if path.is_file() and "fingerprints" not in path.parts:
            assert leaked_secrets(path.read_bytes()) == [], path
            checked += 1
    # database, log, and two files for each of the three reports
    assert checked >= 2 + 2 * 3


def test_forms_never_submitted_and_page_limit(site, scanned) -> None:
    # The module's scans ran against this demo server; check what it received.
    posts = [h.path for h in site.hits if h.method == "POST"]
    assert set(posts) <= {"/api/track"}, posts
    from demo_site import PAGES

    loaded = [h.path for h in site.hits if h.method == "GET" and h.path in PAGES]
    assert len(loaded) == 5, loaded  # normal scan: 5 pages; blocked scan: none from PAGES
