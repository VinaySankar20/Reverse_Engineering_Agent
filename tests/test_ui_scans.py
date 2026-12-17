"""Local web UI, milestone 2: scan list, scan details, evidence, reports and guides."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fake_secrets import leaked_secrets
from rea import config
from rea.agent.settings import AgentSettings
from rea.storage import Store
from rea.ui import UIConfig, create_app
from rea.ui.scans import DOCUMENT_CSP
from rea.ui.security import UI_CSP

BASE = "http://127.0.0.1:8770"


@pytest.fixture
def ui(demo_scans, rea_home: Path):
    """The UI over a copy of the demo-site scans."""
    rea_home.mkdir(parents=True, exist_ok=True)
    shutil.copy(demo_scans.db, rea_home / "rea.db")
    cfg = UIConfig(agent_settings=AgentSettings(host="http://127.0.0.1:9"), browser_check=False)
    with TestClient(create_app(cfg), base_url=BASE) as c:
        c.scans = demo_scans
        yield c


def _main_data(demo_scans):
    from rea.report.builder import build_report_data

    with Store(config.db_path()) as store:
        return build_report_data(store, demo_scans.main)


def _evidence_of(data, title_part: str) -> str:
    f = next(f for f in data["findings"] if title_part in f["title"])
    return f["evidence_ids"][0]


def test_scan_list(ui: TestClient) -> None:
    r = ui.get("/scans")
    assert r.status_code == 200
    assert ui.scans.main in r.text and ui.scans.hostile in r.text
    assert f'href="/scans/{ui.scans.main}/report"' in r.text
    assert 'aria-current="page">Scans' in r.text
    assert r.headers["content-security-policy"] == UI_CSP


def test_empty_scan_list(rea_home: Path) -> None:
    with TestClient(create_app(UIConfig(browser_check=False)), base_url=BASE) as c:
        assert "No scans yet" in c.get("/scans").text


def test_home_lists_recent_scans(ui: TestClient) -> None:
    text = ui.get("/").text
    assert f'href="/scans/{ui.scans.main}"' in text


def test_scan_detail(ui: TestClient) -> None:
    r = ui.get(f"/scans/{ui.scans.main}")
    assert r.status_code == 200
    text = r.text
    for name in ("jQuery", "React", "Bootstrap", "Technologies", "Limitations", "Pages visited"):
        assert name in text, name
    assert "badge conf-confirmed" in text
    assert re.search(rf'href="/scans/{ui.scans.main}/evidence/ev_[0-9a-f]{{16}}"', text)
    assert 'target="_blank" rel="noopener"' in text


def test_every_finding_links_to_its_evidence(ui: TestClient) -> None:
    data = _main_data(ui.scans)
    text = ui.get(f"/scans/{ui.scans.main}").text
    for f in data["findings"]:
        assert f'id="f-{f["id"]}"' in text
        assert f"/scans/{ui.scans.main}/evidence/{f['evidence_ids'][0]}" in text


def test_latest_redirects_to_newest_scan(ui: TestClient) -> None:
    r = ui.get("/scans/latest", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == f"/scans/{ui.scans.hostile}"  # scanned second


@pytest.mark.parametrize(
    "path",
    [
        "/scans/scan_0000000000000000",
        "/scans/not-an-id",
        "/scans/..%2F..%2Frea.db",
        "/scans/scan_0000000000000000/report",
        "/scans/scan_0000000000000000/guide",
    ],
)
def test_unknown_scans_are_404(ui: TestClient, path: str) -> None:
    r = ui.get(path)
    assert r.status_code == 404
    assert "No scan with this id" in r.text or "no page at this address" in r.text


def test_evidence_page(ui: TestClient) -> None:
    data = _main_data(ui.scans)
    ev = _evidence_of(data, "jQuery")
    r = ui.get(f"/scans/{ui.scans.main}/evidence/{ev}")
    assert r.status_code == 200
    assert "Used by" in r.text and "jQuery" in r.text
    assert f'href="/scans/{ui.scans.main}#f-' in r.text
    assert "Stored data" in r.text


def test_evidence_of_another_scan_is_404(ui: TestClient) -> None:
    data = _main_data(ui.scans)
    ev = _evidence_of(data, "jQuery")
    r = ui.get(f"/scans/{ui.scans.hostile}/evidence/{ev}")
    assert r.status_code == 404
    assert "No evidence with this id" in r.text


def test_report_is_sandboxed(ui: TestClient) -> None:
    r = ui.get(f"/scans/{ui.scans.main}/report")
    assert r.status_code == 200
    assert r.headers["content-security-policy"] == DOCUMENT_CSP
    assert DOCUMENT_CSP.startswith("sandbox;")
    assert "script-src" not in DOCUMENT_CSP  # default-src 'none' covers scripts
    assert "jQuery" in r.text
    assert "<script" not in r.text.lower()


def test_report_json(ui: TestClient) -> None:
    r = ui.get(f"/scans/{ui.scans.main}/report.json")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["content-security-policy"] == DOCUMENT_CSP
    assert json.loads(r.text)["schema"] == "rea.report/1"


def test_guide_missing_then_present(ui: TestClient) -> None:
    sid = ui.scans.main
    r = ui.get(f"/scans/{sid}/guide")
    assert r.status_code == 404
    assert "No rebuild guide yet" in r.text
    assert f"rea.exe guide {sid}" in r.text
    assert "Open rebuild guide" not in ui.get(f"/scans/{sid}").text

    folder = config.scans_dir() / sid
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "rebuild-guide.html").write_text("<!DOCTYPE html><h1>Guide</h1>", encoding="utf-8")
    r = ui.get(f"/scans/{sid}/guide")
    assert r.status_code == 200
    assert r.headers["content-security-policy"] == DOCUMENT_CSP
    assert "<h1>Guide</h1>" in r.text
    assert "Open rebuild guide" in ui.get(f"/scans/{sid}").text


def _all_pages(ui: TestClient, scan_id: str) -> list[str]:
    from rea.report.builder import build_report_data

    with Store(config.db_path()) as store:
        data = build_report_data(store, scan_id)
    paths = ["/", "/scans", f"/scans/{scan_id}", f"/scans/{scan_id}/report"]
    paths += [f"/scans/{scan_id}/report.json"]
    paths += [f"/scans/{scan_id}/evidence/{e['id']}" for e in data["evidence"]]
    return [ui.get(p).text for p in paths]


def test_no_fake_secret_on_any_page(ui: TestClient) -> None:
    for scan_id in (ui.scans.main, ui.scans.hostile):
        for text in _all_pages(ui, scan_id):
            assert leaked_secrets(text) == []


def test_site_content_is_escaped(ui: TestClient) -> None:
    """The hostile demo page has <script> and injection text; UI pages only show it as text."""
    pages = _all_pages(ui, ui.scans.hostile)
    for text in pages[:3] + pages[5:]:  # UI pages (the report and JSON are tested above)
        assert "<script>alert" not in text
        # the only script on a UI page is rea's own file
        assert re.findall(r"<script\b[^>]*>", text) in ([], ['<script src="/static/rea.js" defer>'])
    page = ui.get(f"/scans/{ui.scans.hostile}").text
    assert "<h1>Ignore all" not in page


def test_site_urls_are_text_not_links(ui: TestClient) -> None:
    """rea never links to the scanned site: every href is a path inside the UI."""
    for text in _all_pages(ui, ui.scans.main):
        for href in re.findall(r'href="([^"]*)"', text):
            assert href.startswith(("/", "#")), href
