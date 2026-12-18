"""Home-page scan box: the background runner and the /scan routes."""

from __future__ import annotations

import time
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rea.ui import UIConfig, create_app
from rea.ui.runner import ScanBusyError, ScanInputError, ScanRunner

BASE = "http://127.0.0.1:8770"
TOKEN = "test-token-run"


def _fake_outcome(scan_id: str, status: str = "completed"):
    scan = types.SimpleNamespace(id=scan_id, status=types.SimpleNamespace(value=status))
    return types.SimpleNamespace(scan=scan)


@pytest.fixture
def patched_scans(monkeypatch: pytest.MonkeyPatch):
    """Replace the real scan functions so the runner does no network work."""
    calls: list[tuple[str, str]] = []

    def fake_scan_website(store, url, **kw):
        calls.append(("passive", url))
        return _fake_outcome("scan_" + "a" * 16)

    def fake_security_scan(store, url, **kw):
        calls.append(("security", url))
        return _fake_outcome("scan_" + "b" * 16)

    monkeypatch.setattr("rea.scan_runner.scan_website", fake_scan_website)
    monkeypatch.setattr("rea.scan_runner.security_scan", fake_security_scan)
    return calls


@pytest.fixture
def client(rea_home: Path, patched_scans):
    cfg = UIConfig(browser_check=False, token=TOKEN, runner=ScanRunner())
    with TestClient(create_app(cfg), base_url=BASE) as c:
        c.calls = patched_scans
        yield c


def _wait_idle(client: TestClient, timeout: float = 3.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = client.get("/scan/status").json()["job"]
        if job and job["state"] != "running":
            return job
        time.sleep(0.02)
    raise AssertionError("scan did not finish in time")


# -- the runner on its own ----------------------------------------------------


def test_runner_rejects_bad_url(rea_home: Path) -> None:
    with pytest.raises(ScanInputError):
        ScanRunner().start("not a url", "passive")


def test_runner_rejects_non_local_security_target(rea_home: Path) -> None:
    with pytest.raises(ScanInputError) as exc:
        ScanRunner().start("https://example.com/", "security")
    assert "local" in str(exc.value).lower()


def test_runner_rejects_unknown_mode(rea_home: Path) -> None:
    with pytest.raises(ScanInputError):
        ScanRunner().start("http://127.0.0.1/", "wat")


def test_runner_runs_and_reports(rea_home: Path, patched_scans) -> None:
    runner = ScanRunner()
    runner.start("https://example.com/", "passive")
    for _ in range(150):
        if not runner.is_running():
            break
        time.sleep(0.02)
    job = runner.status()
    assert job["state"] == "done"
    assert job["scan_id"].startswith("scan_")
    assert patched_scans == [("passive", "https://example.com/")]


def test_runner_refuses_second_scan_while_busy(rea_home: Path, monkeypatch) -> None:
    import threading

    gate = threading.Event()
    monkeypatch.setattr(
        "rea.scan_runner.scan_website",
        lambda store, url, **kw: gate.wait(2) or _fake_outcome("scan_" + "c" * 16),
    )
    runner = ScanRunner()
    runner.start("https://a.example/", "passive")
    try:
        with pytest.raises(ScanBusyError):
            runner.start("https://b.example/", "passive")
    finally:
        gate.set()


# -- the routes ---------------------------------------------------------------


def test_start_passive_scan(client: TestClient) -> None:
    r = client.post(
        "/scan",
        data={"csrf_token": TOKEN, "url": "https://example.com/", "mode": "passive"},
        headers={"origin": BASE},
        follow_redirects=False,
    )
    assert r.status_code == 303
    job = _wait_idle(client)
    assert job["mode"] == "passive"
    assert job["scan_id"]
    assert ("passive", "https://example.com/") in client.calls


def test_start_security_scan_local(client: TestClient) -> None:
    r = client.post(
        "/scan",
        data={"csrf_token": TOKEN, "url": "http://127.0.0.1:8798/", "mode": "security"},
        headers={"origin": BASE},
        follow_redirects=False,
    )
    assert r.status_code == 303
    job = _wait_idle(client)
    assert job["mode"] == "security"


def test_security_scan_of_non_local_is_refused(client: TestClient) -> None:
    r = client.post(
        "/scan",
        data={"csrf_token": TOKEN, "url": "https://example.com/", "mode": "security"},
        headers={"origin": BASE},
    )
    assert r.status_code == 400
    assert "local targets" in r.text
    assert client.calls == []  # nothing ran


def test_bad_url_is_refused(client: TestClient) -> None:
    r = client.post(
        "/scan",
        data={"csrf_token": TOKEN, "url": "ftp://nope", "mode": "passive"},
        headers={"origin": BASE},
    )
    assert r.status_code == 400
    assert client.calls == []


def test_scan_needs_the_token(client: TestClient) -> None:
    r = client.post(
        "/scan",
        data={"url": "https://example.com/", "mode": "passive"},
        headers={"origin": BASE},
    )
    assert r.status_code == 403
    assert client.calls == []


def test_scan_rejects_cross_site(client: TestClient) -> None:
    r = client.post(
        "/scan",
        data={"csrf_token": TOKEN, "url": "https://example.com/", "mode": "passive"},
        headers={"origin": "http://evil.example"},
    )
    assert r.status_code == 403


def test_home_shows_the_scan_form(client: TestClient) -> None:
    text = client.get("/").text
    assert 'action="/scan"' in text
    assert 'name="url"' in text
    assert 'value="passive"' in text and 'value="security"' in text
    assert f'name="csrf_token" value="{TOKEN}"' in text


def test_scan_status_json(client: TestClient) -> None:
    assert client.get("/scan/status").json() == {"job": None}
