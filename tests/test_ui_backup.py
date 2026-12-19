"""The home-page 'Back up to GitHub' button: the background runner and /backup routes."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rea import backup
from rea.ui import UIConfig, create_app
from rea.ui.backup_runner import BackupBusyError, BackupRunner

BASE = "http://127.0.0.1:8770"
TOKEN = "test-token-bk"


@pytest.fixture
def client(rea_home: Path):
    cfg = UIConfig(browser_check=False, token=TOKEN, backup_runner=BackupRunner())
    with TestClient(create_app(cfg), base_url=BASE) as c:
        yield c


def _wait_idle(client: TestClient, timeout: float = 3.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = client.get("/backup/status").json()["job"]
        if job and job["state"] != "running":
            return job
        time.sleep(0.02)
    raise AssertionError("backup did not finish in time")


def _make_backup_repo() -> Path:
    bdir = backup.backup_dir()
    (bdir / ".git").mkdir(parents=True)
    return bdir


# -- the runner ---------------------------------------------------------------


def test_runner_reports_backup_error(rea_home: Path) -> None:
    runner = BackupRunner()
    runner.start()  # no backup repo set up -> BackupError inside the thread
    for _ in range(150):
        if not runner.is_running():
            break
        time.sleep(0.02)
    job = runner.status()
    assert job["state"] == "failed"
    assert "No backup repo" in job["error"]


def test_runner_refuses_second_while_running(rea_home: Path, monkeypatch) -> None:
    import threading

    gate = threading.Event()

    def slow():
        gate.wait(2)
        return backup.BackupResult(pushed=True, scans=1, slug="a/b", note="ok")

    monkeypatch.setattr("rea.backup.run_backup", lambda *a, **k: slow())
    runner = BackupRunner()
    runner.start()
    try:
        with pytest.raises(BackupBusyError):
            runner.start()
    finally:
        gate.set()


def test_runner_reports_success(rea_home: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        "rea.backup.run_backup",
        lambda *a, **k: backup.BackupResult(
            pushed=True,
            scans=2,
            slug="alice/rea-scans",
            note="Pushed 2 scan(s) to alice/rea-scans.",
        ),
    )
    runner = BackupRunner()
    runner.start()
    for _ in range(150):
        if not runner.is_running():
            break
        time.sleep(0.02)
    job = runner.status()
    assert job["state"] == "done"
    assert job["pushed"] and job["scans"] == 2
    assert job["slug"] == "alice/rea-scans"


# -- the routes ---------------------------------------------------------------


def test_backup_needs_token(client: TestClient) -> None:
    assert client.post("/backup", headers={"origin": BASE}).status_code == 403


def test_backup_rejects_cross_site(client: TestClient) -> None:
    r = client.post(
        "/backup", data={"csrf_token": TOKEN}, headers={"origin": "http://evil.example"}
    )
    assert r.status_code == 403


def test_backup_runs_and_reports(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(
        "rea.backup.run_backup",
        lambda *a, **k: backup.BackupResult(
            pushed=True,
            scans=1,
            slug="alice/rea-scans",
            note="Pushed 1 scan(s) to alice/rea-scans.",
        ),
    )
    r = client.post(
        "/backup", data={"csrf_token": TOKEN}, headers={"origin": BASE}, follow_redirects=False
    )
    assert r.status_code == 303
    job = _wait_idle(client)
    assert job["state"] == "done" and job["pushed"]


def test_backup_status_json(client: TestClient) -> None:
    assert client.get("/backup/status").json() == {"job": None}


def test_confirm_private_checkbox_passes_allow_unverified(client: TestClient, monkeypatch) -> None:
    seen = {}

    def fake_run_backup(scan_ids=None, allow_unverified=False):
        seen["allow_unverified"] = allow_unverified
        return backup.BackupResult(pushed=True, scans=1, slug="alice/rea-scans", note="ok")

    monkeypatch.setattr("rea.backup.run_backup", fake_run_backup)
    client.post(
        "/backup",
        data={"csrf_token": TOKEN, "allow_unverified": "on"},
        headers={"origin": BASE},
        follow_redirects=False,
    )
    _wait_idle(client)
    assert seen["allow_unverified"] is True


def test_unchecked_box_keeps_the_safe_default(client: TestClient, monkeypatch) -> None:
    seen = {}

    def fake_run_backup(scan_ids=None, allow_unverified=False):
        seen["allow_unverified"] = allow_unverified
        return backup.BackupResult(pushed=False, note="No scans to back up.")

    monkeypatch.setattr("rea.backup.run_backup", fake_run_backup)
    client.post("/backup", data={"csrf_token": TOKEN}, headers={"origin": BASE})
    _wait_idle(client)
    assert seen["allow_unverified"] is False


# -- the home page panel ------------------------------------------------------


def test_home_shows_setup_hint_when_no_repo(client: TestClient) -> None:
    text = client.get("/").text
    assert "No backup repo set up yet" in text
    assert "backup --init" in text
    assert 'action="/backup"' not in text  # no button until a repo exists


def test_home_shows_button_when_repo_ready(client: TestClient, rea_home: Path) -> None:
    _make_backup_repo()
    text = client.get("/").text
    assert 'action="/backup"' in text
    assert "Back up now" in text
    assert f'name="csrf_token" value="{TOKEN}"' in text
