"""Backup to a private GitHub repo: safety checks and the copy/commit/push flow.

git and gh are stubbed, so these tests never touch the network or a real repo.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rea import backup, config
from rea.backup import BackupError, BackupResult, parse_slug, run_backup
from rea.core.models import Scan, Target, TargetKind
from rea.storage import Store


@pytest.fixture
def fake_git(monkeypatch: pytest.MonkeyPatch):
    """Record git calls; simulate 'remote get-url' and 'status --porcelain'."""
    calls: list[list[str]] = []
    state = {"remote": "https://github.com/alice/rea-scans.git", "dirty": True}

    def _git(args, cwd=None, timeout=backup.GIT_TIMEOUT):
        calls.append(args)
        if args[:2] == ["remote", "get-url"]:
            return state["remote"]
        if args[:1] == ["status"]:
            return " M index.json" if state["dirty"] else ""
        return ""

    monkeypatch.setattr(backup, "_git", _git)
    _git.calls = calls
    _git.state = state
    return _git


@pytest.fixture
def private(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(backup, "_gh_visibility", lambda slug: "PRIVATE")


def _make_backup_repo() -> Path:
    bdir = backup.backup_dir()
    (bdir / ".git").mkdir(parents=True)
    return bdir


def _add_scan_with_report(status: str = "completed") -> str:
    with Store(config.db_path()) as store:
        target = store.upsert_target(
            Target(kind=TargetKind.WEBSITE, locator="http://127.0.0.1:8798/")
        )
        from rea.core.models import ScanStatus

        scan = store.create_scan(Scan(target_id=target.id, status=ScanStatus(status)))
    folder = config.scans_dir() / scan.id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.html").write_text("<!doctype html><h1>report</h1>", encoding="utf-8")
    (folder / "report.json").write_text('{"schema": "rea.report/1"}', encoding="utf-8")
    return scan.id


# -- slug parsing -------------------------------------------------------------


@pytest.mark.parametrize(
    "url,slug",
    [
        ("https://github.com/alice/rea-scans.git", "alice/rea-scans"),
        ("https://github.com/alice/rea-scans", "alice/rea-scans"),
        ("git@github.com:alice/rea-scans.git", "alice/rea-scans"),
        ("ssh://git@github.com/alice/rea-scans.git", "alice/rea-scans"),
        ("https://example.com/x/y", None),
    ],
)
def test_parse_slug(url: str, slug: str | None) -> None:
    assert parse_slug(url) == slug


# -- safety checks ------------------------------------------------------------


def test_refuses_without_a_backup_repo(rea_home: Path) -> None:
    with pytest.raises(BackupError, match="No backup repo yet"):
        run_backup()


def test_refuses_public_repo(rea_home: Path, fake_git, monkeypatch) -> None:
    _make_backup_repo()
    monkeypatch.setattr(backup, "_gh_visibility", lambda slug: "PUBLIC")
    with pytest.raises(BackupError, match="PUBLIC"):
        run_backup()
    assert not any(a[:1] == ["push"] for a in fake_git.calls)


def test_refuses_when_privacy_unverified(rea_home: Path, fake_git, monkeypatch) -> None:
    _make_backup_repo()
    monkeypatch.setattr(backup, "_gh_visibility", lambda slug: None)
    with pytest.raises(BackupError, match="private"):
        run_backup()
    assert not any(a[:1] == ["push"] for a in fake_git.calls)


def test_allow_unverified_overrides(rea_home: Path, fake_git, monkeypatch) -> None:
    _make_backup_repo()
    monkeypatch.setattr(backup, "_gh_visibility", lambda slug: None)
    _add_scan_with_report()
    result = run_backup(allow_unverified=True)
    assert result.pushed


def test_refuses_the_code_repo(rea_home: Path, fake_git, private) -> None:
    _make_backup_repo()
    fake_git.state["remote"] = "https://github.com/VinaySankar20/Reverse_Engineering_Agent.git"
    with pytest.raises(BackupError, match="source repo"):
        run_backup()
    assert not any(a[:1] == ["push"] for a in fake_git.calls)


def test_init_refuses_code_repo(rea_home: Path, fake_git) -> None:
    from rea.backup import init_backup

    with pytest.raises(BackupError, match="source repo"):
        init_backup("https://github.com/VinaySankar20/Reverse_Engineering_Agent.git")


# -- the happy path -----------------------------------------------------------


def test_pushes_reports_and_index(rea_home: Path, fake_git, private) -> None:
    _make_backup_repo()
    sid = _add_scan_with_report()
    result = run_backup()
    assert isinstance(result, BackupResult) and result.pushed
    assert result.scans == 1
    assert result.slug == "alice/rea-scans"

    bdir = backup.backup_dir()
    assert (bdir / "scans" / sid / "report.html").is_file()
    assert (bdir / "scans" / sid / "report.json").is_file()
    index = json.loads((bdir / "index.json").read_text(encoding="utf-8"))
    assert index["scans"][0]["id"] == sid
    assert (bdir / "README.md").is_file()

    # it committed and pushed, and never copied the database
    assert any(a[:1] == ["push"] for a in fake_git.calls)
    assert any(a[:1] == ["commit"] for a in fake_git.calls)
    assert not (bdir / "rea.db").exists()


def test_only_report_files_are_copied(rea_home: Path, fake_git, private) -> None:
    sid = _add_scan_with_report()
    # a stray sensitive file in the scan folder must NOT be copied
    (config.scans_dir() / sid / "secret.log").write_text("do not copy me", encoding="utf-8")
    _make_backup_repo()
    run_backup()
    copied = list((backup.backup_dir() / "scans" / sid).iterdir())
    names = {p.name for p in copied}
    assert "secret.log" not in names
    assert "report.html" in names


def test_nothing_to_push_when_unchanged(rea_home: Path, fake_git, private) -> None:
    _make_backup_repo()
    _add_scan_with_report()
    fake_git.state["dirty"] = False  # git reports no changes
    result = run_backup()
    assert not result.pushed
    assert "up to date" in result.note.lower()
    assert not any(a[:1] == ["push"] for a in fake_git.calls)


def test_no_scans_is_a_clean_noop(rea_home: Path, fake_git, private) -> None:
    _make_backup_repo()
    result = run_backup()
    assert not result.pushed
    assert "no scans" in result.note.lower()


def test_one_scan_only(rea_home: Path, fake_git, private) -> None:
    keep = _add_scan_with_report()
    _add_scan_with_report()
    _make_backup_repo()
    result = run_backup([keep])
    assert result.scans == 1
    assert (backup.backup_dir() / "scans" / keep / "report.html").is_file()


# -- the CLI ------------------------------------------------------------------


def test_cli_backup_without_repo(rea_home: Path) -> None:
    from typer.testing import CliRunner

    from rea.cli import app

    result = CliRunner().invoke(app, ["backup"])
    assert result.exit_code == 2
    assert "backup --init" in result.output or "No backup repo" in result.output


def test_cli_backup_runs(rea_home: Path, fake_git, private) -> None:
    from typer.testing import CliRunner

    from rea.cli import app

    _make_backup_repo()
    _add_scan_with_report()
    result = CliRunner().invoke(app, ["backup"])
    assert result.exit_code == 0
    assert "Pushed" in result.output
