"""Back up scan reports to a separate, private GitHub repo.

This is the one place rea sends data off your machine, so it is deliberately
cautious:

* You run it; nothing is pushed automatically.
* It pushes into a repo you cloned yourself (`rea backup init <url>`), using your
  own git sign-in. rea never handles a token.
* Before every push it refuses a repo that is public, or that looks like the rea
  source repo. It pushes only reports, guides and an index: never the database
  or logs.

Only report/guide files and a generated index are written. The report files are
already masked when they are produced, so no secrets leave the machine.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from rea import config
from rea.storage import Store

# Files copied for each scan, if they exist. Never the database or logs.
REPORT_FILES = [
    "report.html",
    "report.json",
    "rebuild-guide.html",
    "rebuild-guide.md",
    "rebuild-guide.json",
]

# The rea source repo must never be used as a backup target.
CODE_REPO_NAMES = {"reverse_engineering_agent", "rea"}

GIT_TIMEOUT = 180


class BackupError(RuntimeError):
    """Something is wrong with the backup setup or a safety check failed."""


@dataclass
class BackupResult:
    pushed: bool
    scans: int = 0
    remote: str = ""
    slug: str | None = None
    commit_message: str | None = None
    note: str = ""
    files: list[str] = field(default_factory=list)


def backup_dir() -> Path:
    return config.data_dir() / "backup"


# -- small seams (tests replace these) ---------------------------------------


def _git(args: list[str], cwd: Path | None = None, timeout: int = GIT_TIMEOUT) -> str:
    """Run a git command and return stdout. Raises BackupError on failure."""
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        raise BackupError("git is not installed or not on PATH.") from None
    except subprocess.TimeoutExpired:
        raise BackupError(f"git {' '.join(args)} timed out.") from None
    if proc.returncode != 0:
        raise BackupError(
            f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc.stdout.strip()


def _gh_visibility(slug: str) -> str | None:
    """Repo visibility via gh ('PUBLIC'/'PRIVATE'/'INTERNAL'), or None if it cannot be learnt."""
    try:
        proc = subprocess.run(
            ["gh", "repo", "view", slug, "--json", "visibility", "-q", ".visibility"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip().upper() or None


# -- helpers ------------------------------------------------------------------


def parse_slug(remote: str) -> str | None:
    """owner/repo from a GitHub remote URL (https or ssh), without a trailing .git."""
    remote = remote.strip()
    m = re.search(r"github\.com[:/]+([^/]+)/(.+?)(?:\.git)?/?$", remote)
    return f"{m.group(1)}/{m.group(2)}" if m else None


def _is_code_repo(slug: str | None, remote: str) -> bool:
    name = (slug.split("/")[-1] if slug else Path(remote).stem).lower()
    return name in CODE_REPO_NAMES


def _remote_url(repo: Path) -> str:
    return _git(["remote", "get-url", "origin"], cwd=repo)


# -- public API ---------------------------------------------------------------


def init_backup(repo_url: str) -> Path:
    """Clone the private backup repo into ~/.rea/backup (uses your own git sign-in)."""
    bdir = backup_dir()
    if (bdir / ".git").exists():
        raise BackupError(
            f"A backup repo already exists at {bdir}. Remove it to re-point, or just run "
            "'rea backup'."
        )
    slug = parse_slug(repo_url)
    if _is_code_repo(slug, repo_url):
        raise BackupError("That looks like the rea source repo. Use a separate, empty repo.")
    bdir.parent.mkdir(parents=True, exist_ok=True)
    if bdir.exists() and any(bdir.iterdir()):
        raise BackupError(f"{bdir} is not empty. Remove it first.")
    _git(["clone", repo_url, str(bdir)])
    return bdir


def _scan_rows(store: Store, scan_ids: list[str] | None) -> list[dict]:
    rows = store.list_scans()
    if scan_ids is not None:
        wanted = set(scan_ids)
        rows = [r for r in rows if r["id"] in wanted]
    return rows


def _write_index(bdir: Path, rows: list[dict]) -> None:
    index = {
        "generated_at": datetime.now(UTC).isoformat(),
        "scans": [
            {
                "id": r["id"],
                "target": r["locator"],
                "status": r["status"],
                "started_at": r["started_at"],
                "findings": r["finding_count"],
                "evidence": r["evidence_count"],
            }
            for r in rows
        ],
    }
    (bdir / "index.json").write_text(
        json.dumps(index, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    lines = [
        "# rea scan backups",
        "",
        f"{len(rows)} scan(s). Updated {index['generated_at'][:19].replace('T', ' ')} UTC.",
        "",
        "| Scan | Target | Status | Findings |",
        "|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| [{r['id']}](scans/{r['id']}/report.html) | {r['locator']} | "
            f"{r['status']} | {r['finding_count']} |"
        )
    (bdir / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _copy_reports(bdir: Path, rows: list[dict]) -> list[str]:
    copied: list[str] = []
    src_root = config.scans_dir()
    for r in rows:
        src = src_root / r["id"]
        if not src.is_dir():
            continue
        dest = bdir / "scans" / r["id"]
        dest.mkdir(parents=True, exist_ok=True)
        for name in REPORT_FILES:
            f = src / name
            if f.is_file():
                shutil.copy2(f, dest / name)
                copied.append(f"scans/{r['id']}/{name}")
    return copied


def run_backup(scan_ids: list[str] | None = None, allow_unverified: bool = False) -> BackupResult:
    """Copy reports into the backup repo, commit and push. Safety-checked first."""
    bdir = backup_dir()
    if not (bdir / ".git").exists():
        raise BackupError(
            "No backup repo yet. Set one up once with: rea backup init <your-private-repo-url>"
        )
    remote = _remote_url(bdir)
    slug = parse_slug(remote)
    if _is_code_repo(slug, remote):
        raise BackupError(
            f"Refusing to push to {remote}: that is the rea source repo, not a data backup."
        )
    visibility = _gh_visibility(slug) if slug else None
    if visibility == "PUBLIC":
        raise BackupError(
            f"Refusing to push: {slug} is a PUBLIC repo. Scan reports must go to a private repo."
        )
    if visibility is None and not allow_unverified:
        raise BackupError(
            f"Could not confirm {slug or remote} is private (gh not available or not signed in). "
            "If you are sure it is private, re-run with --allow-unverified."
        )

    with Store(config.db_path()) as store:
        rows = _scan_rows(store, scan_ids)
    if not rows:
        return BackupResult(pushed=False, remote=remote, slug=slug, note="No scans to back up.")

    files = _copy_reports(bdir, rows)
    _write_index(bdir, rows)
    _git(["add", "-A"], cwd=bdir)
    status = _git(["status", "--porcelain"], cwd=bdir)
    if not status.strip():
        return BackupResult(
            pushed=False, scans=len(rows), remote=remote, slug=slug, note="Already up to date."
        )
    stamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    message = f"rea backup: {len(rows)} scan(s), {stamp}"
    _git(["commit", "-m", message], cwd=bdir)
    _git(["push", "-u", "origin", "HEAD"], cwd=bdir)  # -u origin HEAD works on a fresh empty repo
    return BackupResult(
        pushed=True,
        scans=len(rows),
        remote=remote,
        slug=slug,
        commit_message=message,
        note=f"Pushed {len(rows)} scan(s) to {slug or remote}.",
        files=files,
    )
