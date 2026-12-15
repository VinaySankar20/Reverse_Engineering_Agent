"""Download and install fingerprints from enthec/webappanalyzer.

Layout on disk (inside the rea data folder, never the repository):

    fingerprints/
      current.json              {"commit": "<sha>"}
      <sha>/
        manifest.json           source, commit, date, licence, counts
        LICENSE                 the project's GPL-3.0 licence text
        categories.json
        groups.json
        technologies/_.json a.json ... z.json

Every install is pinned to an exact commit, so a scan can say exactly which
fingerprint data it used.
"""

from __future__ import annotations

import json
import re
import shutil
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rea import config
from rea.fingerprints.loader import FingerprintDB, load_dir

REPO = "enthec/webappanalyzer"
LICENCE = "GPL-3.0"
API = f"https://api.github.com/repos/{REPO}"
RAW = "https://raw.githubusercontent.com/" + REPO + "/{sha}/{path}"
USER_AGENT = "rea-setup"  # generic; no personal details
_SAFE_FILE = re.compile(r"[a-z_]\.json")
_SAFE_SHA = re.compile(r"[0-9a-f]{40}")

Fetch = Callable[[str], bytes]


class FingerprintsMissingError(RuntimeError):
    pass


def _http_get(url: str) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def fingerprints_root() -> Path:
    path = config.data_dir() / "fingerprints"
    path.mkdir(parents=True, exist_ok=True)
    return path


def install(
    ref: str = "main",
    root: Path | None = None,
    fetch: Fetch = _http_get,
    log: Callable[[str], None] = lambda _msg: None,
) -> dict[str, Any]:
    """Download one pinned commit of the fingerprint data. Returns its manifest."""
    root = root or fingerprints_root()
    commit = json.loads(fetch(f"{API}/commits/{ref}"))
    sha = commit["sha"]
    if not _SAFE_SHA.fullmatch(sha):
        raise ValueError(f"unexpected commit id from GitHub: {sha!r}")
    date = commit.get("commit", {}).get("committer", {}).get("date")
    log(f"Fingerprint data: {REPO} commit {sha[:12]} ({date})")

    listing = json.loads(fetch(f"{API}/contents/src/technologies?ref={sha}"))
    names = sorted(
        item["name"] for item in listing if _SAFE_FILE.fullmatch(str(item.get("name", "")))
    )
    if not names:
        raise ValueError("no technology files found in the fingerprint repository")

    tmp = root / f".download-{sha}"
    shutil.rmtree(tmp, ignore_errors=True)
    (tmp / "technologies").mkdir(parents=True)
    tech_count = 0
    for name in names:
        data = fetch(RAW.format(sha=sha, path=f"src/technologies/{name}"))
        parsed = json.loads(data)  # validate before writing
        if not isinstance(parsed, dict):
            raise ValueError(f"{name} is not a JSON object")
        tech_count += len(parsed)
        (tmp / "technologies" / name).write_bytes(data)
    for rel, target in (
        ("src/categories.json", "categories.json"),
        ("src/groups.json", "groups.json"),
    ):
        data = fetch(RAW.format(sha=sha, path=rel))
        json.loads(data)
        (tmp / target).write_bytes(data)
    (tmp / "LICENSE").write_bytes(fetch(RAW.format(sha=sha, path="LICENSE")))

    manifest = {
        "source": f"https://github.com/{REPO}",
        "commit": sha,
        "commit_date": date,
        "licence": LICENCE,
        "downloaded_at": datetime.now(UTC).isoformat(),
        "files": len(names),
        "technologies": tech_count,
    }
    (tmp / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    db = load_dir(tmp)  # make sure it loads before switching to it
    manifest["patterns_total"] = db.patterns_total
    manifest["patterns_failed"] = db.patterns_failed
    (tmp / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    final = root / sha
    shutil.rmtree(final, ignore_errors=True)
    tmp.rename(final)
    (root / "current.json").write_text(json.dumps({"commit": sha}), encoding="utf-8")
    log(
        f"Installed {tech_count} technologies ({db.patterns_failed} of {db.patterns_total} "
        "patterns could not be used in Python and will be skipped)."
    )
    return manifest


def _current_dir(root: Path) -> Path | None:
    pointer = root / "current.json"
    if not pointer.exists():
        return None
    sha = json.loads(pointer.read_text(encoding="utf-8")).get("commit", "")
    path = root / sha
    return path if _SAFE_SHA.fullmatch(sha) and path.is_dir() else None


def installed_manifest(root: Path | None = None) -> dict[str, Any] | None:
    path = _current_dir(root or fingerprints_root())
    if path is None:
        return None
    return json.loads((path / "manifest.json").read_text(encoding="utf-8"))


def load_installed(root: Path | None = None) -> FingerprintDB:
    path = _current_dir(root or fingerprints_root())
    if path is None:
        raise FingerprintsMissingError("Technology fingerprints are not installed. Run: rea setup")
    return load_dir(path)
