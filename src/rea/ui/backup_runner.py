"""Runs a backup in the background for the home-page "Back up to GitHub" button.

A push talks to the network, so it runs off the request thread. Only one runs at
a time. The UI never bypasses the privacy check: it always runs with the safe
default, so a repo whose privacy cannot be confirmed is refused here (use the
`rea backup --allow-unverified` command if you are certain and have no `gh`).
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


class BackupBusyError(RuntimeError):
    """A backup is already running."""


@dataclass
class BackupJob:
    state: str = "running"  # running | done | failed
    note: str = ""
    pushed: bool = False
    scans: int = 0
    slug: str | None = None
    error: str | None = None
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def as_dict(self) -> dict:
        elapsed = (self.finished_at or time.time()) - self.started_at
        return {
            "state": self.state,
            "note": self.note,
            "pushed": self.pushed,
            "scans": self.scans,
            "slug": self.slug,
            "error": self.error,
            "elapsed_seconds": round(elapsed, 1),
        }


class BackupRunner:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._job: BackupJob | None = None
        self._thread: threading.Thread | None = None

    def status(self) -> dict | None:
        with self._lock:
            return self._job.as_dict() if self._job else None

    def is_running(self) -> bool:
        with self._lock:
            return self._job is not None and self._job.state == "running"

    def start(self, allow_unverified: bool = False) -> dict:
        with self._lock:
            if self._job is not None and self._job.state == "running":
                raise BackupBusyError("A backup is already running.")
            self._job = BackupJob()
            self._thread = threading.Thread(
                target=self._run, args=(allow_unverified,), daemon=True, name="rea-ui-backup"
            )
            self._thread.start()
            return self._job.as_dict()

    def _run(self, allow_unverified: bool = False) -> None:
        from rea.backup import BackupError, run_backup

        try:
            result = run_backup(allow_unverified=allow_unverified)
            with self._lock:
                assert self._job is not None
                self._job.state = "done"
                self._job.pushed = result.pushed
                self._job.scans = result.scans
                self._job.slug = result.slug
                self._job.note = result.note
                self._job.finished_at = time.time()
        except BackupError as exc:
            self._fail(str(exc))
        except Exception as exc:  # never crash the server thread
            self._fail(f"{type(exc).__name__}: {exc}")

    def _fail(self, message: str) -> None:
        with self._lock:
            if self._job is not None:
                self._job.state = "failed"
                self._job.error = message
                self._job.finished_at = time.time()
