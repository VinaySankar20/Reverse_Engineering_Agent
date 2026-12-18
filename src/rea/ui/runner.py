"""Runs one scan at a time in the background, for the home-page scan box.

The UI server must stay responsive, so a scan runs in a worker thread, not the
request. Only one runs at a time; starting another while one is in progress is
refused. The worker opens its own database connection (SQLite connections are
not shared across threads).

A passive scan is allowed for any http(s) URL (the same as `rea scan`). A
security scan is allowed only for a local target; the gate is checked here and
again inside the scanner, and there is no override.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Literal

from rea import config
from rea.core.masking import mask_url
from rea.storage import Store

Mode = Literal["passive", "security"]
State = Literal["idle", "running", "done", "failed"]


class ScanBusyError(RuntimeError):
    """A scan is already running."""


class ScanInputError(ValueError):
    """The URL or mode is not acceptable (e.g. a non-local security target)."""


@dataclass
class Job:
    url_masked: str
    mode: Mode
    state: State = "running"
    scan_id: str | None = None
    scan_status: str | None = None
    error: str | None = None
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def as_dict(self) -> dict:
        elapsed = (self.finished_at or time.time()) - self.started_at
        return {
            "state": self.state,
            "mode": self.mode,
            "url": self.url_masked,
            "scan_id": self.scan_id,
            "scan_status": self.scan_status,
            "error": self.error,
            "elapsed_seconds": round(elapsed, 1),
        }


class ScanRunner:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._job: Job | None = None
        self._thread: threading.Thread | None = None

    def status(self) -> dict | None:
        with self._lock:
            return self._job.as_dict() if self._job else None

    def is_running(self) -> bool:
        with self._lock:
            return self._job is not None and self._job.state == "running"

    def start(self, url: str, mode: Mode) -> dict:
        """Validate, then start a scan in the background. Raises on bad input or if busy."""
        from rea.scan_runner import BadScanUrlError, check_scan_url
        from rea.security.gate import LocalTargetError, require_local_target

        url = (url or "").strip()
        if mode not in ("passive", "security"):
            raise ScanInputError("Choose a passive or a security scan.")
        try:
            if mode == "security":
                require_local_target(url)
            else:
                check_scan_url(url)
        except (BadScanUrlError, LocalTargetError) as exc:
            raise ScanInputError(str(exc)) from None

        with self._lock:
            if self._job is not None and self._job.state == "running":
                raise ScanBusyError("A scan is already running. Wait for it to finish.")
            self._job = Job(url_masked=mask_url(url), mode=mode)
            self._thread = threading.Thread(
                target=self._run, args=(url, mode), daemon=True, name="rea-ui-scan"
            )
            self._thread.start()
            return self._job.as_dict()

    def _run(self, url: str, mode: Mode) -> None:
        from rea.scan_runner import scan_website, security_scan

        try:
            with Store(config.db_path()) as store:
                if mode == "security":
                    outcome = security_scan(store, url)
                else:
                    outcome = scan_website(store, url)
            with self._lock:
                assert self._job is not None
                self._job.scan_id = outcome.scan.id
                self._job.scan_status = outcome.scan.status.value
                self._job.state = "done"
                self._job.finished_at = time.time()
        except Exception as exc:  # report, never crash the server thread
            with self._lock:
                if self._job is not None:
                    self._job.state = "failed"
                    self._job.error = f"{type(exc).__name__}: {exc}"
                    self._job.finished_at = time.time()
