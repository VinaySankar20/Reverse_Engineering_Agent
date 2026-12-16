"""One way to run a website scan, used by `rea scan` and by a confirmed scan in `rea chat`.

Both paths therefore share exactly the same safety limits (page limit, delay,
robots.txt, no forms, stop when blocked) and the same masking.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from rea import config
from rea.core.models import Evidence, Finding, Limitation, Scan, Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.storage import Store

DEFAULT_MAX_PAGES = 5
DEFAULT_DELAY = 1.0
DEFAULT_TIMEOUT = 30.0


class BadScanUrlError(ValueError):
    pass


def check_scan_url(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise BadScanUrlError("Give a full http(s) URL, for example https://example.com")
    return url.strip()


@dataclass
class ScanOutcome:
    scan: Scan
    findings: list[Finding] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    limitations: list[Limitation] = field(default_factory=list)
    fingerprints_installed: bool = True
    report_html: Path | None = None
    report_json: Path | None = None


def scan_website(
    store: Store,
    url: str,
    max_pages: int = DEFAULT_MAX_PAGES,
    timeout: float = DEFAULT_TIMEOUT,
    delay: float = DEFAULT_DELAY,
    out: Path | None = None,
    write_report: bool = True,
) -> ScanOutcome:
    from rea.fingerprints import FingerprintsMissingError, load_installed
    from rea.web.pipeline import website_analysers

    url = check_scan_url(url)
    try:
        db = load_installed()
        installed = True
    except FingerprintsMissingError:
        db, installed = None, False
    settings = {
        "max_pages": max_pages,
        "timeout": timeout,
        "delay": delay,
        "out": str(out) if out else None,
    }
    scan = run_pipeline(
        store, Target(kind=TargetKind.WEBSITE, locator=url), website_analysers(db), settings
    )
    outcome = ScanOutcome(
        scan=scan,
        findings=store.get_findings(scan.id),
        evidence=store.get_evidence(scan.id),
        limitations=store.get_limitations(scan.id),
        fingerprints_installed=installed,
    )
    if write_report:
        from rea.report import build_report_data, write_reports

        outcome.report_html, outcome.report_json = write_reports(
            build_report_data(store, scan.id), out or (config.scans_dir() / scan.id)
        )
    return outcome
