"""Security milestone 3: command injection, SSTI, open redirect, CRLF/header injection."""

from __future__ import annotations

from pathlib import Path

import pytest

from rea import config
from rea.core.analyser import AnalysisContext
from rea.core.models import FindingKind, Scan, ScanStatus, Severity, Target, TargetKind
from rea.security.injection_advanced import ADVANCED_CHECKS
from rea.security.scanner import DEFAULT_CHECKS, SecurityAnalyser
from rea.storage import Store
from vuln_site import start_target_site


def _run(store: Store, base_url: str, checks=ADVANCED_CHECKS):
    target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator=base_url))
    scan = store.create_scan(Scan(target_id=target.id))
    ctx = AnalysisContext(store, scan, target, {}, "security.injection")
    return SecurityAnalyser(checks=checks).run(ctx)


@pytest.fixture
def findings(rea_home: Path):
    site = start_target_site("vuln")
    try:
        with Store(config.db_path()) as store:
            result = _run(store, site.base_url)
        yield {f.title: f for f in result.findings}
    finally:
        site.stop()


def test_command_injection(findings) -> None:
    f = findings["Command injection"]
    assert f.confidence.label.value == "confirmed"
    assert f.attributes["severity"] == Severity.CRITICAL.value
    assert f.attributes["parameter"] == "host"


def test_ssti(findings) -> None:
    f = findings["Server-side template injection"]
    assert f.confidence.label.value == "confirmed"
    assert f.attributes["severity"] == Severity.HIGH.value
    assert f.attributes["parameter"] == "name"


def test_open_redirect(findings) -> None:
    f = findings["Open redirect"]
    assert f.confidence.label.value == "confirmed"
    assert f.attributes["severity"] == Severity.MEDIUM.value
    assert f.attributes["parameter"] == "next"


def test_crlf_injection(findings) -> None:
    f = findings["CRLF / HTTP response header injection"]
    assert f.confidence.label.value == "confirmed"
    assert f.attributes["severity"] == Severity.HIGH.value
    assert f.attributes["parameter"] == "lang"


def test_each_is_found_once(findings) -> None:
    # exactly the four advanced findings, no duplicates, no noise
    assert len(findings) == 4


def test_all_are_vulnerabilities_with_evidence(findings) -> None:
    for f in findings.values():
        assert f.kind == FindingKind.VULNERABILITY
        assert f.evidence_ids
        assert f.attributes["remediation"]


def test_secure_site_has_no_advanced_findings(rea_home: Path) -> None:
    site = start_target_site("secure")
    try:
        with Store(config.db_path()) as store:
            result = _run(store, site.base_url)
        assert result.findings == []
    finally:
        site.stop()


def test_open_redirect_only_tests_redirect_params(rea_home: Path) -> None:
    """Open redirect must not fire on a non-redirect reflecting parameter."""
    site = start_target_site("vuln")
    try:
        with Store(config.db_path()) as store:
            from rea.security.injection_advanced import check_open_redirect

            result = _run(store, site.base_url, checks=[check_open_redirect])
        params = {f.attributes["parameter"] for f in result.findings}
        assert params <= {"next"}  # only the redirect-style param, never q/name/host
    finally:
        site.stop()


def test_default_checks_includes_advanced() -> None:
    names = [c.__name__ for c in DEFAULT_CHECKS]
    for name in (
        "check_command_injection",
        "check_ssti",
        "check_open_redirect",
        "check_crlf_injection",
    ):
        assert name in names
    assert len(DEFAULT_CHECKS) == 13


def test_full_scan_through_pipeline(rea_home: Path) -> None:
    from rea.core.pipeline import run_pipeline

    site = start_target_site("vuln")
    try:
        with Store(config.db_path()) as store:
            scan = run_pipeline(
                store,
                Target(kind=TargetKind.WEBSITE, locator=site.base_url),
                [SecurityAnalyser()],
            )
            assert scan.status == ScanStatus.COMPLETED
            titles = {
                f.title for f in store.get_findings(scan.id) if f.kind == FindingKind.VULNERABILITY
            }
        for expected in (
            "Command injection",
            "Server-side template injection",
            "Open redirect",
            "CRLF / HTTP response header injection",
            "Reflected cross-site scripting (XSS)",  # earlier milestone still runs
            "No Content-Security-Policy header",  # config checks still run
        ):
            assert expected in titles
    finally:
        site.stop()
