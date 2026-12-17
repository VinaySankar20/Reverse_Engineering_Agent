"""Security milestone 1: the local-only gate, config checks, and the interrupted-scan fix."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from rea import config
from rea.core.analyser import AnalysisContext, Stage
from rea.core.models import (
    FindingKind,
    Scan,
    ScanStatus,
    Severity,
    Target,
    TargetKind,
    utcnow,
)
from rea.security.gate import LocalTargetError, is_local_target, require_local_target
from rea.security.http import SecurityHttpClient
from rea.security.scanner import SecurityAnalyser
from rea.storage import Store
from vuln_site import start_target_site

# -- the gate -----------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000/",
        "http://127.0.0.5/",  # all of 127.0.0.0/8
        "http://localhost/",
        "http://localhost:9000/x",
        "http://app.localhost/",
        "https://foo.test/",
        "http://[::1]:8080/",
        "HTTP://LocalHost/",
    ],
)
def test_local_targets_allowed(url: str) -> None:
    assert is_local_target(url)
    assert require_local_target(url) == url.strip()


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/",
        "https://evil.test.com/",  # .test must be the final label
        "http://127.0.0.1.evil.com/",
        "http://169.254.0.1/",  # link-local, not loopback
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://0.0.0.0/",
        "ftp://127.0.0.1/",
        "file:///etc/passwd",
        "http://localhost.evil.com/",
        "not a url",
        "",
    ],
)
def test_non_local_targets_refused(url: str) -> None:
    assert not is_local_target(url)
    with pytest.raises(LocalTargetError):
        require_local_target(url)


def test_client_refuses_non_local_base() -> None:
    with pytest.raises(LocalTargetError):
        SecurityHttpClient("http://example.com/")


def test_client_refuses_non_local_request() -> None:
    site = start_target_site("secure")
    try:
        with SecurityHttpClient(site.base_url) as client, pytest.raises(LocalTargetError):
            client.get("http://example.com/evil")  # absolute off-host URL
    finally:
        site.stop()


def test_client_request_budget() -> None:
    site = start_target_site("secure")
    try:
        with SecurityHttpClient(site.base_url, max_requests=2) as client:
            client.get("/")
            client.get("/")
            from rea.security.http import RequestBudgetError

            with pytest.raises(RequestBudgetError):
                client.get("/")
    finally:
        site.stop()


# -- running the checks -------------------------------------------------------


@pytest.fixture
def vuln_findings(rea_home: Path):
    site = start_target_site("vuln")
    try:
        with Store(config.db_path()) as store:
            target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator=site.base_url))
            scan = store.create_scan(Scan(target_id=target.id))
            ctx = AnalysisContext(store, scan, target, {}, "security.config")
            result = SecurityAnalyser().run(ctx)
        yield result
    finally:
        site.stop()


def test_security_analyser_metadata() -> None:
    a = SecurityAnalyser()
    assert a.stage == Stage.SECURITY
    assert a.accepts(Target(kind=TargetKind.WEBSITE, locator="http://127.0.0.1/"))


def test_vuln_site_findings(vuln_findings) -> None:
    titles = {f.title for f in vuln_findings.findings}
    expected = {
        "No Content-Security-Policy header",
        "X-Content-Type-Options is not 'nosniff'",
        "No clickjacking protection",
        "No Referrer-Policy header",
        "Cookie 'session' is missing protective flags",
        "Server advertises risky HTTP methods",
        "HTTP TRACE is enabled",
        "Server software version disclosed",
        "Verbose error page leaks internal detail",
        "POST form without an anti-CSRF token",
    }
    assert expected <= titles


def test_all_findings_are_vulnerabilities_with_severity_and_evidence(vuln_findings) -> None:
    valid = {s.value for s in Severity}
    for f in vuln_findings.findings:
        assert f.kind == FindingKind.VULNERABILITY
        assert f.attributes["severity"] in valid
        assert f.attributes["remediation"]
        assert f.evidence_ids  # a finding must cite evidence; the models enforce this too


def test_findings_cite_recorded_evidence(vuln_findings) -> None:
    ev_ids = {e.id for e in vuln_findings.evidence}
    for f in vuln_findings.findings:
        assert set(f.evidence_ids) <= ev_ids


def test_scan_ext_reports_request_count(vuln_findings) -> None:
    assert vuln_findings.scan_ext["requests"] > 0
    assert vuln_findings.scan_ext["vulnerabilities"] == len(vuln_findings.findings)


def test_secure_site_has_no_findings(rea_home: Path) -> None:
    site = start_target_site("secure")
    try:
        with Store(config.db_path()) as store:
            target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator=site.base_url))
            scan = store.create_scan(Scan(target_id=target.id))
            result = SecurityAnalyser().run(
                AnalysisContext(store, scan, target, {}, "security.config")
            )
        assert result.findings == []
        assert result.scan_ext["requests"] > 0  # it did look
    finally:
        site.stop()


def test_cookie_value_is_never_stored(rea_home: Path) -> None:
    """The insecure cookie value must not appear in any stored evidence."""
    site = start_target_site("vuln")
    try:
        with Store(config.db_path()) as store:
            target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator=site.base_url))
            scan = store.create_scan(Scan(target_id=target.id))
            ctx = AnalysisContext(store, scan, target, {}, "security.config")
            result = SecurityAnalyser().run(ctx)
            # persist through storage, which is where masking happens
            for e in result.evidence:
                store.add_evidence(e)
            stored = store.get_evidence(scan.id)
        blob = "".join(str(e.model_dump()) for e in stored)
        assert "supersecretvalue" not in blob
    finally:
        site.stop()


# -- interrupted-scan fix -----------------------------------------------------


def test_stale_running_scan_is_marked_failed(store: Store) -> None:
    target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator="http://127.0.0.1/"))
    old = store.create_scan(Scan(target_id=target.id, started_at=utcnow() - timedelta(hours=2)))
    assert old.status == ScanStatus.RUNNING
    fixed = store.mark_stale_running_scans()
    assert fixed == 1
    again = store.get_scan(old.id)
    assert again.status == ScanStatus.FAILED
    assert "interrupted" in again.stop_reason


def test_recent_running_scan_is_left_alone(store: Store) -> None:
    """A scan that may still be running in another process must not be clobbered."""
    target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator="http://127.0.0.1/"))
    fresh = store.create_scan(Scan(target_id=target.id, started_at=utcnow()))
    assert store.mark_stale_running_scans() == 0
    assert store.get_scan(fresh.id).status == ScanStatus.RUNNING


# -- through the real pipeline (masking, storage, evidence checks) ------------


def test_security_analyser_through_pipeline(rea_home: Path) -> None:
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
            vulns = [f for f in store.get_findings(scan.id) if f.kind == FindingKind.VULNERABILITY]
            assert len(vulns) >= 8
            # every stored finding still cites stored evidence (DB enforces this)
            ev_ids = {e.id for e in store.get_evidence(scan.id)}
            for f in vulns:
                assert set(f.evidence_ids) <= ev_ids
            assert scan.ext.get("security.config", {}).get("requests", 0) > 0
    finally:
        site.stop()


def test_security_scan_entry_refuses_non_local(store: Store) -> None:
    from rea.scan_runner import security_scan

    with pytest.raises(LocalTargetError):
        security_scan(store, "http://example.com/")


def test_secscan_cli_refuses_non_local(rea_home: Path) -> None:
    from typer.testing import CliRunner

    from rea.cli import app

    result = CliRunner().invoke(app, ["secscan", "https://example.com/"])
    assert result.exit_code == 2
    assert "only runs against local targets" in result.output
