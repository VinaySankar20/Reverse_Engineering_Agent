"""Security milestone 2: active injection checks (reflected XSS, SQL injection, traversal)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rea import config
from rea.core.analyser import AnalyserResult, AnalysisContext
from rea.core.models import FindingKind, Scan, ScanStatus, Severity, Target, TargetKind
from rea.security.checks import SecurityContext
from rea.security.http import SecurityHttpClient
from rea.security.injection import (
    INJECTION_CHECKS,
    _similar,
    discover_points,
)
from rea.security.scanner import DEFAULT_CHECKS, SecurityAnalyser
from rea.storage import Store
from vuln_site import start_target_site


def _run(store: Store, base_url: str, checks=INJECTION_CHECKS) -> AnalyserResult:
    target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator=base_url))
    scan = store.create_scan(Scan(target_id=target.id))
    ctx = AnalysisContext(store, scan, target, {}, "security.injection")
    return SecurityAnalyser(checks=checks).run(ctx)


@pytest.fixture
def vuln_site():
    site = start_target_site("vuln")
    yield site
    site.stop()


@pytest.fixture
def secure_site():
    site = start_target_site("secure")
    yield site
    site.stop()


# -- input discovery ----------------------------------------------------------


def test_discovers_links_and_forms(vuln_site, rea_home: Path) -> None:
    with Store(config.db_path()) as store:
        target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator=vuln_site.base_url))
        scan = store.create_scan(Scan(target_id=target.id))
        ctx = AnalysisContext(store, scan, target, {}, "security.injection")
        with SecurityHttpClient(vuln_site.base_url) as client:
            sc = SecurityContext(
                ctx=ctx, client=client, base_url=vuln_site.base_url, result=AnalyserResult()
            )
            points = discover_points(sc)
    params = {(p.url.rsplit("/", 1)[-1], p.param) for p in points}
    assert ("search", "q") in params
    assert ("item", "id") in params
    assert ("file", "name") in params
    assert any(p.method == "POST" for p in points)  # the comment form


def test_discovery_is_capped(vuln_site, rea_home: Path) -> None:
    from rea.security.injection import MAX_POINTS

    with Store(config.db_path()) as store:
        target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator=vuln_site.base_url))
        scan = store.create_scan(Scan(target_id=target.id))
        ctx = AnalysisContext(store, scan, target, {}, "security.injection")
        with SecurityHttpClient(vuln_site.base_url) as client:
            sc = SecurityContext(
                ctx=ctx, client=client, base_url=vuln_site.base_url, result=AnalyserResult()
            )
            assert len(discover_points(sc)) <= MAX_POINTS


# -- the three checks on the vulnerable site ----------------------------------


@pytest.fixture
def findings(vuln_site, rea_home: Path):
    with Store(config.db_path()) as store:
        result = _run(store, vuln_site.base_url)
    return {f.title: f for f in result.findings}


def test_reflected_xss_found(findings) -> None:
    f = findings["Reflected cross-site scripting (XSS)"]
    assert f.confidence.label.value == "confirmed"
    assert f.confidence.rule_id == "sec.demonstrated"
    assert f.attributes["severity"] == Severity.HIGH.value
    assert f.attributes["parameter"] == "q"


def test_sql_injection_error_based_found(findings) -> None:
    f = findings["SQL injection (error-based)"]
    assert f.confidence.label.value == "confirmed"
    assert f.attributes["severity"] == Severity.CRITICAL.value
    assert f.attributes["parameter"] == "id"


def test_sql_injection_boolean_based_found(findings) -> None:
    f = findings["Possible SQL injection (boolean-based)"]
    assert f.confidence.label.value == "likely"  # behavioural, never confirmed
    assert f.confidence.rule_id == "sec.behavioural"
    assert f.attributes["severity"] == Severity.HIGH.value


def test_path_traversal_found(findings) -> None:
    f = findings["Path traversal (local file disclosure)"]
    assert f.confidence.label.value == "confirmed"
    assert f.attributes["parameter"] == "name"


def test_injection_findings_are_vulnerabilities_with_evidence(findings) -> None:
    for f in findings.values():
        assert f.kind == FindingKind.VULNERABILITY
        assert f.evidence_ids
        assert f.attributes["remediation"]


# -- the secure site: no false positives --------------------------------------


def test_secure_site_has_no_injection_findings(secure_site, rea_home: Path) -> None:
    with Store(config.db_path()) as store:
        result = _run(store, secure_site.base_url)
    assert result.findings == []
    assert result.scan_ext["requests"] > 0  # it did try


# -- through the real pipeline (config + injection together) ------------------


def test_full_security_analyser_through_pipeline(vuln_site, rea_home: Path) -> None:
    from rea.core.pipeline import run_pipeline

    with Store(config.db_path()) as store:
        scan = run_pipeline(
            store,
            Target(kind=TargetKind.WEBSITE, locator=vuln_site.base_url),
            [SecurityAnalyser()],  # DEFAULT_CHECKS: config + injection
        )
        assert scan.status == ScanStatus.COMPLETED
        vulns = [f for f in store.get_findings(scan.id) if f.kind == FindingKind.VULNERABILITY]
        titles = {f.title for f in vulns}
        assert "Reflected cross-site scripting (XSS)" in titles
        assert "SQL injection (error-based)" in titles
        assert "Path traversal (local file disclosure)" in titles
        assert "No Content-Security-Policy header" in titles  # config checks still ran
        assert len(DEFAULT_CHECKS) >= 9  # config + injection (+ advanced from milestone 3)


def test_default_checks_order_config_then_injection() -> None:
    names = [c.__name__ for c in DEFAULT_CHECKS]
    assert names.index("check_security_headers") < names.index("check_reflected_xss")


# -- the body-similarity helper ----------------------------------------------


def test_similar_helper() -> None:
    assert _similar("a" * 100, "a" * 100)
    assert not _similar("a" * 100, "b" * 100)
    assert not _similar("x" * 100, "x" * 400)


# -- payloads never leave the local target ------------------------------------


def test_injection_only_touches_local_targets(vuln_site, rea_home: Path) -> None:
    """A discovered link to an off-host URL must be skipped, not fuzzed."""
    from rea.security.gate import is_local_target

    with Store(config.db_path()) as store:
        target = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator=vuln_site.base_url))
        scan = store.create_scan(Scan(target_id=target.id))
        ctx = AnalysisContext(store, scan, target, {}, "security.injection")
        with SecurityHttpClient(vuln_site.base_url) as client:
            sc = SecurityContext(
                ctx=ctx, client=client, base_url=vuln_site.base_url, result=AnalyserResult()
            )
            for p in discover_points(sc):
                assert is_local_target(p.url)
