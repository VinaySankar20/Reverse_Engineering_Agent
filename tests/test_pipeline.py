from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from fake_secrets import FAKE_BEARER, FAKE_PASSWORD, leaked_secrets
from rea.cli import app
from rea.core.analyser import (
    Analyser,
    AnalyserResult,
    AnalysisContext,
    Stage,
    StopScanError,
)
from rea.core.logs import get_logger, setup_logging
from rea.core.models import (
    EvidenceKind,
    FindingKind,
    RelationshipType,
    ScanStatus,
    Target,
    TargetKind,
    confidence,
)
from rea.storage import Store


class FakeCollector(Analyser):
    name = "fake-collector"
    stage = Stage.COLLECT
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        ev = ctx.make_evidence(
            EvidenceKind.SCRIPT, ctx.target.locator + "app.js", "script app.js", {"src": "/app.js"}
        )
        return AnalyserResult(evidence=[ev])


class FakeTech(Analyser):
    name = "fake-tech"
    stage = Stage.ANALYSE
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        scripts = ctx.evidence(EvidenceKind.SCRIPT)
        a = ctx.make_finding(
            FindingKind.TECHNOLOGY,
            "DemoJS",
            confidence("observed.direct", "script loaded"),
            scripts,
        )
        b = ctx.make_finding(
            FindingKind.ARCHITECTURE,
            "Backend database",
            confidence("inferred.backend", "sites like this usually have one"),
            scripts,
        )
        ghost = ctx.make_finding(
            FindingKind.TECHNOLOGY,
            "Ghost",
            confidence("observed.direct", "made up"),
            ["ev_does_not_exist"],
        )
        rel = ctx.make_relationship(
            a, b, RelationshipType.CALLS, confidence("inferred.backend", "guess"), scripts
        )
        return AnalyserResult(findings=[a, b, ghost], relationships=[rel])


class Broken(Analyser):
    name = "broken"
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        raise RuntimeError(f"boom with password={FAKE_PASSWORD}")


class Blocker(Analyser):
    name = "blocker"
    stage = Stage.COLLECT
    target_kinds = frozenset({TargetKind.WEBSITE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        raise StopScanError("HTTP 403 with a challenge page")


class FirmwareOnly(Analyser):
    name = "firmware-only"
    target_kinds = frozenset({TargetKind.FIRMWARE})

    def run(self, ctx: AnalysisContext) -> AnalyserResult:  # pragma: no cover
        raise AssertionError("must not run on a website")


def _run(store: Store, target: Target, analysers: list[Analyser]):
    from rea.core.pipeline import run_pipeline

    return run_pipeline(store, target, analysers, {"max_pages": 5})


def test_pipeline_happy_path_and_rejection(store: Store, website: Target) -> None:
    # Order given deliberately wrong: the pipeline sorts by stage.
    scan = _run(store, website, [FakeTech(), FirmwareOnly(), FakeCollector()])
    assert scan.status == ScanStatus.COMPLETED
    assert "firmware-only" not in scan.analyser_versions
    findings = store.get_findings(scan.id)
    titles = {f.title for f in findings}
    assert titles == {"DemoJS", "Backend database"}  # Ghost rejected
    backend = next(f for f in findings if f.title == "Backend database")
    assert backend.confidence.label == "guess"
    assert len(store.get_relationships(scan.id)) == 1
    lims = store.get_limitations(scan.id)
    assert any("Ghost" in lim.detail for lim in lims)
    # Every stored finding cites evidence that exists in this scan.
    ev_ids = {e.id for e in store.get_evidence(scan.id)}
    assert all(set(f.evidence_ids) <= ev_ids for f in findings)


def test_broken_analyser_gives_partial_scan(store: Store, website: Target) -> None:
    scan = _run(store, website, [FakeCollector(), Broken()])
    assert scan.status == ScanStatus.PARTIAL
    lims = store.get_limitations(scan.id)
    assert any(lim.topic == "Analyser broken failed" for lim in lims)
    assert all(FAKE_PASSWORD not in lim.detail for lim in lims)


def test_blocked_scan_stops_and_reports(store: Store, website: Target) -> None:
    scan = _run(store, website, [Blocker()])
    assert scan.status == ScanStatus.BLOCKED
    assert scan.stop_reason == "HTTP 403 with a challenge page"


def test_no_analyser_for_target_kind(store: Store) -> None:
    scan = _run(store, Target(kind=TargetKind.ANDROID_APK, locator="app.apk"), [FakeCollector()])
    assert scan.status == ScanStatus.FAILED


def test_logs_are_masked(tmp_path: Path, store: Store, website: Target) -> None:
    log_file = tmp_path / "rea.log"
    setup_logging(log_file)
    get_logger("test").warning("sending Authorization: Bearer %s", FAKE_BEARER)
    _run(store, website, [FakeCollector(), Broken()])  # logs a traceback with a secret
    text = log_file.read_text(encoding="utf-8")
    assert "Traceback" in text
    assert leaked_secrets(text) == []


def test_cli_list(rea_home: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["list"])
    assert result.exit_code == 0
    assert "No scans yet" in result.output

    with Store(rea_home / "rea.db") as store:
        scan = _run(
            store,
            Target(kind=TargetKind.WEBSITE, locator="http://127.0.0.1:8765/"),
            [FakeCollector(), FakeTech()],
        )
    result = runner.invoke(app, ["list"])
    assert result.exit_code == 0
    assert scan.id in result.output
    assert "completed" in result.output


def test_cli_report_unknown_scan(rea_home: Path) -> None:
    result = CliRunner().invoke(app, ["report", "scan_does_not_exist"])
    assert result.exit_code == 2
    assert "No scan with id" in result.output


def test_cli_scan_rejects_bad_url(rea_home: Path) -> None:
    result = CliRunner().invoke(app, ["scan", "example.com"])
    assert result.exit_code == 2
    assert "full http(s) URL" in result.output
