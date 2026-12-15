"""Command line: rea setup | scan | report | list."""

from __future__ import annotations

import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import typer

from rea import __version__, config
from rea.core.logs import setup_logging
from rea.core.masking import mask_url
from rea.storage import Store

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Reverse Engineering Agent (phase 1): passive website analysis with evidence.",
)


@app.callback()
def _main() -> None:
    setup_logging(config.logs_dir() / "rea.log")


@app.command()
def version() -> None:
    """Show the rea version."""
    typer.echo(__version__)


@app.command()
def setup(
    browser: Annotated[bool, typer.Option(help="Install Chromium")] = True,
    fingerprints: Annotated[bool, typer.Option(help="Download technology fingerprints")] = True,
    ref: Annotated[str, typer.Option(help="Fingerprint repository branch or commit")] = "main",
) -> None:
    """Install the Chromium browser and download technology fingerprints."""
    if browser:
        typer.echo("Installing Chromium for Playwright (about 150 MB, first time only)...")
        code = subprocess.call([sys.executable, "-m", "playwright", "install", "chromium"])
        if code != 0:
            typer.echo("Chromium install failed; see the messages above.", err=True)
            raise typer.Exit(code=1)
        typer.echo("Chromium ready.")
    if fingerprints:
        from rea.fingerprints import install

        typer.echo("Downloading fingerprints from github.com/enthec/webappanalyzer ...")
        try:
            manifest = install(ref=ref, log=typer.echo)
        except Exception as exc:  # network or format problem: report plainly
            typer.echo(f"Fingerprint download failed: {exc}", err=True)
            raise typer.Exit(code=1) from None
        typer.echo(
            f"Fingerprints ready: {manifest['technologies']} technologies, commit "
            f"{manifest['commit'][:12]}. Licence: {manifest['licence']} (kept outside your "
            "repository, in the rea data folder)."
        )


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="Start URL, e.g. https://example.com")],
    max_pages: Annotated[int, typer.Option(min=1, max=50, help="Most pages to load")] = 5,
    timeout: Annotated[float, typer.Option(min=1, help="Seconds to wait for each page")] = 30.0,
    delay: Annotated[float, typer.Option(min=0.5, help="Seconds between pages")] = 1.0,
    out: Annotated[Path | None, typer.Option(help="Folder for the report files")] = None,
) -> None:
    """Passively scan a website and write a report."""
    from rea.core.models import FindingKind, Target, TargetKind
    from rea.core.pipeline import run_pipeline
    from rea.fingerprints import FingerprintsMissingError, load_installed
    from rea.web.pipeline import website_analysers

    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        typer.echo("Give a full http(s) URL, for example https://example.com", err=True)
        raise typer.Exit(code=2)
    try:
        db = load_installed()
    except FingerprintsMissingError:
        db = None
        typer.echo(
            "Note: fingerprints not installed (run: rea setup). Technologies will not be detected.",
            err=True,
        )
    settings = {
        "max_pages": max_pages,
        "timeout": timeout,
        "delay": delay,
        "out": str(out) if out else None,
    }
    typer.echo(f"Scanning {mask_url(url)} (up to {max_pages} pages, {delay:g}s apart)...")
    with Store(config.db_path()) as store:
        result = run_pipeline(
            store, Target(kind=TargetKind.WEBSITE, locator=url), website_analysers(db), settings
        )
        evidence = store.get_evidence(result.id)
        findings = store.get_findings(result.id)
        limitations = store.get_limitations(result.id)
    counts = Counter(e.kind.value for e in evidence)
    typer.echo(f"\nScan {result.id}: {result.status.value}")
    if result.stop_reason:
        typer.echo(f"Stopped: {result.stop_reason}")
    pages = result.ext.get("web.collector", {}).get("pages_visited", [])
    typer.echo(f"Pages visited: {len(pages)}")
    for p in pages:
        typer.echo(f"  {p}")
    typer.echo("Evidence: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    for kind in FindingKind:
        group = [f for f in findings if f.kind == kind]
        if not group:
            continue
        typer.echo(f"\n{kind.value.title()} ({len(group)}):")
        for f in sorted(group, key=lambda f: (-f.confidence.score, f.title)):
            version = f.attributes.get("version")
            label = f"{f.title} {version}" if version else f.title
            typer.echo(
                f"  [{f.confidence.label.value:<9} {f.confidence.score:>3}] {label}"
                f"  ({len(f.evidence_ids)} evidence)"
            )
    if limitations:
        typer.echo("\nLimitations:")
        for lim in limitations:
            typer.echo(f"  - {lim.topic}: {lim.detail}")
    html_path, json_path = _write_report(result.id, out)
    typer.echo(f"\nReport: {html_path}\nJSON:   {json_path}")
    exit_codes = {"completed": 0, "partial": 0, "blocked": 3, "failed": 1}
    raise typer.Exit(code=exit_codes.get(result.status.value, 1))


@app.command()
def report(
    scan_id: Annotated[str, typer.Argument(help="Scan id from `rea list`")],
    out: Annotated[Path | None, typer.Option(help="Folder for the report files")] = None,
) -> None:
    """Rebuild the HTML and JSON report from saved scan data."""
    from rea.report import ScanNotFoundError

    try:
        html_path, json_path = _write_report(scan_id, out)
    except ScanNotFoundError:
        typer.echo(f"No scan with id {scan_id!r}. See: rea list", err=True)
        raise typer.Exit(code=2) from None
    typer.echo(f"Report: {html_path}\nJSON:   {json_path}")


def _write_report(scan_id: str, out: Path | None) -> tuple[Path, Path]:
    from rea.report import build_report_data, write_reports

    with Store(config.db_path()) as store:
        data = build_report_data(store, scan_id)
    return write_reports(data, out or (config.scans_dir() / scan_id))


@app.command()
def doctor(
    model: Annotated[
        str | None, typer.Option(help="Model to check (default: REA_MODEL or qwen3.5:4b)")
    ] = None,
    host: Annotated[str | None, typer.Option(help="Ollama address (default: local)")] = None,
    live: Annotated[
        bool, typer.Option(help="Also send one short test request to the model")
    ] = False,
) -> None:
    """Check that the browser, fingerprints, Ollama and the model are ready."""
    from rea.agent.settings import AgentSettings
    from rea.doctor import run_checks

    settings = AgentSettings.from_env(model=model, host=host)
    marks = {"ok": "[ok]  ", "warn": "[warn]", "fail": "[FAIL]", "skip": "[--]  "}
    checks = run_checks(settings, live=live)
    for c in checks:
        typer.echo(f"{marks[c.status]} {c.name:<13} {c.detail}")
        if c.fix and c.status in ("warn", "fail"):
            typer.echo(f"{'':7}{'':14}-> {c.fix}")
    failed = [c for c in checks if c.status == "fail"]
    typer.echo("\nAll good." if not failed else f"\n{len(failed)} problem(s) to fix.")
    raise typer.Exit(code=1 if failed else 0)


@app.command("list")
def list_scans() -> None:
    """Show past scans."""
    with Store(config.db_path()) as store:
        rows = store.list_scans()
    if not rows:
        typer.echo("No scans yet. Run: rea scan <url>")
        return
    header = f"{'SCAN ID':<22} {'STARTED (UTC)':<20} {'STATUS':<10} {'EVID':>5} {'FIND':>5}  TARGET"
    typer.echo(header)
    typer.echo("-" * len(header))
    for r in rows:
        started = r["started_at"][:19].replace("T", " ")
        typer.echo(
            f"{r['id']:<22} {started:<20} {r['status']:<10} {r['evidence_count']:>5} "
            f"{r['finding_count']:>5}  {r['locator']}"
        )


if __name__ == "__main__":
    app()
