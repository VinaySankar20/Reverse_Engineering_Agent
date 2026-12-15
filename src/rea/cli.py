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


def _not_yet(milestone: int) -> None:
    typer.echo(f"Not built yet: arrives in milestone {milestone}.", err=True)
    raise typer.Exit(code=2)


@app.callback()
def _main() -> None:
    setup_logging(config.logs_dir() / "rea.log")


@app.command()
def version() -> None:
    """Show the rea version."""
    typer.echo(__version__)


@app.command()
def setup() -> None:
    """Install the Chromium browser and download technology fingerprints."""
    typer.echo("Installing Chromium for Playwright (about 150 MB, first time only)...")
    code = subprocess.call([sys.executable, "-m", "playwright", "install", "chromium"])
    if code != 0:
        typer.echo("Chromium install failed; see the messages above.", err=True)
        raise typer.Exit(code=1)
    typer.echo("Chromium ready.")
    typer.echo("Fingerprint download: not built yet, arrives in milestone 3.")


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="Start URL, e.g. https://example.com")],
    max_pages: Annotated[int, typer.Option(min=1, max=50, help="Most pages to load")] = 5,
    timeout: Annotated[float, typer.Option(min=1, help="Seconds to wait for each page")] = 30.0,
    delay: Annotated[float, typer.Option(min=0.5, help="Seconds between pages")] = 1.0,
    out: Annotated[Path | None, typer.Option(help="Folder for the report files")] = None,
) -> None:
    """Passively scan a website and write a report."""
    from rea.core.models import Target, TargetKind
    from rea.core.pipeline import run_pipeline
    from rea.web.collector import WebCollector

    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        typer.echo("Give a full http(s) URL, for example https://example.com", err=True)
        raise typer.Exit(code=2)
    settings = {
        "max_pages": max_pages,
        "timeout": timeout,
        "delay": delay,
        "out": str(out) if out else None,
    }
    typer.echo(f"Scanning {mask_url(url)} (up to {max_pages} pages, {delay:g}s apart)...")
    with Store(config.db_path()) as store:
        result = run_pipeline(
            store, Target(kind=TargetKind.WEBSITE, locator=url), [WebCollector()], settings
        )
        evidence = store.get_evidence(result.id)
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
    if limitations:
        typer.echo("Limitations:")
        for lim in limitations:
            typer.echo(f"  - {lim.topic}: {lim.detail}")
    typer.echo("(Reports arrive in milestone 4.)")
    exit_codes = {"completed": 0, "partial": 0, "blocked": 3, "failed": 1}
    raise typer.Exit(code=exit_codes.get(result.status.value, 1))


@app.command()
def report(
    scan_id: Annotated[str, typer.Argument(help="Scan id from `rea list`")],
    out: Annotated[Path | None, typer.Option(help="Folder for the report files")] = None,
) -> None:
    """Rebuild the HTML and JSON report from saved scan data."""
    _not_yet(4)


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
