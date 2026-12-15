"""Command line: rea setup | scan | report | list."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from rea import __version__, config
from rea.core.logs import setup_logging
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
    _not_yet(3)


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="Start URL, e.g. https://example.com")],
    max_pages: Annotated[int, typer.Option(min=1, max=50, help="Most pages to load")] = 5,
    timeout: Annotated[float, typer.Option(min=1, help="Seconds to wait for each page")] = 30.0,
    delay: Annotated[float, typer.Option(min=0.5, help="Seconds between pages")] = 1.0,
    out: Annotated[Path | None, typer.Option(help="Folder for the report files")] = None,
) -> None:
    """Passively scan a website and write a report."""
    _not_yet(2)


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
