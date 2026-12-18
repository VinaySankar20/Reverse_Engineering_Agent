"""Command line for rea: setup, scan, secscan, report, list, doctor, ask, chat, ui, backup."""

from __future__ import annotations

import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Annotated

import typer

from rea import __version__, config
from rea.core.logs import setup_logging
from rea.core.masking import mask_url
from rea.storage import Store

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Reverse Engineering Agent: passive website analysis with evidence, and a local AI "
    "agent that answers questions about scans with citations.",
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
    from rea.core.models import FindingKind
    from rea.scan_runner import BadScanUrlError, check_scan_url, scan_website

    try:
        check_scan_url(url)
    except BadScanUrlError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from None
    typer.echo(f"Scanning {mask_url(url)} (up to {max_pages} pages, {delay:g}s apart)...")
    with Store(config.db_path()) as store:
        outcome = scan_website(
            store, url, max_pages=max_pages, timeout=timeout, delay=delay, out=out
        )
    if not outcome.fingerprints_installed:
        typer.echo(
            "Note: fingerprints not installed (run: rea setup). Technologies were not detected.",
            err=True,
        )
    result, evidence = outcome.scan, outcome.evidence
    findings, limitations = outcome.findings, outcome.limitations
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
    typer.echo(f"\nReport: {outcome.report_html}\nJSON:   {outcome.report_json}")
    exit_codes = {"completed": 0, "partial": 0, "blocked": 3, "failed": 1}
    raise typer.Exit(code=exit_codes.get(result.status.value, 1))


@app.command()
def secscan(
    url: Annotated[str, typer.Argument(help="LOCAL target only, e.g. http://127.0.0.1:8000/")],
    max_pages: Annotated[
        int, typer.Option(min=1, max=50, help="Most pages for the passive pass")
    ] = 5,
    timeout: Annotated[float, typer.Option(min=1, help="Seconds to wait for each page")] = 30.0,
    delay: Annotated[float, typer.Option(min=0.5, help="Seconds between pages")] = 1.0,
    out: Annotated[Path | None, typer.Option(help="Folder for the report files")] = None,
) -> None:
    """Passively scan a LOCAL site, then actively check it for security weaknesses.

    Local targets only (127.0.0.1, localhost, *.localhost, *.test): active
    scanning of a site you do not control is unsafe and is refused.
    """
    from rea.core.models import FindingKind, Severity
    from rea.scan_runner import security_scan
    from rea.security.gate import LocalTargetError, require_local_target

    try:
        require_local_target(url)
    except LocalTargetError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from None
    typer.echo(f"Security scan of {mask_url(url)} (local target)...")
    with Store(config.db_path()) as store:
        outcome = security_scan(
            store, url, max_pages=max_pages, timeout=timeout, delay=delay, out=out
        )
    result = outcome.scan
    typer.echo(f"\nScan {result.id}: {result.status.value}")
    if result.stop_reason:
        typer.echo(f"Stopped: {result.stop_reason}")
    sec = result.ext.get("security.config", {})
    typer.echo(
        f"Security checks: {sec.get('checks_run', 0)} run, {sec.get('requests', 0)} requests, "
        f"{sec.get('vulnerabilities', 0)} finding(s)."
    )
    vulns = [f for f in outcome.findings if f.kind == FindingKind.VULNERABILITY]
    if vulns:
        order = {s.value: s.rank for s in Severity}
        typer.echo("\nVulnerabilities (worst first):")
        for f in sorted(vulns, key=lambda f: (-order[f.attributes["severity"]], f.title)):
            sev = f.attributes["severity"].upper()
            typer.echo(f"  [{sev:<8} {f.confidence.label.value:<9}] {f.title}")
            typer.echo(f"             fix: {f.attributes['remediation']}")
    else:
        typer.echo("\nNo security weaknesses found by these checks.")
    typer.echo(f"\nReport: {outcome.report_html}\nJSON:   {outcome.report_json}")
    exit_codes = {"completed": 0, "partial": 0, "blocked": 3, "failed": 1}
    raise typer.Exit(code=exit_codes.get(result.status.value, 1))


@app.command()
def report(
    scan_id: Annotated[str, typer.Argument(help="Scan id from `rea list`, or 'latest'")],
    out: Annotated[Path | None, typer.Option(help="Folder for the report files")] = None,
) -> None:
    """Rebuild the HTML and JSON report from saved scan data."""
    from rea.agent.console import resolve_scan_id
    from rea.report import ScanNotFoundError

    if scan_id == "latest":
        with Store(config.db_path()) as store:
            scan_id = resolve_scan_id(store, scan_id) or scan_id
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


def _agent_settings(model: str | None, think: bool | None):
    from rea.agent.settings import AgentSettings

    return AgentSettings.from_env(model=model, think=think)


def _open_agent(
    store: Store,
    scan_id: str,
    model: str | None,
    think: bool | None,
    resume: str | None = None,
    allow_scan_proposals: bool = False,
    **kw,
):
    from rea.agent.agent import Agent
    from rea.agent.console import resolve_scan_id
    from rea.agent.llm import LLMError
    from rea.agent.ollama import OllamaClient

    real_id = resolve_scan_id(store, scan_id)
    if real_id is None:
        typer.echo(f"No scan with id {scan_id!r}. See: rea list", err=True)
        raise typer.Exit(code=2)
    settings = _agent_settings(model, think)
    try:
        llm = OllamaClient(settings)
        if not llm.model_info().installed:
            typer.echo(
                f"Model {settings.model} is not installed. Run: ollama pull {settings.model}",
                err=True,
            )
            raise typer.Exit(code=1)
    except LLMError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from None
    conversation = None
    if resume:
        conversation = store.get_conversation(resume)
        if conversation is None:
            typer.echo(f"No chat with id {resume!r}. See: rea chats", err=True)
            raise typer.Exit(code=2)
        real_id = conversation.scan_id
    return Agent(
        llm,
        store,
        real_id,
        conversation=conversation,
        allow_scan_proposals=allow_scan_proposals,
        num_ctx=settings.num_ctx,
        **kw,
    )


@app.command()
def ask(
    scan_id: Annotated[str, typer.Argument(help="Scan id from `rea list`, or 'latest'")],
    question: Annotated[str, typer.Argument(help="Your question, in quotes")],
    model: Annotated[str | None, typer.Option(help="Model (default qwen3.5:4b)")] = None,
    think: Annotated[bool | None, typer.Option(help="Let the model think first (slower)")] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Print the answer as JSON")] = False,
) -> None:
    """Ask one question about a scan. Answers cite their evidence."""
    import json as _json

    from rea.agent.console import print_turn, turn_json
    from rea.agent.llm import LLMError

    with Store(config.db_path()) as store:
        agent = _open_agent(store, scan_id, model, think)
        try:
            turn = agent.ask(question)
        except LLMError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=1) from None
        if json_output:
            typer.echo(_json.dumps(turn_json(turn, agent.tools), indent=2, ensure_ascii=False))
        else:
            print_turn(turn, agent.tools, typer.echo, streamed=False)
    raise typer.Exit(code=0 if turn.report.ok else 4)


@app.command()
def chat(
    scan_id: Annotated[str, typer.Argument(help="Scan id from `rea list`, or 'latest'")],
    model: Annotated[str | None, typer.Option(help="Model (default qwen3.5:4b)")] = None,
    think: Annotated[bool | None, typer.Option(help="Let the model think first (slower)")] = None,
    resume: Annotated[
        str | None, typer.Option(help="Continue a saved chat (id from rea chats)")
    ] = None,
) -> None:
    """Chat about a scan. The agent may propose a new scan; it runs only if you type yes."""
    from rea.agent.console import chat_loop
    from rea.agent.llm import LLMError

    def stream(text: str) -> None:
        typer.echo(text, nl=False)

    with Store(config.db_path()) as store:
        agent = _open_agent(
            store,
            scan_id,
            model,
            think,
            resume=resume,
            allow_scan_proposals=True,
            on_token=stream,
            on_tool=lambda name, args: typer.echo(f"[looking up {name}]", nl=False),
        )
        try:
            chat_loop(agent, store, typer.echo, input, stream)
        except LLMError as exc:
            typer.echo(f"\n{exc}", err=True)
            raise typer.Exit(code=1) from None


@app.command()
def guide(
    scan_id: Annotated[str, typer.Argument(help="Scan id from `rea list`, or 'latest'")],
    model: Annotated[str | None, typer.Option(help="Model (default qwen3.5:4b)")] = None,
    think: Annotated[bool | None, typer.Option(help="Let the model think first (slower)")] = None,
    no_ai: Annotated[bool, typer.Option("--no-ai", help="Facts only, without a model")] = False,
    out: Annotated[Path | None, typer.Option(help="Folder for the guide files")] = None,
) -> None:
    """Write a rebuild guide (Markdown, HTML, JSON): how to build a similar product."""
    from rea.agent.console import resolve_scan_id
    from rea.agent.guide import build_guide
    from rea.agent.guide_render import write_guide
    from rea.agent.llm import LLMError
    from rea.agent.ollama import OllamaClient
    from rea.agent.tools import ScanTools
    from rea.report import build_report_data, write_reports

    with Store(config.db_path()) as store:
        real_id = resolve_scan_id(store, scan_id)
        if real_id is None:
            typer.echo(f"No scan with id {scan_id!r}. See: rea list", err=True)
            raise typer.Exit(code=2)
        llm = None
        if not no_ai:
            settings = _agent_settings(model, think)
            try:
                llm = OllamaClient(settings)
                if not llm.model_info().installed:
                    typer.echo(
                        f"Model {settings.model} is not installed. Run: ollama pull "
                        f"{settings.model}  (or use --no-ai)",
                        err=True,
                    )
                    raise typer.Exit(code=1)
            except LLMError as exc:
                typer.echo(f"{exc} (or use --no-ai for a facts-only guide)", err=True)
                raise typer.Exit(code=1) from None
        folder = out or (config.scans_dir() / real_id)
        if not (folder / "report.html").exists():  # citations link into the report
            write_reports(build_report_data(store, real_id), folder)
        result = build_guide(ScanTools(store, real_id), llm, progress=typer.echo)
    paths = write_guide(result, folder)
    s = result.stats
    if s["ai_passages"] or s["errors"]:
        typer.echo(
            f"AI passages: {s['ai_passages']} written, {s['passed']} passed the evidence "
            f"check, {s['retried']} rewritten once, {s['failed']} flagged, "
            f"{s['errors']} failed ({s['seconds']}s)."
        )
    typer.echo(f"Guide: {paths['html']}\nMarkdown: {paths['markdown']}\nJSON: {paths['json']}")
    raise typer.Exit(code=0 if not (s["failed"] or s["errors"]) else 4)


@app.command()
def chats(
    scan_id: Annotated[str | None, typer.Argument(help="Only chats about this scan")] = None,
) -> None:
    """List saved chats."""
    with Store(config.db_path()) as store:
        rows = store.list_conversations(scan_id)
        if not rows:
            typer.echo("No chats yet. Start one with: rea chat <scan-id>")
            return
        for c in rows:
            n = len(store.get_messages(c.id))
            typer.echo(
                f"{c.id:<22} {c.updated_at.isoformat()[:16].replace('T', ' ')}  "
                f"{c.scan_id}  {c.model:<12} {n:>3} msgs  {c.title or ''}"
            )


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


@app.command()
def backup(
    init: Annotated[
        str | None, typer.Option(help="One-time: clone your private backup repo from this URL")
    ] = None,
    scan: Annotated[
        str | None, typer.Option(help="Back up one scan id (default: all scans)")
    ] = None,
    allow_unverified: Annotated[
        bool,
        typer.Option(
            "--allow-unverified",
            help="Push even if rea cannot confirm the repo is private (be sure it is).",
        ),
    ] = False,
) -> None:
    """Back up scan reports to your separate, private GitHub repo.

    First time: rea backup --init <your-private-repo-url>
    Then:       rea backup
    """
    from rea.backup import BackupError, init_backup, run_backup

    try:
        if init:
            path = init_backup(init)
            typer.echo(f"Backup repo ready at {path}. Now run: rea backup")
            raise typer.Exit(code=0)
        result = run_backup([scan] if scan else None, allow_unverified=allow_unverified)
    except BackupError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from None
    if result.pushed:
        typer.echo(f"{result.note} ({len(result.files)} file(s), commit: {result.commit_message})")
    else:
        typer.echo(result.note)
    raise typer.Exit(code=0)


UI_HOST = "127.0.0.1"  # the UI is for this computer only; there is deliberately no --host


@app.command()
def ui(
    port: Annotated[int, typer.Option(min=1024, max=65535, help="Port on 127.0.0.1")] = 8770,
    open_browser: Annotated[
        bool, typer.Option("--open/--no-open", help="Open the page in your browser")
    ] = True,
) -> None:
    """Start the local web UI at http://127.0.0.1:<port> (this computer only)."""
    import socket
    import threading
    import webbrowser

    import uvicorn

    from rea.ui import UIConfig, create_app

    with socket.socket() as probe:
        if probe.connect_ex((UI_HOST, port)) == 0:
            typer.echo(f"Port {port} is already in use. Try: rea ui --port {port + 1}", err=True)
            raise typer.Exit(code=1)

    url = f"http://{UI_HOST}:{port}/"
    typer.echo(f"rea UI running at {url}  (this computer only; Ctrl+C to stop)")
    if open_browser:
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    uvicorn.run(
        create_app(UIConfig(port=port)),
        host=UI_HOST,
        port=port,
        log_level="warning",
        access_log=False,  # rea's own log already masks; uvicorn's access log would not
    )


if __name__ == "__main__":
    app()
