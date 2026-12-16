"""Terminal front end for `rea ask` and `rea chat`: printing answers, sources and the
scan confirmation. Kept apart from the CLI wiring so it can be tested directly."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from rea.agent.agent import Agent, AgentTurn
from rea.agent.tools import ScanTools
from rea.core.masking import mask_url
from rea.scan_runner import scan_website
from rea.storage import Store

Echo = Callable[[str], None]
Prompt = Callable[[str], str]

HELP = """\
Ask anything about this scan. Answers cite their evidence as [fnd_...] or [ev_...].
Commands:
  /sources   show what the last answer cited
  /scan      show which scan this chat is about
  /help      show this help
  /exit      leave (Ctrl+C also works)"""


def resolve_scan_id(store: Store, scan_id: str) -> str | None:
    """Accept a scan id, or 'latest' for the most recent scan."""
    if scan_id == "latest":
        rows = store.list_scans()
        return rows[0]["id"] if rows else None
    return scan_id if store.get_scan(scan_id) else None


def describe_sources(tools: ScanTools, ids: list[str]) -> list[str]:
    lines = []
    for i in ids:
        f = tools.finding(i)
        if f:
            v = f["attributes"].get("version")
            title = f"{f['title']} {v}" if v else f["title"]
            c = f["confidence"]
            lines.append(f"  {i}  {f['kind']}: {title} ({c['label']} {c['score']})")
            continue
        e = tools.evidence(i)
        lines.append(
            f"  {i}  evidence ({e['kind']}): {e['summary'][:90]}"
            if e
            else f"  {i}  (not in this scan)"
        )
    return lines


def print_turn(turn: AgentTurn, tools: ScanTools, echo: Echo, streamed: bool) -> None:
    if turn.retried:
        echo("\n(The first answer failed the evidence check, so it was rewritten:)")
    if not streamed or turn.retried:
        echo(turn.answer)
    else:
        echo("")
    if turn.report.cited:
        echo("Sources:")
        for line in describe_sources(tools, turn.report.cited):
            echo(line)
    if turn.warning:
        echo(f"[warning] {turn.warning}")


def turn_json(turn: AgentTurn, tools: ScanTools) -> dict[str, Any]:
    return {
        "question": turn.question,
        "answer": turn.answer,
        "sources": describe_sources(tools, turn.report.cited),
        "check": turn.report.as_dict(),
        "retried": turn.retried,
        "warning": turn.warning,
        "tool_calls": [{"name": c.name, "arguments": c.arguments} for c in turn.tool_calls],
        "seconds": round(turn.seconds, 2),
    }


def confirm_and_scan(agent: Agent, store: Store, echo: Echo, prompt: Prompt) -> None:
    """Show the proposed scan; run it only if the person types yes."""
    p = agent.pending_proposal
    agent.pending_proposal = None
    if p is None:
        return
    echo("")
    echo("The agent proposes a new scan:")
    echo(f"  URL:        {mask_url(p.url)}")
    echo(f"  Pages:      at most {p.max_pages}, 1 second apart, robots.txt respected")
    echo("  Never:      logs in, submits forms, guesses URLs or bypasses bot protection")
    if p.reason:
        echo(f"  Reason:     {p.reason[:200]}")
    if p.warning:
        echo(f"  [warning]   {p.warning}")
    answer = prompt("Type yes to start the scan, anything else to cancel: ").strip().lower()
    if answer != "yes":
        echo("Scan cancelled. Nothing was requested from that site.")
        agent.note(f"the user declined the proposed scan of {mask_url(p.url)}")
        return
    echo(f"Scanning {mask_url(p.url)} ...")
    outcome = scan_website(store, p.url, max_pages=p.max_pages)
    echo(
        f"Scan {outcome.scan.id}: {outcome.scan.status.value}"
        + (f" ({outcome.scan.stop_reason})" if outcome.scan.stop_reason else "")
    )
    echo(f"Report: {outcome.report_html}")
    agent.switch_scan(outcome.scan.id)
    echo(f"This chat now looks at the new scan ({outcome.scan.id}).")


def chat_loop(
    agent: Agent, store: Store, echo: Echo, prompt: Prompt, stream: Callable[[str], None]
) -> None:
    echo(
        f"Chatting about {agent.target_locator} (scan {agent.scan_id}, model "
        f"{agent.llm.model}). Type /help for commands, /exit to leave."
    )
    last: AgentTurn | None = None
    while True:
        try:
            text = prompt("\nyou> ").strip()
        except (EOFError, KeyboardInterrupt):
            echo("")
            break
        if not text:
            continue
        if text in ("/exit", "/quit"):
            break
        if text == "/help":
            echo(HELP)
            continue
        if text == "/scan":
            echo(f"Scan {agent.scan_id}: {agent.target_locator}")
            continue
        if text == "/sources":
            echo(
                "\n".join(describe_sources(agent.tools, last.report.cited))
                if last and last.report.cited
                else "The last answer cited nothing."
            )
            continue
        stream("rea> ")
        last = agent.ask(text)
        print_turn(last, agent.tools, echo, streamed=True)
        if last.proposal:
            agent.pending_proposal = last.proposal
            confirm_and_scan(agent, store, echo, prompt)
    echo(
        f"Chat saved as {agent.conversation.id}. Resume with: "
        f"rea chat {agent.scan_id} --resume {agent.conversation.id}"
    )
