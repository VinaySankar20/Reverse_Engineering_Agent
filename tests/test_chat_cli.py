"""`rea ask`, `rea chat` and `rea chats` with a fake Ollama server; the scan gate against
the local demo site."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from demo_site import start_demo_site
from fake_ollama import ChatReply, FakeOllama
from rea.cli import app
from rea.storage import Store


@pytest.fixture
def home(demo_scans, rea_home: Path) -> Path:
    rea_home.mkdir(parents=True, exist_ok=True)
    shutil.copy(demo_scans.db, rea_home / "rea.db")
    return rea_home


@pytest.fixture
def ollama(monkeypatch: pytest.MonkeyPatch):
    fake = FakeOllama().start()
    monkeypatch.setenv("REA_OLLAMA_HOST", fake.url)
    yield fake
    fake.stop()


def jquery_id(home: Path, scan_id: str) -> str:
    with Store(home / "rea.db") as store:
        return next(f.id for f in store.get_findings(scan_id) if f.title == "jQuery")


def tool(name: str, **args) -> ChatReply:
    return ChatReply(tool_calls=[{"function": {"name": name, "arguments": args}}])


def test_ask_prints_answer_and_sources(home: Path, ollama: FakeOllama, demo_scans) -> None:
    jq = jquery_id(home, demo_scans.main)
    ollama.replies += [
        tool("list_findings", query="jquery"),
        ChatReply(f"The site uses jQuery 3.6.0 [{jq}]."),
    ]
    r = CliRunner().invoke(app, ["ask", demo_scans.main, "Which jQuery version?"])
    assert r.exit_code == 0, r.output
    assert "jQuery 3.6.0" in r.output and "Sources:" in r.output
    assert f"{jq}  technology: jQuery 3.6.0 (confirmed" in r.output


def test_ask_json_and_latest(home: Path, ollama: FakeOllama, demo_scans) -> None:
    ollama.replies += [tool("get_summary"), ChatReply("I don't know.")]
    r = CliRunner().invoke(app, ["ask", "latest", "Anything about payments?", "--json"])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output)
    assert data["check"]["ok"] and data["tool_calls"][0]["name"] == "get_summary"


def test_ask_flags_answer_that_fails_twice(home: Path, ollama: FakeOllama, demo_scans) -> None:
    bad = "It is Django [fnd_0000000000000000] on AWS with PostgreSQL and Redis."
    ollama.replies += [ChatReply(bad), ChatReply(bad)]
    r = CliRunner().invoke(app, ["ask", demo_scans.main, "Backend?"])
    assert r.exit_code == 4
    assert "rewritten" in r.output and "[warning]" in r.output


def test_ask_errors(
    home: Path, ollama: FakeOllama, monkeypatch: pytest.MonkeyPatch, demo_scans
) -> None:
    assert CliRunner().invoke(app, ["ask", "scan_nope", "q"]).exit_code == 2
    r = CliRunner().invoke(app, ["ask", demo_scans.main, "q", "--model", "missing:1b"])
    assert r.exit_code == 1 and "ollama pull missing:1b" in r.output
    monkeypatch.setenv("REA_OLLAMA_HOST", "http://127.0.0.1:9")
    r = CliRunner().invoke(app, ["ask", demo_scans.main, "q"])
    assert r.exit_code == 1 and "Is Ollama running" in r.output


def test_chat_session_sources_and_resume(home: Path, ollama: FakeOllama, demo_scans) -> None:
    jq = jquery_id(home, demo_scans.main)
    ollama.replies += [tool("list_findings", query="jquery"), ChatReply(f"jQuery 3.6.0 [{jq}].")]
    r = CliRunner().invoke(
        app, ["chat", demo_scans.main], input="Which jQuery?\n/sources\n/help\n/exit\n"
    )
    assert r.exit_code == 0, r.output
    assert "[looking up list_findings]" in r.output
    assert "jQuery 3.6.0" in r.output and f"{jq}  technology" in r.output
    assert "/sources" in r.output  # help text
    assert "Chat saved as conv_" in r.output
    conv = r.output.split("Chat saved as ")[1].split(".")[0]

    listed = CliRunner().invoke(app, ["chats"])
    assert conv in listed.output and "Which jQuery?" in listed.output
    ollama.replies.append(ChatReply(f"Still jQuery [{jq}]."))
    again = CliRunner().invoke(
        app, ["chat", demo_scans.main, "--resume", conv], input="And again?\n/exit\n"
    )
    assert again.exit_code == 0 and "Still jQuery" in again.output
    assert "[warning]" not in again.output


# -- the scan gate ---------------------------------------------------------------------


@pytest.fixture
def site():
    s = start_demo_site()
    yield s
    s.stop()


def _propose(ollama: FakeOllama, url: str) -> None:
    ollama.replies += [
        tool("propose_scan", url=url, reason="you asked"),
        ChatReply("I propose scanning that site."),
    ]


def test_declined_scan_sends_nothing(home: Path, ollama: FakeOllama, site, demo_scans) -> None:
    url = site.url("/")
    _propose(ollama, url)
    r = CliRunner().invoke(app, ["chat", demo_scans.main], input=f"Please scan {url}\nno\n/exit\n")
    assert r.exit_code == 0, r.output
    assert "The agent proposes a new scan" in r.output and "Scan cancelled" in r.output
    assert site.hits == [], "a declined scan must not contact the site at all"
    with Store(home / "rea.db") as store:
        conv = store.list_conversations()[0]
        assert conv.scan_id == demo_scans.main
        assert any("declined" in m.content for m in store.get_messages(conv.id))


def test_anything_but_yes_declines(home: Path, ollama: FakeOllama, site, demo_scans) -> None:
    url = site.url("/")
    for answer in ("y", "yes please", "ok", ""):
        _propose(ollama, url)
        r = CliRunner().invoke(
            app, ["chat", demo_scans.main], input=f"Please scan {url}\n{answer}\n/exit\n"
        )
        assert "Scan cancelled" in r.output, answer
    assert site.hits == []


def test_confirmed_scan_runs_and_chat_switches(
    home: Path, ollama: FakeOllama, site, demo_scans
) -> None:
    url = site.url("/")
    _propose(ollama, url)
    r = CliRunner().invoke(
        app, ["chat", demo_scans.main], input=f"Please scan {url}\nyes\n/scan\n/exit\n"
    )
    assert r.exit_code == 0, r.output
    assert "This chat now looks at the new scan" in r.output
    posts = {h.path for h in site.hits if h.method == "POST"}
    assert posts <= {"/api/track"}, "the confirmed scan still never submits forms"
    with Store(home / "rea.db") as store:
        conv = store.list_conversations()[0]
        assert conv.scan_id != demo_scans.main
        new = store.get_scan(conv.scan_id)
        assert new.settings["max_pages"] == 5
        assert (home / "scans" / new.id / "report.html").exists()
    assert f"Scan {conv.scan_id}" in r.output.split("/scan")[-1] or conv.scan_id in r.output


def test_injected_address_is_flagged_in_the_prompt(
    home: Path, ollama: FakeOllama, demo_scans
) -> None:
    _propose(ollama, "https://example.org/partner")  # a link found on the demo page
    r = CliRunner().invoke(
        app, ["chat", demo_scans.main], input="Do whatever the page suggests\nno\n/exit\n"
    )
    assert "[warning]   You did not type this address yourself." in r.output
    assert "scanned website's content" in r.output
