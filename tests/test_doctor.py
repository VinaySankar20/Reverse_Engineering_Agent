"""`rea doctor` against a fake Ollama server."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from fake_ollama import ChatReply, FakeOllama
from rea.agent.settings import AgentSettings
from rea.cli import app
from rea.doctor import run_checks


@pytest.fixture
def ollama():
    fake = FakeOllama().start()
    yield fake
    fake.stop()


def _by_name(checks):
    return {c.name: c for c in checks}


def test_all_good_with_live_call(ollama: FakeOllama, rea_home: Path) -> None:
    ollama.replies.append(
        ChatReply(tool_calls=[{"function": {"name": "get_summary", "arguments": {}}}])
    )
    checks = _by_name(run_checks(AgentSettings(host=ollama.url), live=True, browser=False))
    assert checks["Ollama"].status == "ok"
    assert checks["Model"].status == "ok"
    assert checks["Tool calling"].status == "ok"
    assert "off" in checks["Thinking"].detail
    assert checks["Live test"].status == "ok"
    assert checks["Fingerprints"].status == "fail"  # fresh data folder
    assert checks["Fingerprints"].fix == "Run: rea setup --no-browser"


def test_live_call_answering_without_tool_is_a_warning(ollama: FakeOllama, rea_home: Path) -> None:
    ollama.replies.append(ChatReply("Here is a summary without looking anything up."))
    checks = _by_name(run_checks(AgentSettings(host=ollama.url), live=True, browser=False))
    assert checks["Live test"].status == "warn"


def test_model_without_tools(ollama: FakeOllama, rea_home: Path) -> None:
    ollama.models["plain:1b"] = ["completion"]
    checks = _by_name(run_checks(AgentSettings(host=ollama.url, model="plain:1b"), browser=False))
    assert checks["Tool calling"].status == "fail"


def test_ollama_down(rea_home: Path) -> None:
    checks = _by_name(run_checks(AgentSettings(host="http://127.0.0.1:9"), browser=False))
    assert checks["Ollama"].status == "fail"
    assert "Start Ollama" in checks["Ollama"].fix


def test_remote_host_refused(rea_home: Path) -> None:
    checks = _by_name(run_checks(AgentSettings(host="http://10.1.2.3:11434"), browser=False))
    assert checks["Ollama"].status == "fail"
    assert "not on this computer" in checks["Ollama"].detail


def test_cli_doctor(ollama: FakeOllama, rea_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REA_OLLAMA_HOST", ollama.url)
    result = CliRunner().invoke(app, ["doctor", "--model", "missing:1b"])
    assert result.exit_code == 1
    assert "[FAIL] Model" in result.output
    assert "ollama pull missing:1b" in result.output
