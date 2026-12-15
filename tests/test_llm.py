"""OllamaClient against a fake Ollama server (offline), settings, and the FakeLLM."""

from __future__ import annotations

import socket

import pytest

from fake_ollama import ChatReply, FakeOllama
from rea.agent.fake import FakeLLM
from rea.agent.llm import (
    ChatMessage,
    LLMError,
    LLMUnavailableError,
    ModelNotFoundError,
    ToolCall,
    ToolSpec,
)
from rea.agent.ollama import OllamaClient
from rea.agent.settings import AgentSettings, is_local_host

TOOL = ToolSpec("get_summary", "Get the scan summary.")


@pytest.fixture
def ollama():
    fake = FakeOllama().start()
    yield fake
    fake.stop()


def client(fake: FakeOllama, **kw) -> OllamaClient:
    return OllamaClient(AgentSettings(host=fake.url, **kw))


def test_streams_text_to_callback(ollama: FakeOllama) -> None:
    ollama.replies.append(ChatReply("jQuery 3.6.0 is used."))
    seen: list[str] = []
    r = client(ollama).chat([ChatMessage("user", "hi")], on_token=seen.append)
    assert r.message.content.strip() == "jQuery 3.6.0 is used."
    assert "".join(seen).strip() == "jQuery 3.6.0 is used."
    assert len(seen) > 1, "text should arrive in pieces"
    assert r.prompt_tokens == 42 and r.output_tokens == 4


def test_tool_calls_parsed(ollama: FakeOllama) -> None:
    ollama.replies.append(
        ChatReply(
            tool_calls=[
                {
                    "id": "call_1",
                    "function": {
                        "index": 0,
                        "name": "list_findings",
                        "arguments": {"kind": "technology"},
                    },
                },
                {
                    "function": {"name": "get_finding", "arguments": '{"id": "fnd_1"}'}
                },  # JSON string
            ]
        )
    )
    r = client(ollama).chat([ChatMessage("user", "q")], tools=[TOOL])
    calls = r.message.tool_calls
    assert [(c.name, c.arguments) for c in calls] == [
        ("list_findings", {"kind": "technology"}),
        ("get_finding", {"id": "fnd_1"}),
    ]
    assert calls[0].id == "call_1"
    assert ollama.chat_bodies()[0]["tools"][0]["function"]["name"] == "get_summary"


def test_history_is_sent_in_ollama_format(ollama: FakeOllama) -> None:
    history = [
        ChatMessage("system", "rules"),
        ChatMessage("user", "q"),
        ChatMessage("assistant", tool_calls=[ToolCall("get_summary", {})]),
        ChatMessage("tool", '{"pages": 5}', tool_name="get_summary"),
    ]
    client(ollama).chat(history)
    sent = ollama.chat_bodies()[0]["messages"]
    assert sent[2] == {
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": "get_summary", "arguments": {}}}],
    }
    assert sent[3] == {"role": "tool", "content": '{"pages": 5}', "tool_name": "get_summary"}


def test_think_sent_only_to_models_that_support_it(ollama: FakeOllama) -> None:
    client(ollama, model="qwen3.5:4b").chat([ChatMessage("user", "q")])
    client(ollama, model="qwen3.5:4b", think=True).chat([ChatMessage("user", "q")])
    client(ollama, model="qwen2.5:7b").chat([ChatMessage("user", "q")])
    bodies = ollama.chat_bodies()
    assert bodies[0]["think"] is False
    assert bodies[1]["think"] is True
    assert "think" not in bodies[2]
    assert bodies[0]["options"]["num_ctx"] == 8192


def test_thinking_kept_out_of_answer(ollama: FakeOllama) -> None:
    ollama.replies.append(ChatReply("Answer.", thinking="private reasoning"))
    r = client(ollama, think=True).chat([ChatMessage("user", "q")])
    assert r.message.content.strip() == "Answer."
    assert r.message.thinking == "private reasoning"


def test_model_info(ollama: FakeOllama) -> None:
    info = client(ollama, model="qwen3.5:4b").model_info()
    assert info.installed and info.supports_tools and info.supports_thinking
    assert info.context_length == 32768
    assert not client(ollama, model="missing:1b").model_info().installed


def test_missing_model_gives_pull_hint(ollama: FakeOllama) -> None:
    with pytest.raises(ModelNotFoundError, match="ollama pull missing:1b"):
        client(ollama, model="missing:1b").chat([ChatMessage("user", "q")])


def test_error_chunk_raises(ollama: FakeOllama) -> None:
    ollama.replies.append(ChatReply(error="out of memory"))
    with pytest.raises(LLMError, match="out of memory"):
        client(ollama).chat([ChatMessage("user", "q")])


def test_timeout_is_reported(ollama: FakeOllama) -> None:
    ollama.replies.append(ChatReply("late", delay=2.0))
    c = client(ollama, timeout=0.5)
    c.model_info()  # warm up, so only the chat itself is slow
    with pytest.raises(LLMUnavailableError, match="did not answer within") as err:
        c.chat([ChatMessage("user", "q")])
    assert "Is Ollama running" not in str(err.value)


def test_ollama_not_running() -> None:
    with socket.socket() as s:  # find a free port, then leave it closed
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    c = OllamaClient(AgentSettings(host=f"http://127.0.0.1:{port}"))
    with pytest.raises(LLMUnavailableError, match="Is Ollama running"):
        c.model_info()


def test_remote_host_refused_without_consent() -> None:
    with pytest.raises(LLMError, match="not on this computer"):
        OllamaClient(AgentSettings(host="http://192.168.1.20:11434"))
    OllamaClient(AgentSettings(host="http://192.168.1.20:11434", allow_remote=True))  # allowed


@pytest.mark.parametrize(
    ("url", "local"),
    [
        ("http://127.0.0.1:11434", True),
        ("http://localhost:11434", True),
        ("http://[::1]:11434", True),
        ("http://127.5.5.5", True),
        ("http://10.0.0.5:11434", False),
        ("https://ollama.example.com", False),
        ("http://localhost.example.com", False),
    ],
)
def test_is_local_host(url: str, local: bool) -> None:
    assert is_local_host(url) is local


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REA_MODEL", "qwen2.5:7b")
    monkeypatch.setenv("REA_THINK", "yes")
    s = AgentSettings.from_env(num_ctx=4096)
    assert (s.model, s.think, s.num_ctx) == ("qwen2.5:7b", True, 4096)
    monkeypatch.delenv("REA_MODEL")
    assert AgentSettings.from_env().model == "qwen3.5:4b"


def test_fake_llm_script() -> None:
    llm = FakeLLM([ToolCall("get_summary"), lambda msgs, tools: f"{len(msgs)} messages seen"])
    first = llm.chat([ChatMessage("user", "q")], tools=[TOOL])
    assert first.message.tool_calls[0].name == "get_summary"
    second = llm.chat([ChatMessage("user", "q"), first.message])
    assert second.message.content == "2 messages seen"
    assert llm.calls[0].tools == [TOOL]
    with pytest.raises(AssertionError, match="ran out"):
        llm.chat([])
