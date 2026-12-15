"""Optional: real local models. Run with  pytest -m ollama -s

Measures how reliably each model picks the right tool for typical questions,
with "thinking" on and off, and how long it takes. Skips if Ollama is not running.
"""

from __future__ import annotations

import pytest

from rea.agent.llm import ChatMessage, LLMError, ToolSpec
from rea.agent.ollama import OllamaClient
from rea.agent.settings import AgentSettings

pytestmark = pytest.mark.ollama

_OBJ = {"type": "object"}
TOOLS = [
    ToolSpec("get_summary", "Overview of the scan: target, status, counts, headline stack."),
    ToolSpec(
        "list_findings",
        "List findings, optionally filtered by kind (technology, endpoint, "
        "service, feature, architecture, exposure), label or keyword.",
        _OBJ
        | {
            "properties": {
                "kind": {"type": "string"},
                "label": {"type": "string"},
                "query": {"type": "string"},
            }
        },
    ),
    ToolSpec(
        "get_finding",
        "Full details of one finding by id, with its evidence ids.",
        _OBJ | {"properties": {"id": {"type": "string"}}, "required": ["id"]},
    ),
    ToolSpec(
        "get_evidence",
        "One piece of stored evidence by id (ev_...).",
        _OBJ | {"properties": {"id": {"type": "string"}}, "required": ["id"]},
    ),
    ToolSpec(
        "search_evidence",
        "Search stored evidence by keyword and kind.",
        _OBJ | {"properties": {"query": {"type": "string"}, "kind": {"type": "string"}}},
    ),
    ToolSpec("get_architecture", "Likely architecture: components and how they connect."),
    ToolSpec("get_data_flow", "Which services were contacted and what data fields were sent."),
    ToolSpec("get_limitations", "What could not be determined during the scan, and why."),
]
SYSTEM = (
    "You answer questions about one stored website scan. Always look facts up with the "
    "tools before answering. Never guess."
)
# question -> acceptable first tool(s)
CASES = {
    "Give me an overview of the scan.": {"get_summary"},
    "Which version of jQuery does the site use?": {"list_findings", "search_evidence"},
    "What API endpoints does the site call?": {"list_findings"},
    "Show me evidence ev_9ba1d1bcc4df46dd.": {"get_evidence"},
    "What could not be determined?": {"get_limitations"},
    "How is the backend probably structured?": {"get_architecture"},
    "What data is sent to third parties?": {"get_data_flow"},
    "Tell me more about finding fnd_30c4b926fc6c4b07.": {"get_finding"},
}
VARIANTS = [("qwen3.5:4b", False), ("qwen3.5:4b", True), ("qwen2.5:7b", False)]


def _client(model: str, think: bool) -> OllamaClient:
    c = OllamaClient(AgentSettings.from_env(model=model, think=think))
    try:
        if not c.model_info().installed:
            pytest.skip(f"{model} not installed")
    except LLMError as exc:
        pytest.skip(str(exc))
    return c


def test_tool_choice_think_on_vs_off(capsys) -> None:
    rows = []
    for model, think in VARIANTS:
        c = _client(model, think)
        c.chat([ChatMessage("user", "hi")])  # load the model first, so timings are fair
        correct, seconds, tokens, misses = 0, 0.0, 0, []
        for question, ok in CASES.items():
            r = c.chat([ChatMessage("system", SYSTEM), ChatMessage("user", question)], TOOLS)
            first = r.message.tool_calls[0].name if r.message.tool_calls else None
            correct += first in ok
            if first not in ok:
                misses.append(f"{question[:30]!r} -> {first or 'no tool'}")
            seconds += r.seconds
            tokens += r.output_tokens
        n = len(CASES)
        rows.append((model, think, correct, n, seconds / n, tokens / n, misses))
    with capsys.disabled():
        print("\n--- Tool choice: thinking on vs off ---")
        for model, think, correct, n, sec, tok, misses in rows:
            print(
                f"{model:12} think={'on ' if think else 'off'}  correct {correct}/{n}  "
                f"avg {sec:4.1f}s  avg {tok:5.0f} tokens"
                + (f"  misses: {'; '.join(misses)}" if misses else "")
            )
    default = next(r for r in rows if r[0] == "qwen3.5:4b" and r[1] is False)
    assert default[2] >= 6, "default model with thinking off picks the right tool too rarely"


REAL_CASES = {
    "Give me an overview of the scan.": {"get_summary"},
    "Which version of jQuery does the site use?": {"list_findings", "search_evidence"},
    "What API endpoints does the site call?": {"list_endpoints"},
    "Which endpoints need authentication?": {"list_endpoints"},
    "Show me evidence ev_9ba1d1bcc4df46dd.": {"get_evidence"},
    "What could not be determined?": {"get_limitations"},
    "How is the backend probably structured?": {"get_architecture"},
    "What data is sent to third parties?": {"get_data_flow"},
    "Tell me more about finding fnd_30c4b926fc6c4b07.": {"get_finding"},
    "Which findings are only guesses?": {"list_findings"},
    "What does 'likely' mean in this report?": {"get_confidence_rules"},
    "Is there a source map exposed?": {"list_findings", "search_evidence"},
}


def test_tool_choice_with_real_tools(demo_scans, capsys) -> None:
    from rea.agent.prompts import system_prompt
    from rea.agent.tools import ScanTools
    from rea.storage import Store

    with Store(demo_scans.db) as store:
        tools = ScanTools(store, demo_scans.main)
        specs = tools.specs()
        sys_text = system_prompt("http://demo.test/", demo_scans.main, "completed")
    rows = []
    for model, think in [("qwen3.5:4b", False), ("qwen2.5:7b", False)]:
        c = _client(model, think)
        c.chat([ChatMessage("user", "hi")])
        correct, seconds, misses, prompt_tokens = 0, 0.0, [], 0
        for question, ok in REAL_CASES.items():
            r = c.chat([ChatMessage("system", sys_text), ChatMessage("user", question)], specs)
            first = r.message.tool_calls[0].name if r.message.tool_calls else None
            correct += first in ok
            if first not in ok:
                misses.append(f"{question[:32]!r} -> {first or 'answered without a tool'}")
            seconds += r.seconds
            prompt_tokens = r.prompt_tokens
        rows.append(
            (model, correct, len(REAL_CASES), seconds / len(REAL_CASES), prompt_tokens, misses)
        )
    with capsys.disabled():
        print("\n--- Tool choice with the real rea tools and system prompt ---")
        for model, correct, n, sec, ptok, misses in rows:
            print(f"{model:12} correct {correct}/{n}  avg {sec:4.1f}s  prompt+tools {ptok} tokens")
            for m in misses:
                print(f"{'':14}miss: {m}")
    assert rows[0][1] >= 9, "default model picks the right tool too rarely"
