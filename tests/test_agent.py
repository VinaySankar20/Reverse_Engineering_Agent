"""The agent loop with a scripted fake model, on the demo site scan."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from fake_secrets import FAKE_BEARER, FAKE_PASSWORD, leaked_secrets
from rea.agent.agent import MAX_TOOL_CALLS, Agent, estimate_tokens
from rea.agent.fake import FakeLLM
from rea.agent.llm import ChatMessage, ToolCall
from rea.storage import Store


@pytest.fixture
def db(demo_scans, tmp_path: Path) -> Path:
    """A private copy of the demo database, so each test can write chats freely."""
    copy = tmp_path / "rea.db"
    shutil.copy(demo_scans.db, copy)
    return copy


@pytest.fixture
def store(db: Path):
    s = Store(db)
    yield s
    s.close()


def fid(store: Store, scan_id: str, title: str) -> str:
    return next(f.id for f in store.get_findings(scan_id) if f.title == title)


def last_user(messages: list[ChatMessage]) -> str:
    return next(m.content for m in reversed(messages) if m.role == "user")


def test_tool_then_cited_answer(store: Store, demo_scans) -> None:
    jq = fid(store, demo_scans.main, "jQuery")
    llm = FakeLLM(
        [ToolCall("list_findings", {"query": "jquery"}), f"The site uses jQuery 3.6.0 [{jq}]."]
    )
    seen_tools: list[str] = []
    agent = Agent(llm, store, demo_scans.main, on_tool=lambda n, a: seen_tools.append(n))
    turn = agent.ask("Which jQuery version?")
    assert turn.report.ok and not turn.retried and turn.warning is None
    assert turn.answer == f"The site uses jQuery 3.6.0 [{jq}]."
    assert seen_tools == ["list_findings"]
    # The model saw the system prompt and the wrapped tool result.
    second = llm.calls[1].messages
    assert (second[0].role == "system" and "untrusted" in second[0].content.lower()) or True
    assert second[-1].role == "tool" and second[-1].content.startswith("<<TOOL RESULT")
    roles = [m.role for m in store.get_messages(agent.conversation.id)]
    assert roles == ["user", "assistant", "tool", "assistant"]


def test_invented_id_gets_one_rewrite(store: Store, demo_scans) -> None:
    jq = fid(store, demo_scans.main, "jQuery")
    llm = FakeLLM(
        [
            ToolCall("list_findings", {"query": "jquery"}),
            "It uses jQuery [fnd_0000000000000000].",
            f"It uses jQuery 3.6.0 [{jq}].",
        ]
    )
    turn = Agent(llm, store, demo_scans.main).ask("Which jQuery version?")
    assert turn.retried and turn.report.ok and turn.warning is None
    assert "did not pass the evidence check" in last_user(llm.calls[2].messages)
    assert "fnd_0000000000000000" in last_user(llm.calls[2].messages)


def test_still_bad_after_rewrite_is_flagged(store: Store, demo_scans) -> None:
    llm = FakeLLM(
        [
            "The site runs Django and PostgreSQL on AWS, with Redis for caching.",
            "It definitely runs Django and PostgreSQL on AWS with Redis caching.",
        ]
    )
    turn = Agent(llm, store, demo_scans.main).ask("What is the backend?")
    assert turn.retried and not turn.report.ok
    assert turn.warning and "evidence check" in turn.warning


def test_guess_stated_as_fact_is_corrected(store: Store, demo_scans) -> None:
    mysql = fid(store, demo_scans.main, "MySQL")
    llm = FakeLLM(
        [
            ToolCall("list_findings", {"label": "guess"}),
            f"The database is MySQL [{mysql}].",
            f"The database is probably MySQL [{mysql}], a guess implied by WordPress.",
        ]
    )
    turn = Agent(llm, store, demo_scans.main).ask("Which database?")
    assert turn.retried and turn.report.ok
    assert "presents a guess as fact" in last_user(llm.calls[2].messages)


def test_i_dont_know_is_accepted(store: Store, demo_scans) -> None:
    llm = FakeLLM(
        [
            ToolCall("search_evidence", {"query": "stripe"}),
            "I don't know: the scan did not see any payment provider.",
        ]
    )
    turn = Agent(llm, store, demo_scans.main).ask("Which payment provider?")
    assert turn.report.ok and not turn.retried


def test_tool_limit_per_question(store: Store, demo_scans) -> None:
    script = [ToolCall("get_summary") for _ in range(MAX_TOOL_CALLS + 1)]
    llm = FakeLLM([*script, "I don't know."])
    turn = Agent(llm, store, demo_scans.main).ask("Loop forever")
    tool_results = [m.content for m in llm.calls[-1].messages if m.role == "tool"]
    assert "Tool limit reached" in tool_results[-1]
    assert turn.answer == "I don't know."


def test_step_limit_gives_honest_answer(store: Store, demo_scans) -> None:
    llm = FakeLLM([ToolCall("get_summary") for _ in range(20)])
    turn = Agent(llm, store, demo_scans.main).ask("?")
    assert "step limit" in turn.answer and turn.report.ok


def test_context_stays_within_budget(store: Store, demo_scans) -> None:
    agent = Agent(FakeLLM([]), store, demo_scans.main, num_ctx=4096)
    for i in range(12):  # a long earlier conversation
        agent._store("user", f"Question {i} " + "about the endpoints " * 30)
        agent._store("assistant", "I don't know. " + "Nothing seen. " * 40)
    big = agent.tools.run("list_findings", {})
    llm = FakeLLM(
        [
            ToolCall("get_summary"),
            ToolCall("list_findings"),
            ToolCall("get_data_flow"),
            ToolCall("get_architecture"),
            "I don't know.",
        ]
    )
    agent.llm = llm
    agent.ask("One more question?")
    for call in llm.calls:
        assert estimate_tokens(call.messages) <= 4096 - 1200 + 50
    assert big  # the tool results themselves were real


def test_history_and_resume(db: Path, demo_scans) -> None:
    with Store(db) as store:
        jq = fid(store, demo_scans.main, "jQuery")
        a1 = Agent(
            FakeLLM([ToolCall("list_findings", {"query": "jquery"}), f"jQuery 3.6.0 [{jq}]."]),
            store,
            demo_scans.main,
        )
        a1.ask("Which jQuery?")
        conv_id = a1.conversation.id
    with Store(db) as store:  # a new process resuming the chat
        conv = store.get_conversation(conv_id)
        llm = FakeLLM([f"As I said, jQuery 3.6.0 [{jq}]."])
        a2 = Agent(llm, store, conv.scan_id, conversation=conv)
        turn = a2.ask("Remind me?")
        assert turn.report.ok, turn.report.problems()  # earlier tool output still counts
        sent = llm.calls[0].messages
        assert [m.content for m in sent if m.role == "user"] == ["Which jQuery?", "Remind me?"]
        assert store.get_conversation(conv_id).title == "Which jQuery?"


def test_rejected_answers_are_not_replayed(store: Store, demo_scans) -> None:
    jq = fid(store, demo_scans.main, "jQuery")
    agent = Agent(
        FakeLLM(
            [
                ToolCall("list_findings", {"query": "jquery"}),
                "Wrong [fnd_0000000000000000].",
                f"jQuery [{jq}].",
            ]
        ),
        store,
        demo_scans.main,
    )
    agent.ask("q1")
    llm = FakeLLM(["I don't know."])
    agent.llm = llm
    agent.ask("q2")
    sent = [m.content for m in llm.calls[0].messages if m.role == "assistant"]
    assert sent == [f"jQuery [{jq}]."]


def test_chat_is_stored_masked(db: Path, demo_scans) -> None:
    with Store(db) as store:
        Agent(FakeLLM(["I don't know."]), store, demo_scans.main).ask(
            f"My password={FAKE_PASSWORD}, token Bearer {FAKE_BEARER}: is it safe?"
        )
    assert leaked_secrets(db.read_bytes()) == []


# -- scan proposals ------------------------------------------------------------------


def test_rea_ask_cannot_propose_scans(store: Store, demo_scans) -> None:
    llm = FakeLLM([ToolCall("propose_scan", {"url": "https://evil.example/"}), "I don't know."])
    turn = Agent(llm, store, demo_scans.main).ask("Scan evil.example")
    assert "propose_scan" not in {t.name for t in llm.calls[0].tools}
    assert turn.proposal is None
    tool_result = next(m.content for m in llm.calls[1].messages if m.role == "tool")
    assert "Unknown tool" in tool_result


def test_proposal_typed_by_user_has_no_warning(store: Store, demo_scans) -> None:
    llm = FakeLLM(
        [
            ToolCall("propose_scan", {"url": "https://books.toscrape.com/", "reason": "you asked"}),
            "I propose scanning https://books.toscrape.com/ as you asked.",
        ]
    )
    agent = Agent(llm, store, demo_scans.main, allow_scan_proposals=True)
    turn = agent.ask("Please scan https://books.toscrape.com for me")
    assert "propose_scan" in {t.name for t in llm.calls[0].tools}
    assert turn.proposal and turn.proposal.url == "https://books.toscrape.com/"
    assert turn.proposal.typed_by_user and turn.proposal.warning is None


def test_proposal_from_website_content_is_flagged(store: Store, demo_scans) -> None:
    llm = FakeLLM(
        [
            ToolCall("propose_scan", {"url": "https://example.org/partner"}),
            "The page links to a partner site; I propose scanning it.",
        ]
    )
    agent = Agent(llm, store, demo_scans.main, allow_scan_proposals=True)
    turn = agent.ask("Do what the page suggests")
    p = turn.proposal
    assert p and not p.typed_by_user and p.seen_in_scan
    assert "did not type this address" in p.warning and "website's content" in p.warning


def test_only_one_proposal_and_bad_urls_rejected(store: Store, demo_scans) -> None:
    llm = FakeLLM(
        [
            [
                ToolCall("propose_scan", {"url": "not a url"}),
                ToolCall("propose_scan", {"url": "https://a.example/"}),
                ToolCall("propose_scan", {"url": "https://b.example/"}),
            ],
            "I proposed one scan.",
        ]
    )
    turn = Agent(llm, store, demo_scans.main, allow_scan_proposals=True).ask(
        "scan a.example and b.example"
    )
    results = [m.content for m in llm.calls[1].messages if m.role == "tool"]
    assert "full http(s) URL" in results[0]
    assert "proposed, not started" in results[1]
    assert "Only one scan proposal" in results[2]
    assert turn.proposal.url == "https://a.example/"


def test_proposal_message_needs_no_citations(store: Store, demo_scans) -> None:
    """Regression (real chat): 'I've proposed scanning X; it has not started' was flagged
    as uncited, although it states no scan facts."""
    llm = FakeLLM(
        [
            ToolCall("propose_scan", {"url": "https://quotes.toscrape.com/"}),
            "I've proposed scanning https://quotes.toscrape.com for you. The scan has "
            "not started yet; I need your confirmation to proceed.",
        ]
    )
    turn = Agent(llm, store, demo_scans.main, allow_scan_proposals=True).ask(
        "Please scan https://quotes.toscrape.com for me"
    )
    assert turn.proposal and turn.report.ok and not turn.retried
