"""The citation checker, using real ids from the demo scan."""

from __future__ import annotations

import pytest

from rea.agent.citations import check_answer, correction_message
from rea.agent.tools import ScanTools
from rea.storage import Store


@pytest.fixture
def tools(demo_scans):
    store = Store(demo_scans.db)
    t = ScanTools(store, demo_scans.main)
    yield t
    store.close()


def ids(t: ScanTools, title: str) -> str:
    return next(f["id"] for f in t.data["findings"] if f["title"] == title)


def check(t: ScanTools, answer: str):
    return check_answer(answer, t.seen_ids, t.exists, t.label_of)


def test_valid_citation(tools: ScanTools) -> None:
    tools.run("list_findings", {"query": "jquery"})
    r = check(tools, f"The site uses jQuery 3.6.0 [{ids(tools, 'jQuery')}].")
    assert r.ok and r.valid == [ids(tools, "jQuery")]


def test_invented_id(tools: ScanTools) -> None:
    r = check(tools, "The site uses Django [fnd_0000000000000000].")
    assert r.invented == ["fnd_0000000000000000"] and not r.ok


def test_real_id_never_looked_up(tools: ScanTools) -> None:
    r = check(tools, f"The site uses jQuery [{ids(tools, 'jQuery')}].")
    assert r.not_looked_up == [ids(tools, "jQuery")] and not r.ok


def test_uncited_factual_answer(tools: ScanTools) -> None:
    r = check(tools, "The site is built with React and Express, and it stores users in MySQL.")
    assert r.uncited and not r.ok


@pytest.mark.parametrize(
    "answer",
    [
        "I don't know: the scan did not see anything about payments.",
        "Hello! Ask me about the scan.",
        "The scan has no evidence about the database type.",
    ],
)
def test_honest_or_short_answers_pass(tools: ScanTools, answer: str) -> None:
    assert check(tools, answer).ok


def test_guess_must_be_hedged(tools: ScanTools) -> None:
    tools.run("list_findings", {"label": "guess"})
    mysql = ids(tools, "MySQL")
    bad = check(tools, f"The database is MySQL [{mysql}]. It runs on nginx.")
    assert bad.unhedged_guesses == [f"The database is MySQL [{mysql}]."]
    for good in (
        f"The database is probably MySQL [{mysql}].",
        f"MySQL [{mysql}] is a guess: it is only implied by WordPress.",
    ):
        assert check(tools, good).ok, good


def test_correction_message_lists_problems(tools: ScanTools) -> None:
    r = check(tools, "It uses Django [fnd_0000000000000000] and stores data somewhere useful.")
    msg = correction_message(r)
    assert "fnd_0000000000000000" in msg and "Rewrite the answer" in msg
