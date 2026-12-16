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


@pytest.mark.parametrize(
    "answer",
    [
        "No API calls were seen [0], so it probably calls Google APIs to gather data [1].",
        "Deploy without googleapis.com unless needed [googleapis.com].",
        "It uses jQuery [source].",
        "It uses jQuery [fnd_123].",
    ],
)
def test_fake_citations_are_flagged(tools: ScanTools, answer: str) -> None:
    """Regression (books.toscrape.com guide): '[0]', '[1]' and '[googleapis.com]' were
    accepted because they are not shaped like ids."""
    r = check(tools, answer)
    assert r.malformed and not r.ok
    assert "not real citations" in " ".join(r.problems())


def test_bracketed_prose_is_not_a_citation(tools: ScanTools) -> None:
    tools.run("list_findings", {"query": "jquery"})
    r = check(tools, f"It uses jQuery [{ids(tools, 'jQuery')}] (see [the report] for more).")
    assert r.ok, r.problems()


def test_long_answer_mixing_unknown_with_claims_needs_citations(tools: ScanTools) -> None:
    """Regression: 'unknown' or 'no evidence' in a long answer must not excuse uncited claims."""
    answer = (
        "The website likely does not use a public API, as no API calls were seen. "
        "Instead it probably relies on direct requests to third-party services to "
        "gather data, and authentication is unknown but likely uses sessions."
    )
    assert check(tools, answer).uncited
