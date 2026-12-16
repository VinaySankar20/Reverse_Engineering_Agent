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


def test_markdown_link_citation_is_accepted(tools: ScanTools) -> None:
    """Regression (live evaluation): '[confirmed](fnd_...)' was flagged as a fake citation."""
    tools.run("list_findings", {"query": "wordpress"})
    wp = ids(tools, "WordPress")
    assert check(tools, f"It uses WordPress 6.4.2. This was [confirmed]({wp}) by the scan.").ok


def test_negative_statement_citing_guesses_is_not_a_guess_as_fact(tools: ScanTools) -> None:
    """Regression: listing all technologies (some are guesses) to say Vue.js was NOT found."""
    tools.run("list_findings", {"kind": "technology"})
    cited = ", ".join(ids(tools, t) for t in ("jQuery", "MySQL", "PHP"))
    answer = (
        f"The scan did not find any findings for Vue.js among the detected technologies [{cited}]."
    )
    assert check(tools, answer).ok


def test_citation_after_the_full_stop_belongs_to_the_hedged_sentence(tools: ScanTools) -> None:
    tools.run("list_findings", {"label": "guess"})
    mysql = ids(tools, "MySQL")
    answer = (
        f"The site might use MySQL as a data store, but this is only a guess. "
        f"[{mysql}] It cannot be confirmed from outside."
    )
    assert check(tools, answer).ok
    # ...but a plain claim right after the citation is still checked on its own.
    assert not check(tools, f"Nginx serves pages. [{mysql}] The database is MySQL [{mysql}].").ok


@pytest.mark.parametrize(
    "answer",
    [
        "I don't know what is sent. The scan did not see any calls to it [fnd_...].",
        "I don't know if the site uses Shopify [list_findings].",
        "I don't know [scan_a5c8af46fa7648df].",
    ],
)
def test_placeholders_and_tool_names_are_still_fake_citations(tools: ScanTools, answer) -> None:
    assert check(tools, answer).malformed


def test_guess_hedged_in_the_next_sentence_by_name(tools: ScanTools) -> None:
    """Regression (real chat): '...and PHP [fnd_x]. The PHP detection is a guess.'"""
    from rea.agent.citations import check_answer

    tools.run("list_findings", {"kind": "technology"})
    jq, php = ids(tools, "jQuery"), ids(tools, "PHP")
    good = f"It uses jQuery 3.6.0 [{jq}] and PHP [{php}]. The PHP detection is a guess."
    r = check_answer(good, tools.seen_ids, tools.exists, tools.label_of, tools.title_of)
    assert r.ok, r.problems()
    # The next sentence must name the guess: a hedge about something else does not count.
    bad = f"It uses jQuery 3.6.0 [{jq}] and PHP [{php}]. The server version may vary."
    assert not check_answer(bad, tools.seen_ids, tools.exists, tools.label_of, tools.title_of).ok
