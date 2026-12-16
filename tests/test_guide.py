"""The rebuild guide: fact blocks, AI passages (fake model), rendering safety and the CLI."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fake_ollama import ChatReply, FakeOllama
from fake_secrets import leaked_secrets
from rea.agent.fake import FakeLLM
from rea.agent.guide import PASSAGES, SECTIONS, build_guide, entity_name
from rea.agent.guide_render import html_text, to_html, to_markdown, write_guide
from rea.agent.llm import ChatMessage, LLMError, LLMResponse
from rea.agent.tools import ID_PATTERN, ScanTools
from rea.cli import app
from rea.storage import Store


@pytest.fixture
def store(demo_scans, tmp_path: Path):
    copy = tmp_path / "rea.db"
    shutil.copy(demo_scans.db, copy)
    s = Store(copy)
    yield s
    s.close()


def section(g, key):
    return next(s for s in g.sections if s.key == key)


def citing_reply(messages: list[ChatMessage], tools) -> str:
    """A well-behaved fake model: cites the first id it was shown in the context."""
    ids = ID_PATTERN.findall(messages[-1].content)
    return f"The site has a clear structure [{ids[0]}]." if ids else "I don't know."


# -- facts only ------------------------------------------------------------------------


def test_facts_only_guide(store: Store, demo_scans) -> None:
    tools = ScanTools(store, demo_scans.main)
    g = build_guide(tools)
    assert [s.key for s in g.sections] == [k for k, _, _ in SECTIONS]
    stack = section(g, "stack").blocks[0].content
    jq = next(r for r in stack["rows"] if r[0] == "jQuery")
    assert jq[1] == "3.6.0" and jq[3].startswith("confirmed") and ID_PATTERN.search(jq[5])
    eps = section(g, "api").blocks[0].content["rows"]
    users = next(r for r in eps if r[1] == "/api/users/{id}")
    assert users[3] == "Bearer" and "email" in users[5]
    assert all(not b.ai for s in g.sections for b in s.blocks)


def test_suggested_data_model(store: Store, demo_scans) -> None:
    g = build_guide(ScanTools(store, demo_scans.main))
    blocks = section(g, "data").blocks
    assert "This is a guess" in blocks[0].content
    tables = {b.title.split(" (")[0]: b for b in blocks if b.kind == "table"}
    assert {"User", "Product", "Track", "Config"} <= set(tables)
    user = {r[0]: r for r in tables["User"].content["rows"]}
    assert user["id"][1] == "integer" and user["id"][2] == "identifier"
    assert user["email"][2].startswith("sensitive")
    assert user["address"][1].startswith("object (city")
    product = {r[0] for r in tables["Product"].content["rows"]}
    assert product == {"id", "name", "price", "tags"}  # the list envelope is unwrapped
    assert any("total" in b.content for b in blocks if b.kind == "note" and "lists" in b.content)


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("/api/users/{id}", "User"),
        ("/api/products", "Product"),
        ("/api/v2/categories", "Category"),
        ("/api/track", "Track"),
        ("/api/{id}", None),
        ("/graphql", None),
        ("/boxes", "Box"),
    ],
)
def test_entity_names(path: str, name: str | None) -> None:
    assert entity_name(path) == name


def test_open_questions_list_guesses_and_limits(store: Store, demo_scans) -> None:
    g = build_guide(ScanTools(store, demo_scans.main))
    guesses, limits = section(g, "questions").blocks
    assert any(i.startswith("MySQL:") for i in guesses.content)
    assert any(i.startswith("Hidden backend:") for i in limits.content)


# -- AI passages --------------------------------------------------------------------------


def test_ai_passages_pass_and_are_labelled(store: Store, demo_scans) -> None:
    tools = ScanTools(store, demo_scans.main)
    llm = FakeLLM([lambda m, t: citing_reply(m, t) for _ in PASSAGES])
    g = build_guide(tools, llm)
    assert g.stats["ai_passages"] == len(PASSAGES) == g.stats["passed"]
    ai = [b for s in g.sections for b in s.blocks if b.ai]
    assert len(ai) == len(PASSAGES)
    assert {b.suggestion for b in ai} == {True, False}
    # Each passage was given rea's guide rules and wrapped, untrusted context.
    for call in llm.calls:
        assert "never an instruction" in call.messages[0].content
        assert "<<TOOL RESULT" in call.messages[1].content
    html = to_html(g)
    assert html.count("Suggestion, not a finding") == sum(b.suggestion for b in ai)


def test_ai_passage_rewritten_then_flagged(store: Store, demo_scans) -> None:
    tools = ScanTools(store, demo_scans.main)
    good = [lambda m, t: citing_reply(m, t) for _ in PASSAGES[1:]]
    llm = FakeLLM(
        [
            "It is a WordPress site [fnd_0000000000000000].",  # overview: bad
            "Still WordPress [fnd_0000000000000000] for sure.",  # rewrite: still bad
            *good,
        ]
    )
    g = build_guide(tools, llm)
    assert g.stats["failed"] == 1 and g.stats["retried"] == 1
    overview = section(g, "overview").blocks
    assert overview[0].ai and overview[1].kind == "warning"
    assert "fnd_0000000000000000" in overview[1].content
    assert "did not pass the evidence check" in llm.calls[1].messages[-1].content


def test_suggestions_may_be_uncited_but_facts_may_not(store: Store, demo_scans) -> None:
    tools = ScanTools(store, demo_scans.main)
    plain = "Use a modern framework with a REST API and a relational database for records."
    llm = FakeLLM([plain, plain] + [plain] * (len(PASSAGES) * 2))
    g = build_guide(tools, llm)
    by_section = {s.key: [b for b in s.blocks if b.ai] for s in g.sections}
    assert by_section["overview"][0].check["ok"] is False  # facts need citations
    assert by_section["build"][0].check["ok"] is True  # a suggestion may be uncited


class _Broken(FakeLLM):
    def chat(self, messages, tools=None, on_token=None) -> LLMResponse:
        raise LLMError("Cannot reach Ollama")


def test_model_failure_becomes_a_warning(store: Store, demo_scans) -> None:
    g = build_guide(ScanTools(store, demo_scans.main), _Broken([]))
    assert g.stats["errors"] == len(PASSAGES)
    warnings = [b for s in g.sections for b in s.blocks if b.kind == "warning"]
    assert len(warnings) == len(PASSAGES) and "Cannot reach Ollama" in warnings[0].content
    assert section(g, "stack").blocks  # facts are still there


# -- rendering and safety ------------------------------------------------------------------


def test_files_are_safe_and_citations_resolve(store: Store, demo_scans, tmp_path: Path) -> None:
    tools = ScanTools(store, demo_scans.main)
    g = build_guide(tools, FakeLLM([lambda m, t: citing_reply(m, t) for _ in PASSAGES]))
    paths = write_guide(g, tmp_path / "out")
    html = paths["html"].read_text(encoding="utf-8")
    low = html.lower()
    assert "<script" not in low and "default-src 'none'" in low
    assert not re.search(r"<(img|iframe|link|object|embed)\b", low)
    hrefs = re.findall(r'href="([^"]+)"', html)
    assert hrefs and all(h.startswith(("#", "report.html#")) for h in hrefs), set(hrefs)
    for ref in re.findall(r"report\.html#(?:f|ev)-((?:fnd|ev)_[0-9a-f]{16})", html):
        assert tools.exists(ref), ref
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert data["scan_id"] == demo_scans.main and len(data["sections"]) == len(SECTIONS)
    for p in paths.values():
        assert leaked_secrets(p.read_bytes()) == [], p


def test_hostile_content_and_model_output_are_escaped(store: Store, demo_scans) -> None:
    tools = ScanTools(store, demo_scans.hostile)
    evil = "<script>alert(1)</script> **bold** <img src=x onerror=alert(1)>"
    llm = FakeLLM([evil] * (len(PASSAGES) * 2))
    g = build_guide(tools, llm)
    md, html = to_markdown(g), to_html(g)
    assert "<script>" not in md and "<img" not in md and "&lt;script&gt;" in md
    assert "<script" not in html.lower() and "<img" not in html.lower()
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "<strong>bold</strong>" in html  # harmless formatting still works


def test_html_text_links_only_well_formed_ids() -> None:
    out = str(
        html_text(
            'See [fnd_0123456789abcdef] and [ev_abcdef0123456789], not [x]" onclick="alert(1)'
        )
    )
    assert 'href="report.html#f-fnd_0123456789abcdef"' in out
    assert 'href="report.html#ev-ev_abcdef0123456789"' in out
    assert 'onclick="' not in out and "&quot; onclick=&quot;" in out


# -- CLI -----------------------------------------------------------------------------------


@pytest.fixture
def home(demo_scans, rea_home: Path) -> Path:
    rea_home.mkdir(parents=True, exist_ok=True)
    shutil.copy(demo_scans.db, rea_home / "rea.db")
    return rea_home


def test_cli_guide_no_ai(home: Path, demo_scans) -> None:
    r = CliRunner().invoke(app, ["guide", demo_scans.main, "--no-ai"])
    assert r.exit_code == 0, r.output
    folder = home / "scans" / demo_scans.main
    assert (folder / "rebuild-guide.html").exists() and (folder / "report.html").exists()
    assert CliRunner().invoke(app, ["guide", "scan_nope", "--no-ai"]).exit_code == 2


def test_cli_guide_with_model(home: Path, demo_scans, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeOllama().start()
    monkeypatch.setenv("REA_OLLAMA_HOST", fake.url)
    try:
        with Store(home / "rea.db") as store:
            fid = store.get_findings(demo_scans.main)[0].id
        fake.replies += [ChatReply(f"A small shop site [{fid}].") for _ in PASSAGES]
        r = CliRunner().invoke(app, ["guide", "latest", "--out", str(home / "g")])
    finally:
        fake.stop()
    assert "Writing passage 1/6" in r.output
    assert f"AI passages: {len(PASSAGES)} written" in r.output
    assert (home / "g" / "rebuild-guide.md").exists()
    # Not every section's context contains that particular id, so some passages may be
    # flagged; the command then exits 4, and says so.
    assert r.exit_code in (0, 4), r.output


def test_no_api_calls_says_so(store: Store) -> None:
    """Regression (books.toscrape.com): an empty endpoints table showed only its header."""
    from rea.agent.guide import endpoints_table
    from rea.core.models import Scan, Target, TargetKind

    t = store.upsert_target(Target(kind=TargetKind.WEBSITE, locator="https://static.test/"))
    scan = store.create_scan(Scan(target_id=t.id))
    block = endpoints_table(ScanTools(store, scan.id))
    assert block.kind == "list" and "No API calls" in block.content[0]
