"""Fingerprint loading, installing (offline, with a fake download) and matching rules."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage
from rea.core.models import EvidenceKind, FindingKind, Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.fingerprints import (
    FingerprintsMissingError,
    install,
    load_dir,
    load_installed,
    resolve_version,
)
from rea.fingerprints.loader import FingerprintDB, _Parser, parse_technologies
from rea.storage import Store
from rea.web.analysers.api import path_template
from rea.web.analysers.features import classify_form
from rea.web.analysers.tech import TechAnalyser

FIXTURE_FP = Path(__file__).parent / "fixtures" / "fingerprints"


# -- parsing ------------------------------------------------------------------


def test_pattern_tags() -> None:
    p = _Parser().pattern(r"jquery-([\d.]+)\.js\;version:\1\;confidence:50")
    assert p is not None
    assert p.version == r"\1" and p.confidence == 50
    m = p.regex.search("/js/JQUERY-3.6.0.js")  # case-insensitive
    assert m and resolve_version(p.version, m.group) == "3.6.0"


def test_presence_pattern() -> None:
    p = _Parser().pattern("")
    assert p is not None and p.is_presence and p.regex.search("anything")


def test_named_groups_converted_and_bad_patterns_counted() -> None:
    parser = _Parser()
    assert parser.pattern(r"v(?<ver>\d+)") is not None
    assert parser.pattern(r"(?<=a+)b") is None
    assert parser.failed == 1


@pytest.mark.parametrize(
    ("template", "groups", "want"),
    [
        (r"\1", ["1.2.3"], "1.2.3"),
        (r"\1?next:legacy", ["x"], None),  # no digit: not a version
        (r"\1?2:1", ["x"], "2"),
        (r"\1?2:1", [""], "1"),
        (r"v\1", ["5"], "v5"),
        (r"\1", ["[MASKED:token]"], None),
        (None, ["1"], None),
    ],
)
def test_resolve_version(template, groups, want) -> None:
    assert resolve_version(template, lambda i: groups[i - 1] if i <= len(groups) else "") == want


def test_fixture_loads() -> None:
    db = load_dir(FIXTURE_FP)
    assert "jQuery" in db.technologies
    assert db.patterns_failed == 1
    assert db.technologies["WordPress"].implies == [("PHP", 100), ("MySQL", 50)]
    assert db.technologies["BrokenPatternTech"].unsupported == ["dns"]
    assert "jQuery.fn.jquery" in db.js_globals()
    assert any(p.id == "React|scripts|0" for p in db.text_probes())


def test_dom_forms() -> None:
    techs = parse_technologies(
        {
            "A": {"cats": [], "dom": "div.a, div.b"},
            "B": {
                "cats": [],
                "dom": {"meta[name=x]": {"attributes": {"content": r"v([\d.]+)\;version:\1"}}},
            },
            "C": {"cats": [], "dom": {"#app": {"properties": {"__vue__": ""}}}},
        },
        {},
        _Parser(),
    )
    assert techs["A"].dom[0].selector == "div.a, div.b"
    assert techs["B"].dom[0].attributes["content"].version == r"\1"
    assert techs["C"].dom[0].has_properties


# -- install (offline) --------------------------------------------------------


def _fake_github(tmp: Path) -> dict[str, bytes]:
    sha = "a" * 40
    tech = {"Demo": {"cats": [1], "website": "https://x.test", "headers": {"Server": "demo"}}}
    return {
        "https://api.github.com/repos/enthec/webappanalyzer/commits/main": json.dumps(
            {"sha": sha, "commit": {"committer": {"date": "2026-12-01T00:00:00Z"}}}
        ).encode(),
        f"https://api.github.com/repos/enthec/webappanalyzer/contents/src/technologies?ref={sha}": json.dumps(
            [{"name": "d.json"}, {"name": "../evil.json"}, {"name": "README.md"}]
        ).encode(),
        f"https://raw.githubusercontent.com/enthec/webappanalyzer/{sha}/src/technologies/d.json": json.dumps(
            tech
        ).encode(),
        f"https://raw.githubusercontent.com/enthec/webappanalyzer/{sha}/src/categories.json": json.dumps(
            {"1": {"name": "Web servers"}}
        ).encode(),
        f"https://raw.githubusercontent.com/enthec/webappanalyzer/{sha}/src/groups.json": b"{}",
        f"https://raw.githubusercontent.com/enthec/webappanalyzer/{sha}/LICENSE": b"GPL-3.0 text",
    }


def test_install_offline_with_fake_download(tmp_path: Path) -> None:
    responses = _fake_github(tmp_path)
    requested: list[str] = []

    def fetch(url: str) -> bytes:
        requested.append(url)
        return responses[url]

    root = tmp_path / "fp"
    root.mkdir()
    with pytest.raises(FingerprintsMissingError):
        load_installed(root)
    manifest = install(root=root, fetch=fetch)
    assert manifest["licence"] == "GPL-3.0"
    assert manifest["technologies"] == 1
    assert not any("evil" in u for u in requested), "unsafe file names must be ignored"
    db = load_installed(root)
    assert list(db.technologies) == ["Demo"]
    assert (root / ("a" * 40) / "LICENSE").read_text() == "GPL-3.0 text"
    assert not list(root.glob(".download-*"))


# -- detection rules on synthetic evidence -------------------------------------


class _Evidence(Analyser):
    """Stores a fixed set of evidence, standing in for the browser collector."""

    name = "synthetic"
    stage = Stage.COLLECT
    target_kinds = frozenset({TargetKind.WEBSITE})

    def __init__(self, items: list[tuple[EvidenceKind, dict]]) -> None:
        self.items = items

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        return AnalyserResult(
            evidence=[
                ctx.make_evidence(kind, "https://x.test/", f"{kind.value} {i}", data)
                for i, (kind, data) in enumerate(self.items)
            ]
        )


def _detect(store: Store, techs: dict, items: list[tuple[EvidenceKind, dict]]):
    parser = _Parser()
    db = FingerprintDB(
        parse_technologies(techs, {1: "JavaScript libraries", 2: "Databases"}, parser),
        {1: "JavaScript libraries", 2: "Databases"},
    )
    scan = run_pipeline(
        store,
        Target(kind=TargetKind.WEBSITE, locator="https://x.test/"),
        [_Evidence(items), TechAnalyser(db)],
    )
    return {f.title: f for f in store.get_findings(scan.id) if f.kind == FindingKind.TECHNOLOGY}


def test_requires_and_excludes(store: Store) -> None:
    techs = {
        "Base": {"cats": [1], "headers": {"x-base": ""}},
        "Plugin": {"cats": [1], "requires": ["Base"], "headers": {"x-plugin": ""}},
        "Orphan": {"cats": [1], "requires": ["Missing"], "headers": {"x-plugin": ""}},
        "Rival": {"cats": [1], "headers": {"x-base": ""}},
        "Winner": {"cats": [1], "excludes": ["Rival"], "headers": {"x-plugin": ""}},
    }
    found = _detect(
        store,
        techs,
        [
            (EvidenceKind.HEADER, {"name": "x-base", "value": "1"}),
            (EvidenceKind.HEADER, {"name": "x-plugin", "value": "1"}),
        ],
    )
    assert set(found) == {"Base", "Plugin", "Winner"}


def test_low_confidence_pattern_is_a_guess(store: Store) -> None:
    found = _detect(
        store,
        {"Weak": {"cats": [1], "headers": {"x-weak": r"\;confidence:50"}}},
        [(EvidenceKind.HEADER, {"name": "x-weak", "value": "yes"})],
    )
    assert found["Weak"].confidence.score == 45
    assert found["Weak"].confidence.label.value == "guess"


def test_cookie_value_pattern_scores_lower(store: Store) -> None:
    found = _detect(
        store,
        {"CookieLib": {"cats": [1], "cookies": {"sid": "^abc"}}},
        [(EvidenceKind.COOKIE, {"name": "sid", "http_only": True})],
    )
    c = found["CookieLib"].confidence
    assert c.rule_id == "fp.cookie_name_only"
    assert c.label.value == "likely"


def test_implied_client_side_is_likely(store: Store) -> None:
    found = _detect(
        store,
        {
            "Plugin": {"cats": [1], "js": {"Plugin": ""}, "implies": ["Lib"]},
            "Lib": {"cats": [1]},
            "DB": {"cats": [2]},
            "App": {"cats": [1], "js": {"App": ""}, "implies": ["DB"]},
        },
        [
            (EvidenceKind.JS_GLOBAL, {"name": "Plugin", "type": "object", "value": None}),
            (EvidenceKind.JS_GLOBAL, {"name": "App", "type": "object", "value": None}),
        ],
    )
    assert found["Lib"].confidence.rule_id == "fp.implied"
    assert found["Lib"].confidence.label.value == "likely"
    assert found["DB"].confidence.label.value == "guess"


def test_missing_fingerprints_is_a_limitation(store: Store, rea_home: Path) -> None:
    scan = run_pipeline(
        store,
        Target(kind=TargetKind.WEBSITE, locator="https://x.test/"),
        [_Evidence([]), TechAnalyser(None)],
    )
    lims = store.get_limitations(scan.id)
    assert any("rea setup" in lim.detail for lim in lims)


# -- endpoint and feature helpers ----------------------------------------------


@pytest.mark.parametrize(
    ("path", "want"),
    [
        ("/api/users/123", "/api/users/{id}"),
        ("/api/users/550e8400-e29b-41d4-a716-446655440000", "/api/users/{uuid}"),
        ("/api/users/[MASKED:uuid]/orders", "/api/users/{uuid}/orders"),
        ("/api/v2/items", "/api/v2/items"),
        ("/reports/2024-01-31", "/reports/{date}"),
        ("/files/9f86d081884c7d659a2feaa0c55ad015", "/files/{hash}"),
        ("/s/aB3dE6gH9jK2mN5pQ8", "/s/{token}"),
        ("/blog/hello-world", "/blog/hello-world"),
        ("/books/historical-fiction_4/index.html", "/books/historical-fiction_4/index.html"),
        ("/", "/"),
    ],
)
def test_path_template(path: str, want: str) -> None:
    assert path_template(path) == want


def test_classify_form() -> None:
    def form(*fields, search=False, upload=False):
        return {
            "fields": [{"type": t, "tag": "input", "name": n} for t, n in fields],
            "has_search": search,
            "has_file_upload": upload,
        }

    assert classify_form(form(("email", "email"), ("password", "password"))) == [
        ("Login form", "form with a password field")
    ]
    assert (
        classify_form(form(("password", "password"), ("password", "confirm")))[0][0]
        == "Sign-up form"
    )
    assert classify_form(form(("email", "email")))[0][0] == "Newsletter sign-up"
    assert classify_form(form(("search", "q"), search=True))[0][0] == "Search"
    contact = {
        "fields": [
            {"type": "email", "tag": "input", "name": "email"},
            {"type": None, "tag": "textarea", "name": "message"},
        ]
    }
    assert classify_form(contact)[0][0] == "Contact form"


def test_dom_property_checks_need_the_property(store: Store) -> None:
    """Regression: a property check must not match just because the element exists."""
    techs = {"PropLib": {"cats": [1], "dom": {"body": {"properties": {"__k": ""}}}}}
    without = _detect(
        store,
        techs,
        [
            (
                EvidenceKind.DOM,
                {
                    "element": "selector",
                    "selector": "body",
                    "count": 1,
                    "attributes": {},
                    "properties": [],
                },
            )
        ],
    )
    assert "PropLib" not in without
    with_prop = _detect(
        store,
        techs,
        [
            (
                EvidenceKind.DOM,
                {
                    "element": "selector",
                    "selector": "body",
                    "count": 1,
                    "attributes": {},
                    "properties": ["__k"],
                },
            )
        ],
    )
    assert with_prop["PropLib"].confidence.label.value == "confirmed"


def test_backend_from_indirect_clue_is_a_guess(store: Store) -> None:
    """Regression (books.toscrape.com): '.php?' inside a script must not 'confirm' PHP."""
    techs = {
        "PHP": {"cats": [3], "scripts": [r"\.php\?"], "headers": {"X-Powered-By": "php"}},
    }
    parser = _Parser()
    cats = {1: "JavaScript libraries", 2: "Databases", 3: "Programming languages"}
    db = FingerprintDB(parse_technologies(techs, cats, parser), cats)

    def run(items):
        scan = run_pipeline(
            store,
            Target(kind=TargetKind.WEBSITE, locator="https://x.test/"),
            [_Evidence(items), TechAnalyser(db)],
        )
        return {f.title: f for f in store.get_findings(scan.id)}

    indirect = run(
        [
            (
                EvidenceKind.CONTENT_MATCH,
                {"probe": "PHP|scripts|0", "source": "scripts", "excerpt": ".php?", "groups": []},
            )
        ]
    )
    assert indirect["PHP"].confidence.label.value == "guess"
    assert indirect["PHP"].confidence.rule_id == "inferred.backend"

    direct = run([(EvidenceKind.HEADER, {"name": "x-powered-by", "value": "PHP/8.2"})])
    assert direct["PHP"].confidence.label.value == "confirmed"


def test_features_from_buttons_and_headings(store: Store) -> None:
    """Regression (books.toscrape.com): sidebar menus and 'Add to basket' buttons gave no
    features at all."""
    from rea.web.analysers.features import FeaturesAnalyser

    scan = run_pipeline(
        store,
        Target(kind=TargetKind.WEBSITE, locator="https://shop.test/"),
        [
            _Evidence(
                [
                    (
                        EvidenceKind.DOM,
                        {
                            "element": "structure",
                            "page": "https://shop.test/",
                            "buttons": ["Add to basket", "Add to basket"],
                            "headings": [{"level": 1, "text": "All products"}],
                            "iframes": [],
                        },
                    )
                ]
            ),
            FeaturesAnalyser(),
        ],
    )
    found = {f.title: f for f in store.get_findings(scan.id)}
    assert found["Shopping cart"].confidence.rule_id == "feature.heuristic"
    assert found["Product catalogue"].confidence.label.value == "likely"
