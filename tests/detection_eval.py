"""Compare a scan's findings with the demo site's known answers (expected.json)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rea.core.models import Finding, FindingKind

EXPECTED_FILE = Path(__file__).parent / "demo_site" / "expected.json"


def load_expected() -> dict[str, Any]:
    return json.loads(EXPECTED_FILE.read_text(encoding="utf-8"))


@dataclass
class Score:
    category: str
    correct: list[str] = field(default_factory=list)
    missed: list[str] = field(default_factory=list)
    wrong: list[str] = field(default_factory=list)  # detected but not expected
    version_mismatch: list[str] = field(default_factory=list)
    label_mismatch: list[str] = field(default_factory=list)

    @property
    def perfect(self) -> bool:
        return not (self.missed or self.wrong or self.version_mismatch or self.label_mismatch)

    def line(self) -> str:
        total = len(self.correct) + len(self.missed)
        parts = [f"{self.category:<13} {len(self.correct)}/{total} found"]
        for name in ("missed", "wrong", "version_mismatch", "label_mismatch"):
            items = getattr(self, name)
            parts.append(f"{name.replace('_', ' ')}: {', '.join(items) if items else 'none'}")
        return " | ".join(parts)


def _titles(findings: list[Finding], kind: FindingKind) -> set[str]:
    return {f.title for f in findings if f.kind == kind}


def _simple(category: str, expected: list[str], found: set[str]) -> Score:
    s = Score(category)
    s.correct = sorted(set(expected) & found)
    s.missed = sorted(set(expected) - found)
    s.wrong = sorted(found - set(expected))
    return s


def evaluate(findings: list[Finding], expected: dict[str, Any] | None = None) -> list[Score]:
    expected = expected or load_expected()
    techs = {f.title: f for f in findings if f.kind == FindingKind.TECHNOLOGY}
    t = Score("technologies")
    for name, want in expected["technologies"].items():
        f = techs.get(name)
        if f is None:
            t.missed.append(name)
            continue
        t.correct.append(name)
        got_version = f.attributes.get("version")
        if want.get("version") != got_version:
            t.version_mismatch.append(f"{name} (expected {want.get('version')}, got {got_version})")
        if want.get("label") and want["label"] != f.confidence.label.value:
            t.label_mismatch.append(
                f"{name} (expected {want['label']}, got {f.confidence.label.value})"
            )
    t.wrong = sorted(set(techs) - set(expected["technologies"]))

    services = {
        f.title: f.attributes.get("party") for f in findings if f.kind == FindingKind.SERVICE
    }
    sv = _simple("services", list(expected["services"]), set(services))
    sv.label_mismatch = [
        f"{k} (expected {v}, got {services[k]})"
        for k, v in expected["services"].items()
        if k in services and services[k] != v
    ]
    return [
        t,
        _simple("endpoints", expected["endpoints"], _titles(findings, FindingKind.ENDPOINT)),
        sv,
        _simple("features", expected["features"], _titles(findings, FindingKind.FEATURE)),
        _simple("source maps", expected["source_maps"], _titles(findings, FindingKind.EXPOSURE)),
    ]


def report(scores: list[Score]) -> str:
    return "\n".join(s.line() for s in scores)
