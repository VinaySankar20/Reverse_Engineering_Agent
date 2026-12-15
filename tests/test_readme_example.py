"""The 'Adding a new analyser' example in README.md must actually work."""

from __future__ import annotations

import re
from pathlib import Path

from rea.core.analyser import Analyser, AnalyserResult, AnalysisContext, Stage
from rea.core.models import EvidenceKind, Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.storage import Store

README = Path(__file__).parents[1] / "README.md"


def _example_code() -> str:
    text = README.read_text(encoding="utf-8")
    section = text[text.index("## Adding a new analyser") :]
    return re.search(r"```python\n(.*?)```", section, re.S).group(1)


class _Headers(Analyser):
    name = "test.headers"
    stage = Stage.COLLECT
    target_kinds = frozenset({TargetKind.WEBSITE})

    def __init__(self, names: list[str]) -> None:
        self.names = names

    def run(self, ctx: AnalysisContext) -> AnalyserResult:
        return AnalyserResult(
            evidence=[
                ctx.make_evidence(
                    EvidenceKind.HEADER,
                    "https://x.test/",
                    f"header {n}",
                    {"name": n, "value": "max-age=31536000"},
                )
                for n in self.names
            ]
        )


def test_readme_analyser_example_runs(store: Store) -> None:
    namespace: dict = {}
    exec(compile(_example_code(), str(README), "exec"), namespace)  # our own README
    hsts = namespace["HstsAnalyser"]

    target = Target(kind=TargetKind.WEBSITE, locator="https://x.test/")
    scan = run_pipeline(store, target, [_Headers(["strict-transport-security"]), hsts()])
    findings = store.get_findings(scan.id)
    assert [f.title for f in findings] == ["HTTPS enforced (HSTS)"]
    assert findings[0].evidence_ids

    scan = run_pipeline(store, target, [_Headers(["server"]), hsts()])
    assert store.get_findings(scan.id) == []
    assert any(lim.topic == "HSTS" for lim in store.get_limitations(scan.id))
