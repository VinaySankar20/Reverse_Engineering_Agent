"""Optional: the demo site against the REAL downloaded fingerprints (after `rea setup`).

Not part of the default run, because the real data changes over time.
Run with:  pytest -m realdata -s
It reports missed and wrong detections, and only fails if the core stack is missed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from demo_site import start_demo_site
from detection_eval import evaluate, report
from fake_secrets import leaked_secrets
from rea.core.logs import setup_logging
from rea.core.models import FindingKind, Target, TargetKind
from rea.core.pipeline import run_pipeline
from rea.fingerprints import FingerprintsMissingError, load_installed
from rea.storage import Store
from rea.web.pipeline import website_analysers

pytestmark = pytest.mark.realdata

CORE = {"jQuery", "React", "WordPress", "Nginx", "Express", "Bootstrap"}


def test_demo_site_with_real_fingerprints(tmp_path: Path) -> None:
    try:
        db = load_installed(Path.home() / ".rea" / "fingerprints")
    except FingerprintsMissingError:
        pytest.skip("real fingerprints not installed; run: rea setup")
    site = start_demo_site()
    setup_logging(tmp_path / "rea.log")
    try:
        with Store(tmp_path / "scan.db") as store:
            scan = run_pipeline(
                store,
                Target(kind=TargetKind.WEBSITE, locator=site.base_url),
                website_analysers(db),
                {"delay": 0.2},
            )
            findings = store.get_findings(scan.id)
    finally:
        setup_logging(None)
        site.stop()
    text = report(evaluate(findings))
    techs = {f.title: f for f in findings if f.kind == FindingKind.TECHNOLOGY}
    print(f"\n--- Real fingerprints (commit {db.manifest.get('commit', '?')[:12]}) ---\n{text}")
    for name, f in sorted(techs.items(), key=lambda kv: -kv[1].confidence.score):
        print(
            f"  [{f.confidence.label.value:9} {f.confidence.score:3}] {name} "
            f"{f.attributes.get('version') or ''}  via {', '.join(f.attributes['matched_by']) or 'implied'}"
        )
    assert set(techs) >= CORE, f"core stack missed: {CORE - set(techs)}"
    assert leaked_secrets((tmp_path / "scan.db").read_bytes()) == []
