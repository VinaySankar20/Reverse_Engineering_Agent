from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from rea.core.models import Target, TargetKind
from rea.storage import Store


@pytest.fixture
def rea_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "rea-home"
    monkeypatch.setenv("REA_HOME", str(home))
    return home


@pytest.fixture
def store(tmp_path: Path):
    s = Store(tmp_path / "test.db")
    yield s
    s.close()


@pytest.fixture
def website() -> Target:
    return Target(kind=TargetKind.WEBSITE, locator="http://127.0.0.1:8765/")


@pytest.fixture(scope="session")
def demo_scans(tmp_path_factory: pytest.TempPathFactory):
    """The demo site scanned once per test session (fixture fingerprints):
    'main' = 5 pages from /, 'hostile' = the page with injection text."""
    from dataclasses import dataclass

    from demo_site import start_demo_site
    from rea.core.logs import setup_logging
    from rea.core.pipeline import run_pipeline
    from rea.fingerprints import load_dir
    from rea.web.pipeline import website_analysers

    @dataclass
    class DemoScans:
        db: Path
        main: str
        hostile: str

    db = tmp_path_factory.mktemp("demo-scans") / "rea.db"
    site = start_demo_site()
    fp = load_dir(Path(__file__).parent / "fixtures" / "fingerprints")
    try:
        with Store(db) as store:
            ids = {}
            for name, path, pages in [("main", "/", 5), ("hostile", "/blog/post-2", 1)]:
                scan = run_pipeline(
                    store,
                    Target(kind=TargetKind.WEBSITE, locator=site.url(path)),
                    website_analysers(fp),
                    {"delay": 0.2, "max_pages": pages},
                )
                ids[name] = scan.id
    finally:
        setup_logging(None)
        site.stop()
    return DemoScans(db, ids["main"], ids["hostile"])
