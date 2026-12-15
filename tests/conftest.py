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
