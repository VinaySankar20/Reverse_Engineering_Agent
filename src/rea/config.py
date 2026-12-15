"""Where rea keeps its data. Override the location with the REA_HOME environment variable."""

from __future__ import annotations

import os
from pathlib import Path


def data_dir() -> Path:
    root = os.environ.get("REA_HOME")
    path = Path(root).expanduser() if root else Path.home() / ".rea"
    path.mkdir(parents=True, exist_ok=True)
    return path


def db_path() -> Path:
    return data_dir() / "rea.db"


def logs_dir() -> Path:
    path = data_dir() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def scans_dir() -> Path:
    path = data_dir() / "scans"
    path.mkdir(parents=True, exist_ok=True)
    return path
