"""Local web UI for rea (`rea ui`). Runs on 127.0.0.1 only."""

from rea.ui.app import UIConfig, create_app

__all__ = ["UIConfig", "create_app"]
