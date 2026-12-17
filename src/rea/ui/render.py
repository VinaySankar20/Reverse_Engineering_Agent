"""Page rendering for the UI: one autoescaped Jinja2 environment, shared by all pages."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader

from rea import __version__
from rea.ui.security import TOKEN_FIELD

HERE = Path(__file__).parent


def _when(value: Any) -> str:
    """'2026-12-17T20:04:11.123+00:00' -> '2026-12-17 20:04'."""
    return str(value or "")[:16].replace("T", " ")


def _pretty(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)


def make_templates() -> Jinja2Templates:
    env = Environment(
        loader=FileSystemLoader(HERE / "templates"),
        autoescape=True,  # every value is escaped unless a template says otherwise
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals["version"] = __version__
    env.globals["token_field"] = TOKEN_FIELD
    env.filters["when"] = _when
    env.filters["pretty"] = _pretty
    return Jinja2Templates(env=env)


def render(request: Request, name: str, status: int = 200, **ctx: Any) -> HTMLResponse:
    templates: Jinja2Templates = request.app.state.templates
    ctx.setdefault("page", name.split(".")[0])
    ctx["token"] = request.app.state.token
    return templates.TemplateResponse(request, name, ctx, status_code=status)
