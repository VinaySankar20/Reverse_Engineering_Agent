"""The FastAPI app behind `rea ui`.

Pages are rendered on the server with Jinja2 (autoescaped). The UI only shows
data rea has already stored, which is masked before it is written, and it
never loads anything from the internet: all CSS and JavaScript ship with rea.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from rea import config
from rea.agent.llm import LLMClient
from rea.agent.settings import AgentSettings
from rea.storage import Store
from rea.ui import scans
from rea.ui.render import HERE, make_templates, render
from rea.ui.security import LocalOnlyMiddleware, new_token, require_token

DEFAULT_PORT = 8770
GENERIC = {
    404: "There is no page at this address.",
    405: "That action is not allowed.",
}


@dataclass
class UIConfig:
    port: int = DEFAULT_PORT
    agent_settings: AgentSettings | None = None  # None: from REA_* environment variables
    browser_check: bool = True  # the status page checks Chromium (tests turn this off)
    make_client: Callable[[AgentSettings], LLMClient] | None = None  # tests pass a fake
    token: str = field(default_factory=new_token)

    def settings(self) -> AgentSettings:
        return self.agent_settings or AgentSettings.from_env()


def create_app(cfg: UIConfig | None = None) -> FastAPI:
    cfg = cfg or UIConfig()
    app = FastAPI(
        title="rea",
        docs_url=None,  # no interactive API pages: nothing extra to expose
        redoc_url=None,
        openapi_url=None,
    )
    app.state.cfg = cfg
    app.state.token = cfg.token
    app.state.templates = make_templates()
    app.add_middleware(LocalOnlyMiddleware)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    app.include_router(scans.router)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> HTMLResponse:
        # Our own messages are shown; the framework's defaults ("Not Found") are replaced.
        own = isinstance(exc.detail, str) and exc.detail not in ("Not Found", "Method Not Allowed")
        detail = exc.detail if own else GENERIC.get(exc.status_code)
        return render(
            request, "error.html.j2", status=exc.status_code, code=exc.status_code, detail=detail
        )

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request) -> HTMLResponse:
        with Store(config.db_path()) as store:
            all_scans = store.list_scans()
            chats = store.list_conversations()
        return render(
            request,
            "home.html.j2",
            scan_count=len(all_scans),
            chat_count=len(chats),
            recent=all_scans[:5],
            data_dir=str(config.data_dir()),
        )

    def _status(request: Request, live: bool) -> HTMLResponse:
        from rea.doctor import run_checks

        settings = cfg.settings()
        checks = run_checks(
            settings, make_client=cfg.make_client, live=live, browser=cfg.browser_check
        )
        failed = sum(c.status == "fail" for c in checks)
        return render(
            request,
            "status.html.j2",
            checks=checks,
            failed=failed,
            settings=settings,
            live=live,
        )

    @app.get("/status", response_class=HTMLResponse)
    def status(request: Request) -> HTMLResponse:
        return _status(request, live=False)

    @app.post("/status/live", response_class=HTMLResponse, dependencies=[Depends(require_token)])
    def status_live(request: Request) -> HTMLResponse:
        return _status(request, live=True)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> None:
        raise HTTPException(status_code=404)

    return app
