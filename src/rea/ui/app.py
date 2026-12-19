"""The FastAPI app behind `rea ui`.

Pages are rendered on the server with Jinja2 (autoescaped). The UI only shows
data rea has already stored, which is masked before it is written, and it
never loads anything from the internet: all CSS and JavaScript ship with rea.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from rea import config
from rea.agent.llm import LLMClient
from rea.agent.settings import AgentSettings
from rea.storage import Store
from rea.ui import scans
from rea.ui.backup_runner import BackupBusyError, BackupRunner
from rea.ui.render import HERE, make_templates, render
from rea.ui.runner import ScanBusyError, ScanInputError, ScanRunner
from rea.ui.security import LocalOnlyMiddleware, new_token, read_form, require_token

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
    runner: ScanRunner | None = None  # tests pass a fake runner
    backup_runner: BackupRunner | None = None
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
    app.state.runner = cfg.runner or ScanRunner()
    app.state.backup_runner = cfg.backup_runner or BackupRunner()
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
            job=request.app.state.runner.status(),
            backup_job=request.app.state.backup_runner.status(),
            backup_ready=(config.data_dir() / "backup" / ".git").exists(),
        )

    @app.post("/backup", dependencies=[Depends(require_token)])
    async def start_backup(request: Request) -> RedirectResponse:
        form = await read_form(request)
        allow_unverified = form.get("allow_unverified") in ("on", "true", "1", "yes")
        try:
            request.app.state.backup_runner.start(allow_unverified=allow_unverified)
        except BackupBusyError as exc:
            return render(request, "home_error.html.j2", status=409, page="home", detail=str(exc))
        return RedirectResponse("/", status_code=303)

    @app.get("/backup/status")
    def backup_status(request: Request) -> JSONResponse:
        return JSONResponse({"job": request.app.state.backup_runner.status()})

    @app.post("/scan", dependencies=[Depends(require_token)])
    async def start_scan(request: Request) -> RedirectResponse:
        form = await read_form(request)
        url = form.get("url", "")
        mode = form.get("mode", "passive")
        runner: ScanRunner = request.app.state.runner
        try:
            runner.start(url, mode)
        except ScanInputError as exc:
            return render(request, "home_error.html.j2", status=400, page="home", detail=str(exc))
        except ScanBusyError as exc:
            return render(request, "home_error.html.j2", status=409, page="home", detail=str(exc))
        return RedirectResponse("/", status_code=303)

    @app.get("/scan/status")
    def scan_status(request: Request) -> JSONResponse:
        return JSONResponse({"job": request.app.state.runner.status()})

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
