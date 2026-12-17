"""Local web UI, milestone 1: safety layer, layout and the status page."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from fake_ollama import ChatReply, FakeOllama
from rea.agent.settings import AgentSettings
from rea.ui import UIConfig, create_app
from rea.ui.security import SECURITY_HEADERS, hostname_of, is_local_host_header

BASE = "http://127.0.0.1:8770"
TOKEN = "test-token-abc123"


@pytest.fixture
def ollama():
    fake = FakeOllama().start()
    yield fake
    fake.stop()


@pytest.fixture
def client(rea_home: Path, ollama: FakeOllama):
    cfg = UIConfig(agent_settings=AgentSettings(host=ollama.url), browser_check=False, token=TOKEN)
    with TestClient(create_app(cfg), base_url=BASE) as c:
        yield c


def _post_live(client: TestClient, **headers: str):
    return client.post("/status/live", data={"csrf_token": TOKEN}, headers=headers)


# -- host check ---------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1:8770",
        "localhost:8770",
        "LOCALHOST:8770",
        "[::1]:8770",
    ],
)
def test_local_hosts_accepted(client: TestClient, host: str) -> None:
    assert client.get("/", headers={"host": host}).status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:8770",
        "127.0.0.1.evil.example:8770",
        "localhost.evil.example",
        "192.168.1.20:8770",
        "0.0.0.0:8770",
        "",
    ],
)
def test_other_hosts_refused(client: TestClient, host: str) -> None:
    """DNS rebinding: a hostile domain pointed at 127.0.0.1 still sends its own name."""
    r = client.get("/", headers={"host": host})
    assert r.status_code == 400
    assert "not allowed" in r.text


def test_host_parsing() -> None:
    assert hostname_of("[::1]:8770") == "::1"
    assert hostname_of("LocalHost:1") == "localhost"
    assert not is_local_host_header(None)
    assert not is_local_host_header("localhost@evil.example")


# -- origin and token checks on actions ---------------------------------------


def test_live_test_with_token_and_origin(client: TestClient, ollama: FakeOllama) -> None:
    ollama.replies.append(
        ChatReply(tool_calls=[{"function": {"name": "get_summary", "arguments": {}}}])
    )
    r = _post_live(client, origin=BASE)
    assert r.status_code == 200
    assert "tool call correct" in r.text


def test_referer_accepted_when_no_origin(client: TestClient, ollama: FakeOllama) -> None:
    ollama.replies.append(ChatReply("no tool"))
    assert _post_live(client, referer=BASE + "/status").status_code == 200


@pytest.mark.parametrize(
    "headers",
    [
        {},  # no origin, no referer
        {"origin": "http://evil.example"},
        {"origin": "null"},  # sandboxed frames and some redirects
        {"origin": "http://127.0.0.1:9999"},  # another local program
        {"origin": "https://127.0.0.1:8770"},  # wrong scheme
        {"referer": "http://evil.example/page"},
    ],
)
def test_cross_site_actions_refused(client: TestClient, headers: dict[str, str]) -> None:
    r = _post_live(client, **headers)
    assert r.status_code == 403
    assert "did not come from the rea UI" in r.text


def test_missing_or_wrong_token_refused(client: TestClient) -> None:
    r = client.post("/status/live", headers={"origin": BASE})
    assert r.status_code == 403
    assert "token" in r.text
    r = client.post("/status/live", data={"csrf_token": "guess"}, headers={"origin": BASE})
    assert r.status_code == 403


def test_token_header_accepted(client: TestClient, ollama: FakeOllama) -> None:
    ollama.replies.append(ChatReply("no tool"))
    r = client.post("/status/live", headers={"origin": BASE, "x-rea-token": TOKEN})
    assert r.status_code == 200


def test_get_cannot_run_the_live_test(client: TestClient) -> None:
    assert client.get("/status/live").status_code == 405


# -- security headers and pages -------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/status", "/static/rea.css", "/static/rea.js", "/nope"])
def test_security_headers_everywhere(client: TestClient, path: str) -> None:
    r = client.get(path)
    for name, value in SECURITY_HEADERS.items():
        assert r.headers.get(name) == value, name
    assert "'unsafe-inline'" not in r.headers["content-security-policy"]


def test_refusals_also_have_security_headers(client: TestClient) -> None:
    r = client.get("/", headers={"host": "evil.example"})
    assert r.headers["content-security-policy"] == SECURITY_HEADERS["content-security-policy"]


def test_no_api_docs_exposed(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_pages_load_nothing_from_outside(client: TestClient) -> None:
    for path in ("/", "/status", "/static/rea.css", "/static/rea.js"):
        text = client.get(path).text
        assert not re.search(r"(src|href)=[\"']?(https?:)?//", text), path
        assert "@import" not in text
    page = client.get("/").text
    assert "<script>" not in page  # only the external script file, no inline code
    assert 'style="' not in page


def test_home_page(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert "No scans yet." in r.text
    assert 'aria-current="page">Home' in r.text


def test_home_shows_latest_scan_escaped(client: TestClient, rea_home: Path) -> None:
    from rea import config
    from rea.core.models import Scan, Target, TargetKind
    from rea.storage import Store

    with Store(config.db_path()) as store:
        target = store.upsert_target(
            Target(kind=TargetKind.WEBSITE, locator="http://x.test/<script>alert(1)</script>")
        )
        store.create_scan(Scan(target_id=target.id))
    text = client.get("/").text
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text


def test_status_page(client: TestClient) -> None:
    r = client.get("/status")
    assert r.status_code == 200
    for name in ("Python", "Data folder", "Chromium", "Fingerprints", "Ollama", "Model"):
        assert f"<td>{name}</td>" in r.text
    assert "1 problem to fix" in r.text  # fingerprints are not installed in the test home
    assert "rea setup --no-browser" in r.text
    assert f'name="csrf_token" value="{TOKEN}"' in r.text


def test_status_values_are_escaped(rea_home: Path, ollama: FakeOllama) -> None:
    cfg = UIConfig(
        agent_settings=AgentSettings(host=ollama.url, model="<img src=x onerror=alert(1)>"),
        browser_check=False,
        token=TOKEN,
    )
    with TestClient(create_app(cfg), base_url=BASE) as c:
        text = c.get("/status").text
    assert "<img src=x" not in text
    assert "&lt;img src=x onerror=alert(1)&gt;" in text


def test_unknown_page_is_a_friendly_404(client: TestClient) -> None:
    r = client.get("/no/such/page")
    assert r.status_code == 404
    assert "There is no page at this address." in r.text


def test_each_app_gets_its_own_random_token(rea_home: Path) -> None:
    assert UIConfig().token != UIConfig().token
    assert len(UIConfig().token) >= 40


# -- the rea ui command ------------------------------------------------------------


def test_ui_command_binds_to_localhost_only(
    rea_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvicorn

    from rea.cli import app

    seen: dict = {}
    monkeypatch.setattr(uvicorn, "run", lambda app_, **kw: seen.update(kw))
    result = CliRunner().invoke(app, ["ui", "--no-open", "--port", "18770"])
    assert result.exit_code == 0, result.output
    assert seen["host"] == "127.0.0.1"
    assert seen["port"] == 18770
    assert seen["access_log"] is False
    assert "http://127.0.0.1:18770/" in result.output


def test_ui_command_has_no_host_option(rea_home: Path) -> None:
    from rea.cli import app

    result = CliRunner().invoke(app, ["ui", "--host", "0.0.0.0", "--no-open"])
    assert result.exit_code != 0


def test_ui_command_reports_a_busy_port(rea_home: Path) -> None:
    import socket

    from rea.cli import app

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        if port < 1024:
            pytest.skip("random port below 1024")
        result = CliRunner().invoke(app, ["ui", "--no-open", "--port", str(port)])
    assert result.exit_code == 1
    assert "already in use" in result.output
