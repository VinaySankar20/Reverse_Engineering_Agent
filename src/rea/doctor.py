"""`rea doctor`: check that everything rea needs is in place, with plain fixes."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from rea import config
from rea.agent.llm import ChatMessage, LLMClient, LLMError, ToolSpec
from rea.agent.settings import AgentSettings, is_local_host

Status = Literal["ok", "warn", "fail", "skip"]


@dataclass
class Check:
    name: str
    status: Status
    detail: str
    fix: str | None = None


def _python() -> Check:
    v = sys.version_info
    ok = v >= (3, 12)
    return Check(
        "Python",
        "ok" if ok else "fail",
        f"{v.major}.{v.minor}.{v.micro}",
        None if ok else "Install Python 3.12 or newer.",
    )


def _data() -> Check:
    from rea.storage import Store

    with Store(config.db_path()) as store:
        n = len(store.list_scans())
        convs = len(store.list_conversations())
    return Check("Data folder", "ok", f"{config.data_dir()} ({n} scans, {convs} chats)")


def _chromium() -> Check:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            path = Path(pw.chromium.executable_path)
    except Exception as exc:  # any Playwright problem is reported, not raised
        return Check("Chromium", "fail", f"Playwright problem: {exc}", "Run: rea setup")
    if path.exists():
        return Check("Chromium", "ok", "installed")
    return Check("Chromium", "fail", "not installed", "Run: rea setup --no-fingerprints")


def _fingerprints() -> Check:
    from rea.fingerprints import installed_manifest

    m = installed_manifest()
    if not m:
        return Check("Fingerprints", "fail", "not installed", "Run: rea setup --no-browser")
    return Check(
        "Fingerprints",
        "ok",
        f"{m.get('technologies')} technologies, commit {str(m.get('commit'))[:12]} "
        f"({m.get('commit_date', '?')[:10]}), licence {m.get('licence')}",
    )


def _ollama(
    settings: AgentSettings, make_client: Callable[[AgentSettings], LLMClient], live: bool
) -> list[Check]:
    checks: list[Check] = []
    if not is_local_host(settings.host) and not settings.allow_remote:
        return [
            Check(
                "Ollama",
                "fail",
                f"{settings.host} is not on this computer",
                "Use a local Ollama (default http://127.0.0.1:11434).",
            )
        ]
    try:
        client = make_client(settings)
        version = getattr(client, "version", lambda: "unknown")()
        checks.append(Check("Ollama", "ok", f"version {version} at {settings.host}"))
        info = client.model_info()
    except LLMError as exc:
        checks.append(
            Check("Ollama", "fail", str(exc), "Start Ollama (the Ollama app, or: ollama serve).")
        )
        return checks

    if not info.installed:
        checks.append(
            Check(
                "Model",
                "fail",
                f"{settings.model} is not installed",
                f"Run: ollama pull {settings.model}",
            )
        )
        return checks
    size = f", {info.size_bytes / 1e9:.1f} GB" if info.size_bytes else ""
    checks.append(Check("Model", "ok", f"{settings.model}{size}"))
    checks.append(
        Check("Tool calling", "ok", "supported")
        if info.supports_tools
        else Check(
            "Tool calling",
            "fail",
            f"{settings.model} cannot call tools",
            "Choose a model with tool support, e.g. qwen3.5:4b or qwen2.5:7b.",
        )
    )
    thinking = (
        "supported, " + ("on" if settings.think else "off (faster)")
        if info.supports_thinking
        else "not supported by this model"
    )
    checks.append(Check("Thinking", "ok", thinking))
    if info.context_length and info.context_length < settings.num_ctx:
        checks.append(
            Check(
                "Context",
                "warn",
                f"model allows {info.context_length} tokens, rea asks for {settings.num_ctx}",
                "Lower REA_NUM_CTX.",
            )
        )
    else:
        checks.append(Check("Context", "ok", f"{settings.num_ctx} tokens per request"))

    if live:
        tool = ToolSpec("get_summary", "Get the summary of the current scan.")
        try:
            reply = client.chat(
                [ChatMessage("user", "Give me an overview of the scan.")], tools=[tool]
            )
            called = [c.name for c in reply.message.tool_calls]
            ok = called == ["get_summary"]
            outcome = "correct" if ok else f"unexpected: {called or reply.message.content[:60]!r}"
            checks.append(
                Check(
                    "Live test",
                    "ok" if ok else "warn",
                    f"tool call {outcome} in {reply.seconds:.1f}s "
                    f"({reply.output_tokens} tokens; the first call also loads the model)",
                    None if ok else "The model may answer less reliably; try another model.",
                )
            )
        except LLMError as exc:
            checks.append(Check("Live test", "fail", str(exc)))
    else:
        checks.append(Check("Live test", "skip", "not run (add --live to try one model call)"))
    return checks


def run_checks(
    settings: AgentSettings,
    make_client: Callable[[AgentSettings], LLMClient] | None = None,
    live: bool = False,
    browser: bool = True,
) -> list[Check]:
    if make_client is None:
        from rea.agent.ollama import OllamaClient

        make_client = OllamaClient
    checks = [_python(), _data()]
    checks.append(_chromium() if browser else Check("Chromium", "skip", "not checked"))
    checks.append(_fingerprints())
    checks.extend(_ollama(settings, make_client, live))
    return checks
