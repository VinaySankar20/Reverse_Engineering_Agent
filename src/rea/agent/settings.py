"""Agent settings: which model, where Ollama runs, context size, thinking.

Defaults can be changed with environment variables (REA_MODEL, REA_OLLAMA_HOST,
REA_NUM_CTX, REA_THINK) or command-line options.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

DEFAULT_MODEL = "qwen3.5:4b"
DEFAULT_HOST = "http://127.0.0.1:11434"
DEFAULT_NUM_CTX = 8192


def _flag(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def is_local_host(url: str) -> bool:
    """True only for addresses on this computer (loopback)."""
    host = (urlsplit(url).hostname or "").strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class AgentSettings:
    model: str = DEFAULT_MODEL
    host: str = DEFAULT_HOST
    num_ctx: int = DEFAULT_NUM_CTX
    think: bool = False  # off by default: much faster, see docs; can be turned on
    temperature: float = 0.2
    timeout: float = 300.0  # seconds for one model reply
    allow_remote: bool = False  # sending scan data off this computer needs explicit consent

    @classmethod
    def from_env(cls, **overrides: object) -> AgentSettings:
        base = cls(
            model=os.environ.get("REA_MODEL", DEFAULT_MODEL),
            host=os.environ.get("REA_OLLAMA_HOST", DEFAULT_HOST),
            num_ctx=int(os.environ.get("REA_NUM_CTX", DEFAULT_NUM_CTX)),
            think=_flag(os.environ.get("REA_THINK"), False),
        )
        return replace(base, **{k: v for k, v in overrides.items() if v is not None})
