"""LLMClient for Ollama, over plain HTTP (standard library only).

Privacy: scan data is sent only to an Ollama server on this computer, unless
the settings explicitly allow a remote one (allow_remote). The request and
reply contents are never logged; only sizes and timings are.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any

from rea.agent.llm import (
    ChatMessage,
    LLMClient,
    LLMError,
    LLMResponse,
    LLMUnavailableError,
    ModelInfo,
    ModelNotFoundError,
    TokenCallback,
    ToolCall,
    ToolSpec,
)
from rea.agent.settings import AgentSettings, is_local_host
from rea.core.logs import get_logger

log = get_logger("agent.ollama")


class OllamaClient(LLMClient):
    def __init__(self, settings: AgentSettings | None = None) -> None:
        self.settings = settings or AgentSettings.from_env()
        self.model = self.settings.model
        self.base = self.settings.host.rstrip("/")
        if not is_local_host(self.base) and not self.settings.allow_remote:
            raise LLMError(
                f"Refusing to send scan data to {self.base}: it is not on this computer. "
                "Use a local Ollama, or allow a remote one explicitly."
            )
        self._info: ModelInfo | None = None

    # -- HTTP --------------------------------------------------------------

    def _request(self, path: str, body: dict[str, Any] | None = None, timeout: float = 15):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST" if data is not None else "GET",
        )
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            if exc.code == 404 and "not found" in detail.lower():
                raise ModelNotFoundError(
                    f"Model {self.model!r} is not installed. Run: ollama pull {self.model}"
                ) from None
            raise LLMError(f"Ollama answered HTTP {exc.code}: {detail}") from None
        except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError):
                raise LLMUnavailableError(
                    f"Ollama did not answer within {timeout:.0f}s. It may still be loading "
                    "the model, or the request is too large; try again or use a smaller model."
                ) from None
            raise LLMUnavailableError(
                f"Cannot reach Ollama at {self.base} ({reason}). Is Ollama running?"
            ) from None

    def _json(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._request(path, body) as resp:
            return json.loads(resp.read())

    # -- model info --------------------------------------------------------

    def version(self) -> str:
        return str(self._json("/api/version").get("version", "unknown"))

    def model_info(self) -> ModelInfo:
        if self._info is not None:
            return self._info
        tags = self._json("/api/tags").get("models", [])
        names = {t.get("name"): t for t in tags} | {t.get("model"): t for t in tags}
        wanted = self.model if ":" in self.model else f"{self.model}:latest"
        tag = names.get(self.model) or names.get(wanted)
        if tag is None:
            return ModelInfo(self.model, installed=False)
        show = self._json("/api/show", {"model": self.model})
        ctx = next(
            (v for k, v in (show.get("model_info") or {}).items() if k.endswith("context_length")),
            None,
        )
        self._info = ModelInfo(
            self.model,
            installed=True,
            capabilities=list(show.get("capabilities") or []),
            context_length=int(ctx) if ctx else None,
            size_bytes=tag.get("size"),
        )
        return self._info

    # -- chat --------------------------------------------------------------

    @staticmethod
    def _message_json(m: ChatMessage) -> dict[str, Any]:
        out: dict[str, Any] = {"role": m.role, "content": m.content}
        if m.tool_calls:
            out["tool_calls"] = [
                {"function": {"name": c.name, "arguments": c.arguments}} for c in m.tool_calls
            ]
        if m.role == "tool" and m.tool_name:
            out["tool_name"] = m.tool_name
        return out

    def chat(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        on_token: TokenCallback | None = None,
    ) -> LLMResponse:
        s = self.settings
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [self._message_json(m) for m in messages],
            "stream": True,
            "options": {"num_ctx": s.num_ctx, "temperature": s.temperature},
        }
        if tools:
            body["tools"] = [t.as_json() for t in tools]
        info = self.model_info()
        if not info.installed:
            raise ModelNotFoundError(
                f"Model {self.model!r} is not installed. Run: ollama pull {self.model}"
            )
        if info.supports_thinking:
            body["think"] = s.think  # only sent to models that understand it

        started = time.time()
        content: list[str] = []
        thinking: list[str] = []
        calls: list[ToolCall] = []
        try:
            final = self._stream(body, content, thinking, calls, on_token)
        except TimeoutError:  # the reply stopped part-way (socket.timeout is TimeoutError)
            raise LLMUnavailableError(
                f"The model did not answer within {s.timeout:.0f}s. Try a smaller model or "
                "a shorter question."
            ) from None
        seconds = time.time() - started
        response = LLMResponse(
            message=ChatMessage(
                role="assistant",
                content="".join(content),
                tool_calls=calls,
                thinking="".join(thinking) or None,
            ),
            model=self.model,
            prompt_tokens=int(final.get("prompt_eval_count") or 0),
            output_tokens=int(final.get("eval_count") or 0),
            seconds=seconds,
            stop_reason=final.get("done_reason"),
        )
        log.info(
            "model %s: %d prompt tokens, %d output tokens, %d tool call(s), %.1fs",
            self.model,
            response.prompt_tokens,
            response.output_tokens,
            len(calls),
            seconds,
        )
        return response

    def _stream(
        self,
        body: dict[str, Any],
        content: list[str],
        thinking: list[str],
        calls: list[ToolCall],
        on_token: TokenCallback | None,
    ) -> dict[str, Any]:
        """Read the streamed reply; fill content/thinking/calls; return the final chunk."""
        with self._request("/api/chat", body, timeout=self.settings.timeout) as resp:
            for line in resp:
                if not line.strip():
                    continue
                chunk = json.loads(line)
                if chunk.get("error"):
                    raise LLMError(f"Ollama error: {chunk['error']}")
                msg = chunk.get("message") or {}
                if msg.get("thinking"):
                    thinking.append(msg["thinking"])
                if msg.get("content"):
                    content.append(msg["content"])
                    if on_token:
                        on_token(msg["content"])
                for raw in msg.get("tool_calls") or []:
                    fn = raw.get("function") or {}
                    args = fn.get("arguments") or {}
                    if isinstance(args, str):  # some models return a JSON string
                        try:
                            args = json.loads(args)
                        except ValueError:
                            args = {"_raw": args}
                    calls.append(ToolCall(str(fn.get("name", "")), args, raw.get("id")))
                if chunk.get("done"):
                    return chunk
        return {}
