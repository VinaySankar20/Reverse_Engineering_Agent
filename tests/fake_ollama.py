"""A tiny stand-in for the Ollama HTTP API, so the real OllamaClient can be tested offline.

It serves /api/version, /api/tags, /api/show and a streaming /api/chat. Each chat
request takes the next scripted reply; every request body is recorded.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass
class ChatReply:
    content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    thinking: str = ""
    error: str | None = None  # sent as an error chunk mid-stream
    delay: float = 0.0  # seconds to wait before answering


@dataclass
class FakeOllama:
    models: dict[str, list[str]] = field(
        default_factory=lambda: {
            "qwen3.5:4b": ["completion", "tools", "thinking"],
            "qwen2.5:7b": ["completion", "tools"],
        }
    )
    replies: list[ChatReply] = field(default_factory=list)
    requests: list[dict[str, Any]] = field(default_factory=list)
    server: ThreadingHTTPServer | None = None

    @property
    def url(self) -> str:
        assert self.server
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def chat_bodies(self) -> list[dict[str, Any]]:
        return [r["body"] for r in self.requests if r["path"] == "/api/chat"]

    def start(self) -> FakeOllama:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:
                pass

            def _send_json(self, status: int, obj: Any) -> None:
                raw = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                fake.requests.append({"path": self.path, "body": None})
                if self.path == "/api/version":
                    return self._send_json(200, {"version": "0.0.0-fake"})
                if self.path == "/api/tags":
                    return self._send_json(
                        200,
                        {
                            "models": [
                                {"name": n, "model": n, "size": 3_000_000_000} for n in fake.models
                            ]
                        },
                    )
                return self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                fake.requests.append({"path": self.path, "body": body})
                if self.path == "/api/show":
                    caps = fake.models.get(body.get("model"))
                    if caps is None:
                        return self._send_json(
                            404, {"error": f"model '{body.get('model')}' not found"}
                        )
                    return self._send_json(
                        200, {"capabilities": caps, "model_info": {"x.context_length": 32768}}
                    )
                if self.path == "/api/chat":
                    if body.get("model") not in fake.models:
                        return self._send_json(
                            404, {"error": f"model '{body.get('model')}' not found"}
                        )
                    reply = fake.replies.pop(0) if fake.replies else ChatReply("ok")
                    time.sleep(reply.delay)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.end_headers()  # streamed: no length, connection closes at the end
                    self.close_connection = True

                    def chunk(obj: dict[str, Any]) -> None:
                        self.wfile.write(json.dumps(obj).encode() + b"\n")
                        self.wfile.flush()

                    if reply.error:
                        chunk({"error": reply.error})
                        return
                    if reply.thinking:
                        chunk(
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "thinking": reply.thinking,
                                },
                                "done": False,
                            }
                        )
                    for word in reply.content.split(" ") if reply.content else []:
                        chunk(
                            {"message": {"role": "assistant", "content": word + " "}, "done": False}
                        )
                    if reply.tool_calls:
                        chunk(
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "tool_calls": reply.tool_calls,
                                },
                                "done": False,
                            }
                        )
                    chunk(
                        {
                            "message": {"role": "assistant", "content": ""},
                            "done": True,
                            "done_reason": "stop",
                            "prompt_eval_count": 42,
                            "eval_count": max(1, len(reply.content.split())),
                        }
                    )
                    return None
                return self._send_json(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
