"""A scripted stand-in for a language model, for fast and repeatable tests.

    llm = FakeLLM([
        ToolCall("get_summary"),                   # first reply: call a tool
        "jQuery 3.6.0 is used [ev_123].",          # second reply: answer
    ])

Each reply can be a string (answer text), a ToolCall or list of ToolCalls, a
ChatMessage, or a function that receives the conversation so far and returns
one of those. Every request is recorded in `calls` so tests can inspect what
the model was shown.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from rea.agent.llm import (
    ChatMessage,
    LLMClient,
    LLMResponse,
    ModelInfo,
    TokenCallback,
    ToolCall,
    ToolSpec,
)

type Reply = str | ToolCall | list[ToolCall] | ChatMessage
type Script = Reply | Callable[[list[ChatMessage], list[ToolSpec]], Reply]


@dataclass
class FakeCall:
    messages: list[ChatMessage]
    tools: list[ToolSpec]


@dataclass
class FakeLLM(LLMClient):
    script: list[Script]
    model: str = "fake-model"
    capabilities: list[str] = field(default_factory=lambda: ["completion", "tools"])
    calls: list[FakeCall] = field(default_factory=list)

    def model_info(self) -> ModelInfo:
        return ModelInfo(
            self.model, installed=True, capabilities=self.capabilities, context_length=8192
        )

    def chat(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        on_token: TokenCallback | None = None,
    ) -> LLMResponse:
        self.calls.append(FakeCall(list(messages), list(tools or [])))
        if not self.script:
            raise AssertionError("FakeLLM ran out of scripted replies")
        step = self.script.pop(0)
        if callable(step) and not isinstance(step, ToolCall):
            step = step(messages, list(tools or []))
        if isinstance(step, ChatMessage):
            message = step
        elif isinstance(step, ToolCall):
            message = ChatMessage("assistant", tool_calls=[step])
        elif isinstance(step, list):
            message = ChatMessage("assistant", tool_calls=list(step))
        else:
            message = ChatMessage("assistant", content=str(step))
        if on_token and message.content:
            for word in message.content.split(" "):
                on_token(word + " ")
        return LLMResponse(
            message=message,
            model=self.model,
            output_tokens=len(message.content.split()),
            seconds=0.001,
        )
