"""The interface between the agent and a language model.

The agent only ever talks to an LLMClient. OllamaClient implements it for a
model running on this computer; FakeLLM implements it for tests. Another
backend can be added later by implementing the same two methods.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

Role = Literal["system", "user", "assistant", "tool"]


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    id: str | None = None


@dataclass
class ChatMessage:
    role: Role
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_name: str | None = None  # for role "tool": which tool produced this result
    thinking: str | None = None  # the model's reasoning, if it produced any (never stored)


@dataclass(frozen=True)
class ToolSpec:
    """A tool the model may call. `parameters` is a JSON Schema object."""

    name: str
    description: str
    parameters: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})

    def as_json(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


@dataclass
class LLMResponse:
    message: ChatMessage
    model: str
    prompt_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0
    stop_reason: str | None = None

    @property
    def tokens_per_second(self) -> float:
        return self.output_tokens / self.seconds if self.seconds else 0.0


@dataclass
class ModelInfo:
    name: str
    installed: bool
    capabilities: list[str] = field(default_factory=list)
    context_length: int | None = None
    size_bytes: int | None = None

    @property
    def supports_tools(self) -> bool:
        return "tools" in self.capabilities

    @property
    def supports_thinking(self) -> bool:
        return "thinking" in self.capabilities


class LLMError(RuntimeError):
    """A problem talking to the model, with a message a person can act on."""


class LLMUnavailableError(LLMError):
    pass


class ModelNotFoundError(LLMError):
    pass


TokenCallback = Callable[[str], None]


class LLMClient(ABC):
    model: str

    @abstractmethod
    def chat(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        on_token: TokenCallback | None = None,
    ) -> LLMResponse:
        """Send the conversation; return the model's next message.

        on_token, if given, receives answer text as it is produced (for live display).
        """

    @abstractmethod
    def model_info(self) -> ModelInfo:
        """Whether the model is installed, and what it can do."""
