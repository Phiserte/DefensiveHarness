"""Provider-neutral types for talking to a chat model with tools.

Every agent in the harness talks to a model through :class:`ModelProvider`.
The types here are deliberately independent of any vendor: a provider (e.g.
OpenRouter) converts them to and from its own wire format. Swapping providers
never changes agent code.

Message flow for one tool-using turn::

    [system, user]                          -> chat() -> ChatResult(tool_calls=[c1])
    [..., assistant(tool_calls=[c1]),
          tool(tool_call_id=c1.id, content)] -> chat() -> ChatResult(text="...")
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

Role = Literal["system", "user", "assistant", "tool"]

FinishReason = Literal["stop", "tool_calls", "length", "content_filter", "error", "unknown"]
_FINISH_REASONS = {"stop", "tool_calls", "length", "content_filter", "error"}


# --------------------------------------------------------------------------- #
# Tools
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ToolSpec:
    """A tool the model may ask to call. ``parameters`` is a JSON Schema object."""

    name: str
    description: str
    parameters: dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}}
    )

    def __post_init__(self) -> None:
        if not self.name or len(self.name) > 64:
            raise ValueError(f"tool name must be 1-64 chars, got {self.name!r}")
        if not isinstance(self.parameters, dict) or self.parameters.get("type") != "object":
            raise ValueError(f"tool {self.name!r}: parameters must be a JSON Schema object")


@dataclass
class ToolCall:
    """A tool call requested by the model.

    ``arguments_error`` is set when the model sent arguments that are not a
    valid JSON object. The call is still returned (not raised) so the agent
    runtime can tell the model and let it correct itself.
    """

    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    raw_arguments: str = ""
    arguments_error: str | None = None
    # Opaque provider data that must be sent back with this call, unchanged
    # (e.g. Gemini's thought_signature in ``extra_content``). Never interpreted.
    extra: dict[str, Any] | None = None


# --------------------------------------------------------------------------- #
# Messages and results
# --------------------------------------------------------------------------- #


@dataclass
class ChatMessage:
    """One message in a conversation.

    - ``assistant`` messages may carry ``tool_calls`` (and ``content=None``).
    - ``tool`` messages must carry ``tool_call_id`` and string ``content``.
    """

    role: Role
    content: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None

    def __post_init__(self) -> None:
        if self.role not in ("system", "user", "assistant", "tool"):
            raise ValueError(f"invalid role {self.role!r}")
        if self.role == "tool":
            if not self.tool_call_id:
                raise ValueError("tool message requires tool_call_id")
            if not isinstance(self.content, str):
                raise ValueError("tool message content must be a string")
        if self.role in ("system", "user") and not isinstance(self.content, str):
            raise ValueError(f"{self.role} message content must be a string")

    # convenience constructors
    @classmethod
    def system(cls, text: str) -> "ChatMessage":
        return cls(role="system", content=text)

    @classmethod
    def user(cls, text: str) -> "ChatMessage":
        return cls(role="user", content=text)

    @classmethod
    def tool_result(cls, call_id: str, content: str, name: str | None = None) -> "ChatMessage":
        return cls(role="tool", content=content, tool_call_id=call_id, name=name)


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost: float | None = None          # provider-reported cost, if any
    cached_tokens: int = 0             # prompt tokens served from the provider's prefix cache

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass
class ChatResult:
    """One model reply, normalized."""

    text: str | None
    tool_calls: list[ToolCall]
    finish_reason: FinishReason
    model: str                         # the model that actually answered
    usage: Usage = field(default_factory=Usage)
    attempts: int = 1                  # HTTP attempts it took (retries included)
    waited_s: float = 0.0              # time spent sleeping between retries (backoff / retry-after)
    raw_finish_reason: str | None = None
    reasoning: str | None = None       # model's reasoning/thinking text, if the provider returns it
    response_id: str | None = None     # provider's id for this generation (for lookups/billing)

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)

    def as_assistant_message(self) -> ChatMessage:
        """The message to append to the conversation before sending tool results."""
        return ChatMessage(role="assistant", content=self.text, tool_calls=list(self.tool_calls))


def normalize_finish_reason(value: Any) -> FinishReason:
    v = str(value or "").strip().lower()
    return v if v in _FINISH_REASONS else "unknown"  # type: ignore[return-value]


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class ProviderError(Exception):
    """Base class for model-provider failures.

    ``retryable`` tells the caller whether trying again later could succeed.
    """

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        error_type: str | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.error_type = error_type
        self.retryable = retryable


class ConfigError(ProviderError):
    """Missing key, unknown profile, placeholder model id, or bad config."""


class AuthError(ProviderError):
    """API key missing, invalid or disabled (401/403 authentication)."""


class RateLimited(ProviderError):
    """Rate limit hit and retries exhausted (429)."""


class ModelUnavailable(ProviderError):
    """Model removed, down, or no provider can serve the request (404/502/503)."""


# --------------------------------------------------------------------------- #
# Provider contract
# --------------------------------------------------------------------------- #


@runtime_checkable
class ModelProvider(Protocol):
    """What every model backend implements. Agents depend only on this."""

    @property
    def name(self) -> str: ...

    async def chat(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        tool_choice: str = "auto",
        **overrides: Any,
    ) -> ChatResult: ...

    async def aclose(self) -> None: ...
