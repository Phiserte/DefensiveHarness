"""OpenRouter backend for :class:`~harness.models.provider.ModelProvider`.

Talks to ``POST {base_url}/chat/completions`` (OpenAI-compatible) with tool
calling. Behaviour, per OpenRouter's API docs:

- **Fallbacks.** The primary model plus the profile's fallbacks are sent as
  ``models`` (OpenRouter's native fallback list). The response ``model`` field
  says which one answered.
- **Free-only guard.** If ``require_free`` is set (default), every model id
  must end in ``:free``. A fallback to a paid model is billed at the paid
  price, so this is refused up front.
- **Errors.** Status codes are mapped to typed errors. An error can also arrive
  inside an HTTP 200 body (top-level ``error`` or ``choices[0].error``); that
  is checked on every response.
- **Retries.** Retryable failures (429, 408, 502, 503, 524, 529, transport
  errors, retryable in-body errors) are retried with backoff, honouring
  ``Retry-After`` / ``X-RateLimit-Reset`` but never waiting longer than
  ``max_wait_s``. 400/401/402/403/404/413/422 are not retried.
- **Secrets.** The API key is read from the environment when a request is
  made, sent only in the Authorization header, and never logged or included
  in errors or ``repr``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from harness.models.provider import (
    AuthError,
    ChatMessage,
    ChatResult,
    ConfigError,
    ModelUnavailable,
    ProviderError,
    RateLimited,
    ToolCall,
    ToolSpec,
    Usage,
    normalize_finish_reason,
)

log = logging.getLogger(__name__)

_RETRY_STATUSES = {408, 429, 502, 503, 524, 529}
_RETRY_ERROR_TYPES = {
    "rate_limit_exceeded",
    "provider_unavailable",
    "provider_overloaded",
    "timeout",
}
_MAX_ERROR_TEXT = 1500       # long enough to keep a quota error's metric name and retry-after


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class OpenRouterSettings:
    """Provider-level settings (shared by all profiles)."""

    base_url: str = "https://openrouter.ai/api/v1"
    api_key_env: str = "OPENROUTER_API_KEY"
    app_title: str = "security-harness"
    referer: str = ""
    timeout_s: float = 60.0
    max_retries: int = 3
    max_wait_s: float = 30.0
    require_free: bool = True
    # Which OpenAI-compatible API this is. "gemini" = Google's endpoint
    # (generativelanguage.googleapis.com/v1beta/openai): no ":free" ids and no
    # fallback lists; free vs paid is decided by billing on the Google project.
    provider: str = "openrouter"

    def __post_init__(self) -> None:
        if self.provider not in ("openrouter", "gemini"):
            raise ConfigError(f"provider must be openrouter or gemini, got {self.provider!r}")
        if self.provider != "openrouter" and self.require_free:
            raise ConfigError(
                "require_free only works with OpenRouter ':free' ids; for gemini set "
                "require_free: false (free vs paid depends on billing on your Google project)")
        if not self.base_url.startswith("https://"):
            raise ConfigError(f"base_url must be https, got {self.base_url!r}")
        if not self.api_key_env:
            raise ConfigError("api_key_env must name an environment variable")
        if self.max_retries < 0 or self.max_wait_s < 0 or self.timeout_s <= 0:
            raise ConfigError("timeout_s must be > 0; max_retries and max_wait_s >= 0")


@dataclass(frozen=True)
class ModelProfile:
    """A named model choice, e.g. ``reasoning-free``."""

    name: str
    model: str
    fallbacks: tuple[str, ...] = field(default_factory=tuple)
    temperature: float = 0.1
    max_output_tokens: int = 1500
    # Optional OpenAI-style reasoning control ("none", "low", ...). Sent only when set,
    # e.g. "none" turns off Qwen3 thinking on Ollama. Default: provider's own behaviour.
    reasoning_effort: str | None = None

    @property
    def all_models(self) -> list[str]:
        return [self.model, *self.fallbacks]

    def validate(self, require_free: bool) -> None:
        for m in self.all_models:
            if not m or "<" in m or "REPLACE" in m.upper():
                raise ConfigError(
                    f"profile {self.name!r}: model id {m!r} is a placeholder. "
                    "Pick a tool-capable model at "
                    "https://openrouter.ai/models?supported_parameters=tools"
                )
            if require_free and not m.endswith(":free"):
                raise ConfigError(
                    f"profile {self.name!r}: {m!r} is not a ':free' model and "
                    "require_free is on (a paid fallback is billed at the paid price)"
                )
        if not 0.0 <= self.temperature <= 2.0:
            raise ConfigError(f"profile {self.name!r}: temperature must be 0-2")
        if self.max_output_tokens < 16:
            raise ConfigError(f"profile {self.name!r}: max_output_tokens must be >= 16")


# --------------------------------------------------------------------------- #
# Provider
# --------------------------------------------------------------------------- #


class OpenRouterProvider:
    """OpenRouter chat + tool calling. One instance per model profile."""

    def __init__(
        self,
        profile: ModelProfile,
        settings: OpenRouterSettings | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings or OpenRouterSettings()
        profile.validate(self._settings.require_free)
        if self._settings.provider != "openrouter" and profile.fallbacks:
            raise ConfigError(f"profile {profile.name!r}: fallbacks are an OpenRouter feature; "
                              f"remove them for provider {self._settings.provider!r}")
        self._profile = profile
        self._client = client
        self._owns_client = client is None

    def __repr__(self) -> str:  # never include the key
        return f"OpenRouterProvider(profile={self._profile.name!r}, model={self._profile.model!r})"

    @property
    def name(self) -> str:
        return f"{self._settings.provider}:{self._profile.name}"

    @property
    def profile(self) -> ModelProfile:
        return self._profile

    async def aclose(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    # ---- public -------------------------------------------------------------

    async def chat(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        tool_choice: str = "auto",
        **overrides: Any,
    ) -> ChatResult:
        """Send one chat request; return the normalized reply.

        ``overrides`` may set ``temperature`` or ``max_output_tokens`` for this
        call only. Raises a :class:`ProviderError` subclass on failure.
        """
        if not messages:
            raise ProviderError("messages must not be empty")
        if tool_choice not in ("auto", "none", "required"):
            raise ProviderError(f"unsupported tool_choice {tool_choice!r}")

        body = self._build_body(messages, tools, tool_choice, overrides)
        headers = self._headers()
        url = f"{self._settings.base_url.rstrip('/')}/chat/completions"
        client = self._get_client()

        attempt = 0
        waited = 0.0
        while True:
            attempt += 1
            try:
                resp = await client.post(url, json=body, headers=headers)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                err: ProviderError = ProviderError(
                    f"transport error: {type(exc).__name__}", retryable=True
                )
                wait = None
            else:
                try:
                    data = resp.json()
                except ValueError:
                    data = None
                if resp.status_code == 200 and isinstance(data, dict):
                    in_body = _error_in_body(data)
                    if in_body is None:
                        result = self._parse(data, attempt)
                        result.waited_s = round(waited, 3)
                        return result
                    err = in_body
                else:
                    err = _error_from_status(resp.status_code, data)
                wait = _wait_hint(resp.headers)

            if not err.retryable or attempt > self._settings.max_retries:
                if isinstance(err, ProviderError) and err.retryable and err.status == 429:
                    limited = RateLimited(
                        f"rate limited after {attempt} attempt(s): {err}",
                        status=429, error_type=err.error_type,
                    )
                    limited.waited_s = round(waited, 3)
                    raise limited
                err.waited_s = round(waited, 3)
                raise err

            delay = self._backoff(attempt, wait)
            log.warning(
                "openrouter %s: %s (attempt %d/%d), retrying in %.1fs",
                self._profile.name, err, attempt, self._settings.max_retries + 1, delay,
            )
            await asyncio.sleep(delay)
            waited += delay

    # ---- request building ---------------------------------------------------

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._settings.timeout_s)
        return self._client

    def _headers(self) -> dict[str, str]:
        key = os.getenv(self._settings.api_key_env, "").strip()
        if not key:
            raise ConfigError(
                f"environment variable {self._settings.api_key_env} is not set "
                "(source your env.sh first)"
            )
        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        }
        if self._settings.provider == "openrouter":
            headers["X-OpenRouter-Title"] = self._settings.app_title
            if self._settings.referer:
                headers["HTTP-Referer"] = self._settings.referer
        return headers

    def _build_body(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None,
        tool_choice: str,
        overrides: dict[str, Any],
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self._profile.model,
            "messages": [_message_to_wire(m) for m in messages],
            "temperature": float(overrides.get("temperature", self._profile.temperature)),
            "max_tokens": int(overrides.get("max_output_tokens", self._profile.max_output_tokens)),
            "stream": False,
        }
        if self._profile.reasoning_effort:
            body["reasoning_effort"] = self._profile.reasoning_effort
        if self._profile.fallbacks:
            body["models"] = self._profile.all_models
        if tools:
            body["tools"] = [_tool_to_wire(t) for t in tools]
            body["tool_choice"] = tool_choice
        return body

    def _backoff(self, attempt: int, hint: float | None) -> float:
        if hint is not None:
            return max(0.0, min(hint, self._settings.max_wait_s))
        base = min(2 ** (attempt - 1), self._settings.max_wait_s)
        return min(base + random.uniform(0, 0.5), self._settings.max_wait_s)

    # ---- response parsing ---------------------------------------------------

    def _parse(self, data: dict[str, Any], attempts: int) -> ChatResult:
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ProviderError("response has no choices", status=200, retryable=True)
        choice = choices[0]
        msg = choice.get("message") if isinstance(choice.get("message"), dict) else {}

        text = msg.get("content")
        if text is not None and not isinstance(text, str):
            text = json.dumps(text)  # some providers return content parts

        calls = [_parse_tool_call(tc, i) for i, tc in enumerate(msg.get("tool_calls") or [])]
        raw_finish = choice.get("finish_reason")
        finish = normalize_finish_reason(raw_finish)
        if calls and finish in ("stop", "unknown"):
            finish = "tool_calls"  # some providers report "stop" alongside tool calls

        usage_raw = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        details = usage_raw.get("prompt_tokens_details")
        usage = Usage(
            prompt_tokens=_as_int(usage_raw.get("prompt_tokens")),
            completion_tokens=_as_int(usage_raw.get("completion_tokens")),
            cost=_as_float(usage_raw.get("cost")),
            cached_tokens=_as_int(details.get("cached_tokens")) if isinstance(details, dict) else 0,
        )
        return ChatResult(
            text=text,
            tool_calls=calls,
            finish_reason=finish,
            model=str(data.get("model") or self._profile.model),
            usage=usage,
            attempts=attempts,
            raw_finish_reason=str(choice.get("native_finish_reason") or raw_finish or "") or None,
            reasoning=_reasoning_text(msg),
            response_id=str(data["id"]) if data.get("id") else None,
        )


# --------------------------------------------------------------------------- #
# Wire-format helpers
# --------------------------------------------------------------------------- #


def _reasoning_text(msg: dict[str, Any]) -> str | None:
    """Reasoning/thinking text, from whichever field the provider used."""
    for key in ("reasoning", "reasoning_content"):
        val = msg.get(key)
        if isinstance(val, str) and val.strip():
            return val
    parts = []
    for d in msg.get("reasoning_details") or []:
        if isinstance(d, dict):
            text = d.get("text") or d.get("summary")
            if isinstance(text, str) and text.strip():
                parts.append(text)
    return "\n".join(parts) or None


def _message_to_wire(m: ChatMessage) -> dict[str, Any]:
    out: dict[str, Any] = {"role": m.role, "content": m.content}
    if m.role == "assistant" and m.tool_calls:
        out["tool_calls"] = [
            {
                "id": c.id,
                "type": "function",
                "function": {
                    "name": c.name,
                    # send back exactly what the model produced if it was invalid
                    "arguments": c.raw_arguments
                    if c.arguments_error
                    else json.dumps(c.arguments),
                },
                # provider data that must come back unchanged (Gemini thought_signature)
                **({"extra_content": c.extra} if c.extra else {}),
            }
            for c in m.tool_calls
        ]
    if m.role == "tool":
        out["tool_call_id"] = m.tool_call_id
        if m.name:
            out["name"] = m.name
    return out


def _tool_to_wire(t: ToolSpec) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {"name": t.name, "description": t.description, "parameters": t.parameters},
    }


def _parse_tool_call(tc: Any, index: int) -> ToolCall:
    if not isinstance(tc, dict):
        return ToolCall(id=f"call_{index}", name="", arguments_error="tool call is not an object")
    fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
    call_id = str(tc.get("id") or f"call_{index}")
    name = str(fn.get("name") or "")
    raw = fn.get("arguments")
    extra = tc.get("extra_content") if isinstance(tc.get("extra_content"), dict) else None

    if isinstance(raw, dict):  # tolerate providers that send an object
        return ToolCall(id=call_id, name=name, arguments=raw, raw_arguments=json.dumps(raw),
                        extra=extra)
    raw_str = "" if raw is None else str(raw)
    if not raw_str.strip():
        return ToolCall(id=call_id, name=name, arguments={}, raw_arguments=raw_str, extra=extra)
    try:
        parsed = json.loads(raw_str)
    except json.JSONDecodeError as exc:
        return ToolCall(id=call_id, name=name, raw_arguments=raw_str, extra=extra,
                        arguments_error=f"arguments are not valid JSON: {exc.msg}")
    if not isinstance(parsed, dict):
        return ToolCall(id=call_id, name=name, raw_arguments=raw_str, extra=extra,
                        arguments_error="arguments must be a JSON object")
    return ToolCall(id=call_id, name=name, arguments=parsed, raw_arguments=raw_str, extra=extra)


# --------------------------------------------------------------------------- #
# Error mapping
# --------------------------------------------------------------------------- #


def _error_fields(data: Any) -> tuple[int | None, str, str | None]:
    """(code, message, error_type) from an OpenRouter error object, if present."""
    if isinstance(data, list) and data and isinstance(data[0], dict):
        data = data[0]          # Gemini wraps its error object in a list
    err = data.get("error") if isinstance(data, dict) else None
    if not isinstance(err, dict):
        return None, "", None
    code = err.get("code")
    meta = err.get("metadata") if isinstance(err.get("metadata"), dict) else {}
    return (
        code if isinstance(code, int) else None,
        str(err.get("message") or "")[:_MAX_ERROR_TEXT],
        meta.get("error_type") or err.get("status"),     # Gemini: e.g. RESOURCE_EXHAUSTED
    )


def _error_from_status(status: int, data: Any) -> ProviderError:
    _, message, etype = _error_fields(data)
    msg = message or f"HTTP {status}"
    retry = status in _RETRY_STATUSES or etype in _RETRY_ERROR_TYPES
    if status == 401:
        return AuthError(f"authentication failed: {msg}", status=status, error_type=etype)
    if status == 403:
        cls = AuthError if etype == "authentication" else ProviderError
        return cls(f"forbidden: {msg}", status=status, error_type=etype)
    if status == 402:
        return ProviderError(f"payment required / negative balance: {msg}",
                             status=status, error_type=etype)
    if status in (404, 502, 503):
        return ModelUnavailable(f"model unavailable: {msg}", status=status,
                                error_type=etype, retryable=status != 404)
    if status == 429:
        return ProviderError(f"rate limited: {msg}", status=429, error_type=etype, retryable=True)
    return ProviderError(f"request failed: {msg}", status=status, error_type=etype, retryable=retry)


def _error_in_body(data: dict[str, Any]) -> ProviderError | None:
    """OpenRouter can return an error inside an HTTP 200 body."""
    code, message, etype = _error_fields(data)
    if code is not None or message:
        if code is not None and code != 200:
            return _error_from_status(code, data)
        return ProviderError(f"error in response: {message}", status=200, error_type=etype,
                             retryable=etype in _RETRY_ERROR_TYPES)
    choices = data.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        cerr = choices[0].get("error")
        if cerr or choices[0].get("finish_reason") == "error":
            ccode, cmsg, ctype = _error_fields({"error": cerr}) if isinstance(cerr, dict) else (None, "", None)
            return ProviderError(
                f"model error during generation: {cmsg or 'unknown'}",
                status=ccode or 200, error_type=ctype,
                retryable=ctype in _RETRY_ERROR_TYPES or ccode in _RETRY_STATUSES,
            )
    return None


def _wait_hint(headers: httpx.Headers) -> float | None:
    """Seconds to wait from Retry-After or X-RateLimit-Reset (ms epoch), if given."""
    ra = headers.get("retry-after")
    if ra:
        try:
            return max(0.0, float(ra))
        except ValueError:
            pass
    reset = headers.get("x-ratelimit-reset")
    if reset:
        try:
            return max(0.0, float(reset) / 1000.0 - time.time())
        except ValueError:
            pass
    return None


def _as_int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _as_float(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None
