"""Shared LLM seam for the SOC fleet.

One backend contract, two implementations:

- ``OllamaLLM`` — ollama REST by default (mirrors ``agents/llm_advisor.py``),
  with an ``HF_TOKEN`` bearer override so the same path can hit a
  HuggingFace-compatible endpoint. This is the production default.
- ``MockLLM``  — deterministic, no network. The whole SOC suite runs on this
  so tests never require a running model (same spirit as ``MockAdvisor``).

``generate_json`` wraps a client with structured-output parsing: it extracts a
JSON object, validates it with a caller-supplied predicate, and retries with a
corrective nudge up to ``max_retries``. Token usage is estimated so callers
(the supervisor) can enforce a cost budget without a tokenizer dependency.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Callable, Protocol, runtime_checkable

import httpx

DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
DEFAULT_MODEL = os.getenv("SOC_MODEL", os.getenv("ADVISOR_MODEL", "llama3.1:8b"))


# --------------------------------------------------------------------------- #
# Result + client protocol
# --------------------------------------------------------------------------- #


@dataclass
class LLMResult:
    """One completion plus estimated token counts for budgeting."""

    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@runtime_checkable
class LLMClient(Protocol):
    """Minimal async generation contract every backend satisfies."""

    async def generate(self, prompt: str, **options: Any) -> LLMResult: ...


def estimate_tokens(text: str) -> int:
    """Cheap token estimate (~4 chars/token). Good enough for budget caps."""
    if not text:
        return 0
    return max(1, len(text) // 4)


# --------------------------------------------------------------------------- #
# Ollama / HF-compatible backend
# --------------------------------------------------------------------------- #


class OllamaLLM:
    """ollama REST backend. Production default for the SOC fleet."""

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        url: str = DEFAULT_OLLAMA_URL,
        timeout: float = 60.0,
        temperature: float = 0.1,
        num_predict: int = 512,
    ) -> None:
        self._model = model
        self._url = url
        self._timeout = timeout
        self._temperature = temperature
        self._num_predict = num_predict

    async def generate(self, prompt: str, **options: Any) -> LLMResult:
        payload = {
            "model": options.get("model", self._model),
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": options.get("temperature", self._temperature),
                "num_predict": options.get("num_predict", self._num_predict),
            },
        }
        headers: dict[str, str] = {}
        hf_token = os.getenv("HF_TOKEN", "").strip()
        if hf_token:
            headers["Authorization"] = f"Bearer {hf_token}"

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.post(self._url, json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            text = data.get("response", "")

        # Prefer server-reported counts when present; fall back to estimates.
        prompt_tok = int(data.get("prompt_eval_count") or estimate_tokens(prompt))
        completion_tok = int(data.get("eval_count") or estimate_tokens(text))
        return LLMResult(text=text, prompt_tokens=prompt_tok, completion_tokens=completion_tok)


# --------------------------------------------------------------------------- #
# Mock backend (offline, deterministic)
# --------------------------------------------------------------------------- #


class MockLLM:
    """Deterministic LLM stand-in for tests and offline runs.

    ``responder`` may be:
      - a ``str``: returned for every prompt;
      - a ``list[str]``: returned in order, repeating the last once exhausted;
      - a ``Callable[[str], str]``: called with the prompt, returns the text.

    ``fail_times`` makes the first N calls return junk (non-JSON) so retry and
    fallback paths can be exercised deterministically.
    """

    def __init__(
        self,
        responder: str | list[str] | Callable[[str], str],
        fail_times: int = 0,
    ) -> None:
        self._responder = responder
        self._fail_times = fail_times
        self.calls: list[str] = []
        self._i = 0

    async def generate(self, prompt: str, **options: Any) -> LLMResult:
        self.calls.append(prompt)
        if self._i < self._fail_times:
            self._i += 1
            return LLMResult(text="(no structured output here, sorry)")

        if callable(self._responder):
            text = self._responder(prompt)
        elif isinstance(self._responder, list):
            idx = min(self._i - self._fail_times, len(self._responder) - 1)
            text = self._responder[idx] if self._responder else ""
        else:
            text = str(self._responder)

        self._i += 1
        return LLMResult(
            text=text,
            prompt_tokens=estimate_tokens(prompt),
            completion_tokens=estimate_tokens(text),
        )


# --------------------------------------------------------------------------- #
# Structured-output parsing with retry
# --------------------------------------------------------------------------- #


def extract_json(raw: str) -> dict[str, Any] | None:
    """Pull the first JSON object out of model output. None on failure."""
    if not raw:
        return None
    raw = raw.strip()
    # strip markdown code fences if present
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\n?", "", raw)
        raw = re.sub(r"\n?```$", "", raw).strip()
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", raw, re.DOTALL)
    if match:
        try:
            obj = json.loads(match.group())
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None
    return None


@dataclass
class StructuredResult:
    """Outcome of :func:`generate_json`."""

    value: dict[str, Any] | None
    attempts: int
    total_tokens: int
    error: str = ""
    raw: str = ""

    @property
    def ok(self) -> bool:
        return self.value is not None


async def generate_json(
    client: LLMClient,
    prompt: str,
    validate: Callable[[dict[str, Any]], bool] | None = None,
    max_retries: int = 3,
) -> StructuredResult:
    """Generate, parse JSON, validate, and retry with a corrective nudge.

    Returns a :class:`StructuredResult`. ``value`` is None if every attempt
    failed to produce a JSON object that passes ``validate``. Token usage is
    summed across attempts so the caller can charge a budget.
    """
    attempt_prompt = prompt
    total_tokens = 0
    last_error = ""
    last_raw = ""

    for attempt in range(1, max_retries + 1):
        try:
            result = await client.generate(attempt_prompt)
        except (httpx.HTTPError, OSError) as exc:
            # model unreachable / HTTP error: let the caller fall back to rules
            return StructuredResult(
                value=None,
                attempts=attempt,
                total_tokens=total_tokens,
                error=f"LLM call failed: {type(exc).__name__}: {exc}"[:300],
                raw=last_raw,
            )
        total_tokens += result.total_tokens
        last_raw = result.text
        parsed = extract_json(result.text)
        if parsed is not None and (validate is None or validate(parsed)):
            return StructuredResult(
                value=parsed,
                attempts=attempt,
                total_tokens=total_tokens,
                raw=result.text,
            )
        last_error = (
            "no JSON object found"
            if parsed is None
            else "JSON failed schema validation"
        )
        if attempt < max_retries:
            attempt_prompt = (
                prompt
                + f"\n\nYour previous reply was rejected ({last_error}). "
                + "Reply with ONLY a single valid JSON object and nothing else."
            )

    return StructuredResult(
        value=None,
        attempts=max_retries,
        total_tokens=total_tokens,
        error=last_error,
        raw=last_raw,
    )
