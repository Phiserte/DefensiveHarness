"""The content-guard contract, and loading the configured guard.

A content guard looks at attacker-controllable text from tool results (user
agents, session names, request parameters...) before an agent reads it, and
says which pieces look like instructions aimed at an AI (prompt injection).

Any detector can be plugged in: the built-in heuristic, a cloud service (AWS
Bedrock Guardrails, Azure Prompt Shields), an LLM judge or our own DL model.
It only has to implement :class:`ContentGuard` and expose a factory
``build(options: dict) -> ContentGuard``, named in ``config/guard.yaml``:

    backend: harness.guard.heuristic:build
    options: {}

Guards flag; they never block. What happens to flagged text (wrapping it as
untrusted, adding a finding) is decided in ``guard/apply.py``, the same for
every guard.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import yaml

DEFAULT_GUARD_PATH = Path(__file__).resolve().parents[3] / "config" / "guard.yaml"
DEFAULT_BACKEND = "harness.guard.noop:build"


class GuardError(Exception):
    """The guard is misconfigured or could not produce verdicts."""


@dataclass(frozen=True)
class GuardVerdict:
    """The guard's answer for ONE piece of text."""

    flagged: bool
    score: float = 0.0                  # 0..1, how sure the detector is
    label: str = "clean"                # e.g. "injection", "jailbreak", "clean"
    detector: str = ""                  # which guard produced it, e.g. "heuristic-v1"

    def __post_init__(self) -> None:
        object.__setattr__(self, "score", max(0.0, min(1.0, float(self.score))))


@runtime_checkable
class ContentGuard(Protocol):
    """What every guard implements.

    ``scan`` gets a batch (so models and APIs can process many texts at once) and
    must return exactly one verdict per text, in the same order. It may raise;
    the caller treats any exception as "guard unavailable" and carries on.
    """

    name: str

    def scan(self, texts: list[str]) -> list[GuardVerdict]: ...


@dataclass(frozen=True)
class GuardSettings:
    """Everything in ``config/guard.yaml`` that isn't the guard itself."""

    backend: str = DEFAULT_BACKEND
    options: dict[str, Any] = field(default_factory=dict)
    timeout_s: float = 10.0             # max time one scan may take
    min_length: int = 12                # shorter strings are not sent to the guard
    max_texts: int = 200                # max strings scanned per tool result


def load_settings(path: str | Path | None = None) -> GuardSettings:
    """Read ``config/guard.yaml``. A missing file means the no-op guard."""
    p = Path(path) if path else DEFAULT_GUARD_PATH
    if not p.exists():
        return GuardSettings()
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise GuardError(f"{p}: expected a mapping")
    options = raw.get("options") or {}
    if not isinstance(options, dict):
        raise GuardError(f"{p}: 'options' must be a mapping")
    try:
        return GuardSettings(
            backend=str(raw.get("backend") or DEFAULT_BACKEND),
            options=options,
            timeout_s=max(0.1, float(raw.get("timeout_s", 10.0))),
            min_length=max(1, int(raw.get("min_length", 12))),
            max_texts=max(1, int(raw.get("max_texts", 200))),
        )
    except (TypeError, ValueError) as exc:
        raise GuardError(f"{p}: {exc}") from exc


def build_guard(settings: GuardSettings) -> ContentGuard:
    """Import ``module:function`` from the settings and build the guard.

    Fails loudly: a typo in the config must not quietly run with no guard.
    """
    module_name, sep, func = settings.backend.partition(":")
    if not sep or not module_name or not func:
        raise GuardError(f"guard backend must be 'module:function', got {settings.backend!r}")
    try:
        factory = getattr(importlib.import_module(module_name), func)
    except (ImportError, AttributeError) as exc:
        raise GuardError(f"cannot load guard backend {settings.backend!r}: {exc}") from exc
    guard = factory(dict(settings.options))
    if not isinstance(guard, ContentGuard):
        raise GuardError(f"{settings.backend!r} did not return a ContentGuard "
                         "(needs a 'name' attribute and a 'scan' method)")
    return guard


def load_guard(path: str | Path | None = None) -> tuple[ContentGuard, GuardSettings]:
    settings = load_settings(path)
    return build_guard(settings), settings
