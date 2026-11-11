"""Manifest policy — reads per-tool governance rules from manifest.yaml.

Each skill declares its policy in its manifest.yaml. The dispatcher reads
this to decide:
  - whether to run the scope fence (requires_target)
  - whether to insert a human approval gate (escalation)
  - what label to show the operator in the approval prompt (summary)
  - which Pydantic model validates the params (input_schema)

This keeps governance declarative and per-tool: adding a new skill means
writing a manifest with these fields — nothing in the dispatcher changes.

Defaults (applied when fields are absent):
  requires_target: true   — scope check runs unless explicitly opted out
  escalation:     outward — human gate fires unless explicitly "none"
  summary:        skill description
  input_schema:   None
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:
    from harness.skills.loader import Skill


@dataclass(frozen=True)
class Policy:
    """Governance rules for one skill, derived from its manifest.yaml."""

    requires_target: bool
    escalation: str       # "outward" | "none"
    summary: str
    input_schema: str | None


_DEFAULTS: dict[str, Any] = {
    "requires_target": True,
    "escalation": "outward",
    "summary": "",
    "input_schema": None,
}

_VALID_ESCALATIONS = frozenset({"outward", "none"})


def load_policy(skill: "Skill") -> Policy:
    """Read the policy fields from a skill's manifest.yaml.

    Missing fields fall back to safe defaults (requires_target=True,
    escalation="outward"). An unrecognized escalation value raises ValueError
    so misconfigured skills fail loudly at load time, not silently at runtime.
    """
    manifest_path = Path(skill.path) / "manifest.yaml"
    raw: dict[str, Any] = {}
    if manifest_path.exists():
        loaded = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            raw = loaded

    requires_target: bool = bool(raw.get("requires_target", _DEFAULTS["requires_target"]))
    escalation: str = str(raw.get("escalation", _DEFAULTS["escalation"]))
    summary: str = str(raw.get("summary", raw.get("description", skill.description or "")))
    input_schema: str | None = raw.get("input_schema") or None

    if escalation not in _VALID_ESCALATIONS:
        raise ValueError(
            f"Skill {skill.name!r} manifest has unknown escalation {escalation!r}. "
            f"Valid values: {sorted(_VALID_ESCALATIONS)}"
        )

    return Policy(
        requires_target=requires_target,
        escalation=escalation,
        summary=summary,
        input_schema=input_schema,
    )
