"""SOC analyst agent fleet.

A small, composable set of defensive agents that operate read-only over
security telemetry (CloudTrail-style events, IAM metadata, detection alerts):

- ``supervisor`` — routes an incoming question or alert to a specialist and
  orchestrates the run end to end under step and cost budgets.
- ``triage``     — classifies an alert as dismiss / escalate / urgent.
- ``investigator`` — tool-calling agent over the telemetry MCP server that
  assembles an evidence bundle.
- ``rolechain``  — follows AssumeRole hops and merges them into one actor.

Nothing in this package sends traffic to a live target. Every agent reads
from telemetry/IAM data sources only, so the outward-action approval gate is
never engaged; the scope fence remains the single chokepoint for the harness.
"""

from __future__ import annotations

from harness.soc.contracts import (
    ActorIdentity,
    Alert,
    Evidence,
    RouteDecision,
    TriageVerdict,
)

__all__ = [
    "ActorIdentity",
    "Alert",
    "Evidence",
    "RouteDecision",
    "TriageVerdict",
]
