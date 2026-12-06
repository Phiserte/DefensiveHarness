"""Shared data contracts for the SOC agent fleet.

Plain dataclasses (no pydantic dependency) with light validation in
``__post_init__``. Every agent speaks these types so the supervisor can move
a request through triage, investigation, and role-chain tracing without each
stage inventing its own shapes.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal

# --------------------------------------------------------------------------- #
# Enumerations (kept as Literals + validated tuples so there is one source)
# --------------------------------------------------------------------------- #

Severity = Literal["info", "low", "medium", "high", "critical"]
SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")

Route = Literal["triage", "investigate", "trace_roles", "answer", "reject"]
ROUTES: tuple[str, ...] = ("triage", "investigate", "trace_roles", "answer", "reject")

TriageDecision = Literal["dismiss", "escalate", "urgent"]
TRIAGE_DECISIONS: tuple[str, ...] = ("dismiss", "escalate", "urgent")

DecisionSource = Literal["llm", "rules"]


# --------------------------------------------------------------------------- #
# Alert
# --------------------------------------------------------------------------- #


@dataclass
class Alert:
    """A detection alert handed to the fleet.

    Only ``rule`` is required. ``entity`` is the principal/actor the alert is
    about (an ARN, principal id, access key, or username); investigation and
    role-chain tracing key off it. ``events`` carries the raw telemetry rows
    that fired the detection, if any.
    """

    rule: str
    severity: Severity = "medium"
    entity: str = ""
    source: str = "unknown"
    alert_id: str = ""
    description: str = ""
    events: list[dict[str, Any]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.rule or not str(self.rule).strip():
            raise ValueError("Alert.rule must be a non-empty string")
        sev = str(self.severity).strip().lower()
        if sev not in SEVERITIES:
            raise ValueError(
                f"Alert.severity {self.severity!r} invalid; expected one of {SEVERITIES}"
            )
        self.severity = sev  # type: ignore[assignment]
        if not self.alert_id:
            self.alert_id = f"alert-{int(time.time() * 1000)}"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Alert":
        """Build an Alert from a loose dict, ignoring unknown keys."""
        known = {
            "rule",
            "severity",
            "entity",
            "source",
            "alert_id",
            "description",
            "events",
            "raw",
        }
        kwargs = {k: v for k, v in data.items() if k in known}
        # tolerate common aliases
        if "rule" not in kwargs:
            kwargs["rule"] = data.get("rule_name") or data.get("name") or data.get("title") or ""
        if "entity" not in kwargs:
            kwargs["entity"] = data.get("principal") or data.get("actor") or data.get("arn") or ""
        return cls(**kwargs)


# --------------------------------------------------------------------------- #
# Decisions / outputs
# --------------------------------------------------------------------------- #


@dataclass
class RouteDecision:
    """Supervisor's routing choice for one request."""

    route: Route
    reason: str = ""
    confidence: float = 0.0
    source: DecisionSource = "llm"

    def __post_init__(self) -> None:
        if self.route not in ROUTES:
            raise ValueError(f"RouteDecision.route {self.route!r} invalid; expected {ROUTES}")
        self.confidence = _clamp01(self.confidence)


@dataclass
class TriageVerdict:
    """Triage agent's verdict for one alert."""

    decision: TriageDecision
    reason: str = ""
    confidence: float = 0.0
    source: DecisionSource = "llm"

    def __post_init__(self) -> None:
        if self.decision not in TRIAGE_DECISIONS:
            raise ValueError(
                f"TriageVerdict.decision {self.decision!r} invalid; expected {TRIAGE_DECISIONS}"
            )
        self.confidence = _clamp01(self.confidence)


@dataclass
class Evidence:
    """Assembled output of the investigator."""

    entity: str
    items: list[dict[str, Any]] = field(default_factory=list)
    trace: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""

    def add_item(self, kind: str, detail: str, **data: Any) -> None:
        self.items.append({"kind": kind, "detail": detail, "data": dict(data)})


@dataclass
class RoleHop:
    """One normalized AssumeRole hop in a chain."""

    source_identity: str      # who did the assuming (arn or key)
    source_key: str           # accessKeyId used to make the call ("" if unknown)
    role_arn: str             # role that was assumed
    session_name: str         # roleSessionName
    issued_key: str           # accessKeyId minted by the assume ("" if unknown)
    assumed_arn: str          # assumedRoleUser.arn
    event_name: str           # AssumeRole / AssumeRoleWithSAML / ...
    ts: float                 # event time (unix seconds; 0.0 if unparseable)
    event_id: str = ""


@dataclass
class ActorIdentity:
    """A single actor resolved across a chain of AssumeRole hops."""

    root_actor: str
    hops: list[RoleHop] = field(default_factory=list)
    members: list[str] = field(default_factory=list)   # every arn/key in the chain
    anomalies: list[str] = field(default_factory=list)
    depth: int = 0


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _clamp01(x: Any) -> float:
    """Coerce to a float in [0, 1]; non-numeric → 0.0."""
    try:
        v = float(x)
    except (TypeError, ValueError):
        return 0.0
    if v != v:  # NaN
        return 0.0
    return max(0.0, min(1.0, v))
