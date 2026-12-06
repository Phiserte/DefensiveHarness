"""Triage agent — classify an alert as dismiss / escalate / urgent.

Pipeline:
1. Ask the LLM for a strict JSON verdict and validate it against a schema.
2. Retry with a corrective nudge on invalid output (handled in ``generate_json``).
3. If the LLM never returns a valid verdict, fall back to a deterministic
   rules table so the agent *always* produces a verdict — the fleet never
   stalls on a flaky model.

Also ships :func:`accuracy` / :func:`confusion_matrix` so a labeled alert set
can measure how well the agent (LLM or rules) performs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from harness.soc.contracts import (
    TRIAGE_DECISIONS,
    Alert,
    TriageVerdict,
)
from harness.soc.llm import LLMClient, StructuredResult, generate_json

# severities ordered so comparisons are numeric
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# event names that, on their own, justify urgency when they succeed
_SENSITIVE_SUCCESS_EVENTS = {
    "PutUserPolicy",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "CreateAccessKey",
    "CreateUser",
    "CreateLoginProfile",
    "UpdateAssumeRolePolicy",
    "DeleteTrail",
    "StopLogging",
    "DisableKeyRotation",
    "PutBucketPolicy",
}


# --------------------------------------------------------------------------- #
# Schema validation
# --------------------------------------------------------------------------- #


def _valid_verdict(obj: dict[str, Any]) -> bool:
    """Schema predicate for a triage verdict JSON object."""
    if not isinstance(obj, dict):
        return False
    decision = obj.get("decision")
    if decision not in TRIAGE_DECISIONS:
        return False
    # reason/confidence are optional but, if present, must be the right type
    if "confidence" in obj:
        try:
            float(obj["confidence"])
        except (TypeError, ValueError):
            return False
    return True


# --------------------------------------------------------------------------- #
# Prompt
# --------------------------------------------------------------------------- #


def _build_prompt(alert: Alert) -> str:
    event_names = [str(e.get("eventName", "")) for e in alert.events][:20]
    errors = [str(e.get("errorCode", "")) for e in alert.events if e.get("errorCode")][:20]
    return f"""You are a SOC triage analyst. Classify ONE alert into exactly one bucket:

- "dismiss"  : benign or expected; no analyst action needed.
- "escalate" : suspicious; a human analyst should investigate.
- "urgent"   : likely active compromise or high-impact; page on-call now.

ALERT
  rule       : {alert.rule}
  severity   : {alert.severity}
  entity     : {alert.entity or "(unknown)"}
  source     : {alert.source}
  description: {alert.description or "(none)"}
  event_names: {event_names or "(none)"}
  error_codes: {errors or "(none)"}

Weigh severity, whether sensitive actions succeeded (vs. were denied), and the
entity. Respond with ONLY this JSON object and nothing else:
{{"decision": "dismiss|escalate|urgent", "reason": "<one sentence>", "confidence": <0.0-1.0>}}"""


# --------------------------------------------------------------------------- #
# Rules fallback
# --------------------------------------------------------------------------- #


def rules_verdict(alert: Alert) -> TriageVerdict:
    """Deterministic triage used as a fallback (and a measurable baseline).

    Logic, highest precedence first:
      - a *successful* sensitive action        → urgent
      - severity critical                       → urgent
      - severity high                           → escalate
      - any denied sensitive action attempt     → escalate
      - severity medium                         → escalate
      - otherwise                               → dismiss
    """
    sev = _SEV_RANK.get(alert.severity, 2)

    succeeded_sensitive = False
    attempted_sensitive = False
    for ev in alert.events:
        name = str(ev.get("eventName", ""))
        if name in _SENSITIVE_SUCCESS_EVENTS:
            attempted_sensitive = True
            if not str(ev.get("errorCode", "")):
                succeeded_sensitive = True

    if succeeded_sensitive:
        return TriageVerdict(
            decision="urgent",
            reason="A sensitive action succeeded for this entity.",
            confidence=0.8,
            source="rules",
        )
    if sev >= _SEV_RANK["critical"]:
        return TriageVerdict(
            decision="urgent",
            reason="Alert severity is critical.",
            confidence=0.7,
            source="rules",
        )
    if sev >= _SEV_RANK["high"]:
        return TriageVerdict(
            decision="escalate",
            reason="Alert severity is high.",
            confidence=0.65,
            source="rules",
        )
    if attempted_sensitive:
        return TriageVerdict(
            decision="escalate",
            reason="A sensitive action was attempted but denied.",
            confidence=0.6,
            source="rules",
        )
    if sev >= _SEV_RANK["medium"]:
        return TriageVerdict(
            decision="escalate",
            reason="Alert severity is medium; needs analyst review.",
            confidence=0.5,
            source="rules",
        )
    return TriageVerdict(
        decision="dismiss",
        reason="Low severity with no sensitive activity.",
        confidence=0.55,
        source="rules",
    )


# --------------------------------------------------------------------------- #
# Agent
# --------------------------------------------------------------------------- #


@dataclass
class TriageAgent:
    """LLM-first triage with a deterministic rules fallback."""

    llm: LLMClient | None = None
    max_retries: int = 3

    async def triage(self, alert: Alert | dict[str, Any]) -> TriageVerdict:
        """Return a verdict for one alert. Never raises on model failure."""
        if isinstance(alert, dict):
            alert = Alert.from_dict(alert)

        if self.llm is None:
            return rules_verdict(alert)

        result: StructuredResult = await generate_json(
            self.llm,
            _build_prompt(alert),
            validate=_valid_verdict,
            max_retries=self.max_retries,
        )
        if not result.ok or result.value is None:
            # model never produced a valid verdict → deterministic fallback
            fallback = rules_verdict(alert)
            fallback.reason = f"{fallback.reason} (LLM fallback: {result.error})"
            return fallback

        v = result.value
        return TriageVerdict(
            decision=v["decision"],
            reason=str(v.get("reason", "")),
            confidence=v.get("confidence", 0.5),
            source="llm",
        )


# --------------------------------------------------------------------------- #
# Accuracy measurement
# --------------------------------------------------------------------------- #


def confusion_matrix(
    pairs: Iterable[tuple[str, str]],
) -> dict[str, dict[str, int]]:
    """Build a {true_label: {pred_label: count}} matrix from (true, pred) pairs."""
    matrix: dict[str, dict[str, int]] = {
        t: {p: 0 for p in TRIAGE_DECISIONS} for t in TRIAGE_DECISIONS
    }
    for true_label, pred_label in pairs:
        if true_label in matrix and pred_label in matrix[true_label]:
            matrix[true_label][pred_label] += 1
    return matrix


async def accuracy(
    agent: TriageAgent,
    labeled: list[tuple[Alert | dict[str, Any], str]],
) -> dict[str, Any]:
    """Score ``agent`` against labeled alerts.

    ``labeled`` is a list of ``(alert, true_decision)``. Returns overall
    accuracy, per-class recall, and the confusion matrix.
    """
    pairs: list[tuple[str, str]] = []
    correct = 0
    for alert, truth in labeled:
        verdict = await agent.triage(alert)
        pairs.append((truth, verdict.decision))
        if verdict.decision == truth:
            correct += 1

    total = len(labeled)
    matrix = confusion_matrix(pairs)
    per_class = {}
    for label in TRIAGE_DECISIONS:
        support = sum(matrix[label].values())
        hits = matrix[label][label]
        per_class[label] = {
            "support": support,
            "recall": (hits / support) if support else None,
        }

    return {
        "n": total,
        "accuracy": (correct / total) if total else None,
        "per_class": per_class,
        "confusion_matrix": matrix,
    }
