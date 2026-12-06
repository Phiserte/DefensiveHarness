"""The agent's final answer: what the model must return, and the run result.

The model ends its run with ONE JSON object (``VerdictPayload``). The runtime
parses and checks it (schema, and every evidence id exists in the event store),
then wraps it in ``AgentResult`` with run metadata.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

StoppedReason = Literal["done", "budget", "denied", "rate_limited", "error"]


class Finding(BaseModel):
    model_config = ConfigDict(extra="ignore")
    detail: str = Field(min_length=1, max_length=1000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    confidence: float = Field(0.5, ge=0.0, le=1.0)


class Actor(BaseModel):
    model_config = ConfigDict(extra="ignore")
    root: str = Field("", max_length=512)            # the identity that started it
    chain: list[str] = Field(default_factory=list, max_length=20)   # hops, in order
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)


class OpenQuestion(BaseModel):
    """A board question the agent could not settle, and why (acknowledged, not ignored)."""
    model_config = ConfigDict(extra="ignore")
    ref: str = Field(min_length=1, max_length=32)          # "bb:19"
    why_unresolved: str = Field(min_length=1, max_length=500)


class VerdictPayload(BaseModel):
    """What the model must output at the end."""
    model_config = ConfigDict(extra="ignore")
    verdict: Literal["dismiss", "escalate", "urgent"]
    summary: str = Field(min_length=1, max_length=4000)
    findings: list[Finding] = Field(default_factory=list, max_length=30)
    actor: Actor | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    open_questions: list[OpenQuestion] = Field(default_factory=list, max_length=30)

    def acknowledged_refs(self) -> set[str]:
        return {_norm_ref(q.ref) for q in self.open_questions}

    def evidence_ids(self) -> list[str]:
        ids = [i for f in self.findings for i in f.evidence_ids]
        if self.actor:
            ids += self.actor.evidence_ids
        return list(dict.fromkeys(ids))


class AgentResult(BaseModel):
    agent: str
    run_id: str
    case_id: str | None = None
    verdict: Literal["dismiss", "escalate", "urgent"] | None = None
    summary: str = ""
    findings: list[Finding] = Field(default_factory=list)
    actor: Actor | None = None
    confidence: float | None = None
    open_questions: list[OpenQuestion] = Field(default_factory=list)
    stopped_reason: StoppedReason
    error: str | None = None
    evidence_checked: bool = False
    steps: int = 0
    tool_calls: int = 0
    tokens: int = 0
    seconds: float = 0.0
    models_used: list[str] = Field(default_factory=list)
    runlog: str = ""
    parent_run_id: str | None = None                       # set for sub-agent runs
    subagent_runs: list[str] = Field(default_factory=list)  # run ids this run started


OUTPUT_INSTRUCTIONS = """\
When you are done, reply with ONLY one JSON object (no tool calls, no other text):
{
  "verdict": "dismiss" | "escalate" | "urgent",
  "summary": "2-5 sentences: what happened, who did it, why it matters",
  "findings": [{"detail": "...", "evidence_ids": ["<event id from a tool result>"], "confidence": 0.0-1.0}],
  "actor": {"root": "<identity that started the activity>", "chain": ["<hop 1>", "<hop 2>"], "evidence_ids": ["..."]},
  "confidence": 0.0-1.0
}
Every evidence_ids value must be an event id you saw in a tool result. Never invent ids.
Use "actor": null if you could not determine it."""


OPEN_QUESTIONS_INSTRUCTIONS = """\
Before your final answer, every OPEN question on the case blackboard must be either
settled (answered on the board, e.g. by an agent you ask) or listed in your answer,
with your confidence lowered to match:
  "open_questions": [{"ref": "bb:<id>", "why_unresolved": "what was tried / why it can't be settled"}]
A BLOCKING question may only be listed after an agent has been asked to work on it.
An answer that breaks these rules is rejected."""


def _norm_ref(ref: Any) -> str:
    s = str(ref).strip().lower()
    return s if s.startswith("bb:") else f"bb:{s}"


_FENCE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def extract_json(text: str | None) -> dict[str, Any] | None:
    """Find the JSON object in a model reply (bare, fenced, or embedded in text)."""
    if not text:
        return None
    candidates: list[str] = [text.strip()]
    candidates += _FENCE.findall(text)
    start, end = text.find("{"), text.rfind("}")
    if 0 <= start < end:
        candidates.append(text[start:end + 1])
    for c in candidates:
        try:
            obj = json.loads(c)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            return obj
    return None


def parse_verdict(text: str | None) -> tuple[VerdictPayload | None, list[str]]:
    """Parse the final answer. Returns (payload, problems)."""
    obj = extract_json(text)
    if obj is None:
        return None, ["the final answer is not a JSON object"]
    try:
        return VerdictPayload.model_validate(obj), []
    except ValidationError as exc:
        return None, [f"{'.'.join(str(x) for x in e['loc']) or '(root)'}: {e['msg']}"
                      for e in exc.errors()][:10]
