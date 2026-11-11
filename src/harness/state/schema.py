"""Blackboard state schemas for the security harness.

Two schemas:
- ``AgentState``  — generic harness state for the plan/execute/evaluate graph.
- ``CheckState``  — typed blackboard for the defensive control-validation
  sub-graph. Every node reads/writes this.

``CheckState.audit`` uses an append-only reducer so history is never
overwritten across nodes or LangGraph checkpointer resumes.
"""

from __future__ import annotations

import time
from typing import Annotated, Any, Literal, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages

# --------------------------------------------------------------------------- #
# Shared reducer for append-only lists
# --------------------------------------------------------------------------- #


def _append(existing: list[Any], new: list[Any]) -> list[Any]:
    """LangGraph reducer: append new entries without overwriting old ones."""
    return list(existing) + list(new)


# --------------------------------------------------------------------------- #
# Generic harness state
# --------------------------------------------------------------------------- #


class AgentState(TypedDict):
    """State shared by the generic harness agent graph."""

    messages: Annotated[list[AnyMessage], add_messages]
    iteration_count: int
    last_result: str
    waf_detected: bool
    status: str


# --------------------------------------------------------------------------- #
# Control-validation blackboard
# --------------------------------------------------------------------------- #


class AuditEvent(TypedDict):
    """One immutable entry in the append-only audit trail."""

    ts: float          # unix timestamp
    step: str          # "scope_ok" | "scope_refused" | "approval" | "ran" | "error" | ...
    detail: str        # human-readable description
    data: dict         # arbitrary structured payload for that step


class ApprovalRecord(TypedDict):
    """One human approval decision recorded on the blackboard."""

    phase: str         # which phase/check was being authorized
    target: str        # target_host that was named in the approval prompt
    granted: bool
    ts: float


class CheckState(TypedDict):
    """Typed shared state (blackboard) for the control-validation sub-graph.

    Every node reads from and writes patches to this dict. LangGraph merges
    patches; ``audit`` uses an append-only reducer so entries accumulate
    across nodes and checkpoint resumes.

    Status values:
        queued      — task received, not yet started
        running     — actively executing
        refused     — scope fence blocked the task
        denied      — human approval was not granted
        done        — completed successfully
        error       — unhandled exception
        timed_out   — a poll phase exceeded its timeout

    Phase values (sub-state within a running task):
        idle | checking | reporting
    """

    # ---- Identity ----------------------------------------------------------
    assessment_id: str
    task_id: str

    # ---- Lifecycle ---------------------------------------------------------
    status: Literal["queued", "running", "refused", "denied", "done", "error", "timed_out"]
    phase: Literal["idle", "checking", "reporting"]

    # ---- Target & check config ---------------------------------------------
    tool: str                          # skill name: "header_audit" | "lockout_validator" | ...
    target_host: str                   # normalized lab host this task acts against
    params: dict[str, Any]            # tool-specific params

    # ---- Findings (populated as checks complete) ---------------------------
    findings: list[dict[str, Any]]    # one entry per control checked: held/failed + detail

    # ---- Human decisions ---------------------------------------------------
    approvals: list[ApprovalRecord]

    # ---- Governance / observability ----------------------------------------
    audit: Annotated[list[AuditEvent], _append]   # append-only; never overwritten

    # ---- Error info --------------------------------------------------------
    error: str | None

    # ---- LLM advisor fields ------------------------------------------------
    assessment_goal: str | None        # natural-language goal from operator
    completed_steps: Annotated[list[dict], _append]  # append-only memory
    llm_recommendation: dict[str, Any] | None        # last AdvisorResponse dict
    human_decision: str | None         # "approve" | "modify" | "skip" | "stop"
    human_params_override: dict[str, Any] | None     # human-modified params
    advisor_iteration: int             # how many LLM advisory rounds so far


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def make_audit_event(step: str, detail: str, **data: Any) -> AuditEvent:
    """Construct an AuditEvent with the current timestamp."""
    return AuditEvent(ts=time.time(), step=step, detail=detail, data=dict(data))


def initial_check_state(
    assessment_id: str,
    task_id: str,
    tool: str,
    target_host: str,
    params: dict[str, Any],
) -> CheckState:
    """Return a fresh CheckState with all optional fields defaulted."""
    return CheckState(
        assessment_id=assessment_id,
        task_id=task_id,
        status="queued",
        phase="idle",
        tool=tool,
        target_host=target_host,
        params=params,
        findings=[],
        approvals=[],
        audit=[],
        error=None,
        assessment_goal=None,
        completed_steps=[],
        llm_recommendation=None,
        human_decision=None,
        human_params_override=None,
        advisor_iteration=0,
    )
