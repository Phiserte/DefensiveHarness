"""Policy gate: the single check before every tool call (plan section 9).

Checked in order; the first failure decides:

1. Allowlist: the tool is on this agent's allowlist (by name or by tag).
   ``load_skill`` is allowed when the agent lists skills, and only for those skills.
2. Arguments match the tool's input schema (JSON Schema, full validation).
3. ``requires_target``: ``args.target_host`` must pass the scope fence
   (``policy/scope.py``). Missing target, missing scope file or an
   out-of-scope host all deny (fail closed).
4. ``escalation: outward`` (or a tool that isn't read-only): NEEDS_APPROVAL.
   The ToolBus then asks the run's approver (``policy/approval.py``; default
   ``auto_deny``). Phase 4 replaces this with a LangGraph ``interrupt()``.
5. Budgets: tool-call attempts and wall-clock seconds for this run. Denied
   attempts count too, so an agent can't loop on denied calls forever.
6. Audit: the ToolBus writes every decision to the run log.

6. Blackboard: the board tools are offered only to agents whose definition has
   a ``blackboard:`` section (read, and/or the kinds they may write); every
   ``bb_write`` entry's kind must be one the agent may write. The board itself
   then checks content, evidence ids and size limits.

The gate decides only from ``ToolInfo`` metadata and the agent's policy, never
from tool descriptions or argument text. AWS safety doesn't depend on it:
the servers only hold read-only credentials.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from harness.policy.approval import Approver, auto_deny
from harness.policy.scope import ScopeService, ScopeViolation
from harness.toolbus.envelope import ToolInfo
from harness.tracing.runlog import NullRunLog, RunLog

DEFAULT_SCOPE_FILE = Path(__file__).resolve().parents[3] / "config" / "lab_targets.toml"
LOAD_SKILL = "load_skill"
BB_READ_TOOLS = frozenset({"bb_read", "bb_query"})
BB_WRITE_TOOLS = frozenset({"bb_write", "bb_resolve"})


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"


@dataclass(frozen=True)
class GateResult:
    decision: Decision
    rule: str                    # allowlist | schema | scope | approval | budget | ok
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW


@dataclass(frozen=True)
class Budgets:
    max_tool_calls: int | None = None
    max_seconds: float | None = None

    @classmethod
    def from_mapping(cls, raw: dict[str, Any] | None) -> "Budgets":
        raw = raw or {}
        calls = raw.get("max_tool_calls")
        secs = raw.get("max_seconds")
        return cls(max_tool_calls=int(calls) if calls is not None else None,
                   max_seconds=float(secs) if secs is not None else None)


@dataclass(frozen=True)
class AgentToolPolicy:
    """What one agent may call. Built from its YAML definition (phase 4)."""

    agent: str
    allow: frozenset[str] = frozenset()
    allow_tags: frozenset[str] = frozenset()
    skills: tuple[str, ...] = ()
    budgets: Budgets = field(default_factory=Budgets)
    bb_read: bool = False                       # may read the case blackboard
    bb_write: frozenset[str] = frozenset()      # entry kinds it may write
    bb_answer: bool = True                      # may mark questions answered (answers=, bb_resolve)

    @classmethod
    def from_definition(cls, agent: str, tools: dict[str, Any] | None = None,
                        skills: list[str] | None = None,
                        budgets: dict[str, Any] | None = None,
                        blackboard: dict[str, Any] | None = None) -> "AgentToolPolicy":
        tools = tools or {}
        bb = blackboard or {}
        return cls(
            agent=agent,
            allow=frozenset(str(n) for n in tools.get("allow") or []),
            allow_tags=frozenset(str(t) for t in tools.get("allow_tags") or []),
            skills=tuple(str(s) for s in skills or []),
            budgets=Budgets.from_mapping(budgets),
            bb_read=bool(bb.get("read")),
            bb_write=frozenset(str(k) for k in bb.get("write") or []),
            bb_answer=bool(bb.get("answer_questions", True)),
        )

    def permits(self, tool: ToolInfo) -> bool:
        """Rule 1 without arguments: may this agent see/call this tool at all?"""
        if tool.name == LOAD_SKILL and tool.kind == "builtin":
            return bool(self.skills)
        if tool.kind == "builtin" and "agent" in tool.tags:
            return tool.name in self.allow          # sub-agents: only by explicit name
        if tool.kind == "builtin" and tool.name in BB_READ_TOOLS:
            return self.bb_read
        if tool.kind == "builtin" and tool.name in BB_WRITE_TOOLS:
            return bool(self.bb_write)
        if tool.name in self.allow:
            return True
        return bool(self.allow_tags) and bool(self.allow_tags & set(tool.tags))


@dataclass
class RunContext:
    """Per-run state the gate and bus share. One per agent run."""

    policy: AgentToolPolicy
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    case_id: str | None = None
    agent_version: str = ""
    approver: Approver = auto_deny
    runlog: RunLog = field(default_factory=NullRunLog)
    started: float = field(default_factory=time.monotonic)
    tool_calls: int = 0          # attempts, allowed or not
    # Multi-agent (phase 6). depth 0 = top-level run; sub-agents run at depth 1.
    depth: int = 0
    alert: dict[str, Any] | None = None
    token_limit: int | None = None   # this run's max_tokens
    tokens_used: int = 0             # set by the graph before each tools node
    reserve_tokens: int = 0          # tokens this run must keep for its own next turn + answer
    child_tokens: int = 0            # tokens spent by sub-agents during the current tools node
    subagent_calls: dict[str, int] = field(default_factory=dict)
    subagent_runs: list[str] = field(default_factory=list)   # run ids of sub-agents started
    subagent_verdicts: list[str] = field(default_factory=list)  # verdicts sub-agents returned
    subagent_started: list[float] = field(default_factory=list)  # time.time() of each start

    def elapsed(self) -> float:
        return time.monotonic() - self.started


class PolicyGate:
    def __init__(self, scope: ScopeService | None = None,
                 scope_file: str | Path | None = None) -> None:
        self._scope = scope
        self._scope_file = Path(scope_file) if scope_file else DEFAULT_SCOPE_FILE

    def _scope_service(self) -> ScopeService:
        if self._scope is None:
            self._scope = ScopeService.from_toml(self._scope_file)
        return self._scope

    def check(self, tool: ToolInfo | None, name: str, args: dict[str, Any],
              ctx: RunContext) -> GateResult:
        if tool is None:
            return _deny("allowlist", f"unknown tool {name!r}")

        # 1. allowlist
        if not ctx.policy.permits(tool):
            return _deny("allowlist", f"tool {name!r} is not allowed for agent {ctx.policy.agent!r}")
        if tool.name == LOAD_SKILL and tool.kind == "builtin":
            skill = str(args.get("name", "")).strip()
            if skill not in ctx.policy.skills:
                return _deny("allowlist", f"skill {skill!r} is not available to this agent")

        # 2. arguments
        problem = validate_against_schema(tool.input_schema, args)
        if problem:
            return _deny("schema", problem)

        # 6. blackboard: only the entry kinds this agent may write
        if tool.kind == "builtin" and tool.name == "bb_write":
            kinds = {str(e.get("kind")) for e in args.get("entries") or [] if isinstance(e, dict)}
            refused = sorted(kinds - ctx.policy.bb_write)
            if refused:
                return _deny("blackboard", f"agent {ctx.policy.agent!r} may not write {refused} "
                             f"entries (allowed: {sorted(ctx.policy.bb_write)})")
        # A coordinator without investigation tools must not close questions itself:
        # it delegates them or lists them as unresolved.
        answering = (tool.name == "bb_resolve" or (tool.name == "bb_write" and any(
            isinstance(e, dict) and e.get("answers") not in (None, "")
            for e in args.get("entries") or [])))
        if tool.kind == "builtin" and answering and not ctx.policy.bb_answer:
            return _deny("blackboard", f"agent {ctx.policy.agent!r} may not answer board "
                         "questions itself: ask an agent to settle them, or list them in "
                         "your final answer's open_questions")

        # 3. scope fence
        if tool.requires_target:
            target = str(args.get("target_host", "")).strip()
            if not target:
                return _deny("scope", "target_host is required for this tool")
            try:
                self._scope_service().assert_in_scope(target)
            except ScopeViolation as exc:
                return _deny("scope", f"target refused by scope fence: {exc}")
            except (OSError, ValueError, ImportError) as exc:
                return _deny("scope", f"scope fence unavailable (fail closed): {exc}")

        # 5. budgets (checked before approval so a human isn't asked for a call
        #    that would be refused anyway)
        b = ctx.policy.budgets
        if b.max_tool_calls is not None and ctx.tool_calls > b.max_tool_calls:
            return _deny("budget", f"tool-call budget exhausted ({b.max_tool_calls})")
        if b.max_seconds is not None and ctx.elapsed() > b.max_seconds:
            return _deny("budget", f"time budget exhausted ({b.max_seconds:.0f}s)")

        # 4. outward actions need a human
        if tool.needs_approval:
            return GateResult(Decision.NEEDS_APPROVAL, "approval",
                              f"tool {name!r} acts outward and needs human approval")

        return GateResult(Decision.ALLOW, "ok", "allowed")


def _deny(rule: str, reason: str) -> GateResult:
    return GateResult(Decision.DENY, rule, reason[:300])


def validate_against_schema(schema: dict[str, Any], args: dict[str, Any]) -> str | None:
    """Full JSON-Schema validation. Returns an error message or None."""
    if not isinstance(args, dict):
        return "arguments must be a JSON object"
    try:
        from jsonschema import Draft202012Validator
        from jsonschema.exceptions import SchemaError
    except ImportError:  # pragma: no cover - jsonschema ships with mcp
        return "argument validation unavailable (jsonschema missing); refusing"
    try:
        validator = Draft202012Validator(schema or {"type": "object"})
        errors = sorted(validator.iter_errors(args), key=str)
    except SchemaError as exc:
        return f"tool has an invalid input schema: {exc.message}"[:300]
    if not errors:
        return None
    first = errors[0]
    loc = "/".join(str(p) for p in first.absolute_path) or "(arguments)"
    return f"invalid argument {loc}: {first.message}"[:300]
