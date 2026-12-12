"""Agent definitions: ``agents/<name>.yaml`` → ``AgentDefinition``.

An agent is config, not code: prompt, model profile, allowed tools, skills
and budgets. Unknown keys are rejected so typos fail at startup.

    name: soc-investigator
    version: 1
    description: One line the supervisor (phase 6) will read.
    model: reasoning-free          # profile in config/models.yaml
    runtime: loop                  # loop (generic) | custom
    # graph: pkg.module:build      # only with runtime: custom
    prompt: |
      ...
    tools:
      allow: [query_events, ...]
      allow_tags: []
    skills: [investigate-role-chain, ...]
    output: verdict
    blackboard: {read: true, write: [fact, finding, question, actor, note]}   # optional
    budgets: {max_steps: 15, max_tool_calls: 12, max_tokens: 40000,
              max_seconds: 180, max_output_retries: 2}
    exit_checks: {open_questions: resolve_or_acknowledge}   # optional, default off

``check_references`` verifies the model profile and skills exist; tool names
are checked against the live catalog when a run starts (servers may be down
at load time).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from harness.policy.gate import AgentToolPolicy

_NAME_PATTERN = r"^[a-z][a-z0-9-]{1,63}$"


class DefinitionError(ValueError):
    """An agent YAML file is invalid."""


class ToolsSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allow: list[str] = Field(default_factory=list)
    allow_tags: list[str] = Field(default_factory=list)


class BlackboardSpec(BaseModel):
    """Access to the shared case blackboard. Absent = no board tools at all."""
    model_config = ConfigDict(extra="forbid")
    read: bool = True
    write: list[Literal["fact", "finding", "hypothesis", "question", "actor",
                        "decision", "note"]] = Field(default_factory=list)
    # false = may not mark questions answered (answers= / bb_resolve); for
    # coordinators that have no tools to actually find the answer.
    answer_questions: bool = True


class ExitChecksSpec(BaseModel):
    """Checks on the case state before a final answer is accepted.

    They look at the case, never at which agents ran, so they don't tie an
    agent to a workflow:
      open_questions: off                     no check (default)
                      warn                    log open questions, accept anyway
                      resolve_or_acknowledge  every open question on the board must be
                                              answered (bb_write answers=) or listed in
                                              the answer's open_questions with a reason
      dismiss_needs_agent_verdict: a "dismiss" must rest on at least one sub-agent that
                                   returned a verdict. If every agent it asked failed
                                   (error, rate limit), a dismiss is rejected; when the
                                   run cannot retry any more it is downgraded to
                                   "escalate" at low confidence (fail safe).
    """
    model_config = ConfigDict(extra="forbid")
    open_questions: Literal["off", "warn", "resolve_or_acknowledge"] = "off"
    dismiss_needs_agent_verdict: bool = False


class BudgetSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_steps: int = Field(15, ge=1, le=100)              # model turns
    max_tool_calls: int = Field(12, ge=0, le=200)
    max_tokens: int = Field(40000, ge=1000, le=2_000_000)
    max_seconds: float = Field(180, ge=5, le=3600)
    max_output_retries: int = Field(2, ge=0, le=5)        # re-prompts for an invalid final answer


class PrefetchSpec(BaseModel):
    """A read-only lookup the harness runs BEFORE the first model turn.

    Its result is placed in the first message, so the model doesn't spend turns
    choosing calls that never change. ``args`` values may use ``{alert.<field>}``
    (a field of the alert) or ``{alert_time}``; if a referenced field is missing
    the lookup is skipped. The call goes through the normal tool bus (policy gate
    and run log) but does not count against ``max_tool_calls``.
    """
    model_config = ConfigDict(extra="forbid")
    tool: str = Field(min_length=1)
    args: dict[str, str] = Field(default_factory=dict)


class AgentDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=_NAME_PATTERN)
    version: str = "1"
    description: str = Field(min_length=1, max_length=500)
    model: str = Field(min_length=1)
    runtime: Literal["loop", "custom"] = "loop"
    graph: str | None = None
    prompt: str = Field(min_length=20, max_length=20000)
    tools: ToolsSpec = Field(default_factory=ToolsSpec)
    skills: list[str] = Field(default_factory=list)
    output: Literal["verdict"] = "verdict"
    blackboard: BlackboardSpec | None = None
    budgets: BudgetSpec = Field(default_factory=BudgetSpec)
    exit_checks: ExitChecksSpec = Field(default_factory=ExitChecksSpec)
    prefetch: list[PrefetchSpec] = Field(default_factory=list)

    source_path: str = Field("", exclude=True)

    @field_validator("version", mode="before")
    @classmethod
    def _version_str(cls, v: Any) -> str:
        return str(v)

    @model_validator(mode="after")
    def _custom_needs_graph(self) -> "AgentDefinition":
        if self.runtime == "custom" and not (self.graph and ":" in self.graph):
            raise ValueError("runtime: custom needs graph: 'module:function'")
        if self.runtime == "loop" and self.graph:
            raise ValueError("graph is only allowed with runtime: custom")
        if self.exit_checks.open_questions != "off" and not (self.blackboard and self.blackboard.read):
            raise ValueError("exit_checks.open_questions needs blackboard: {read: true}")
        if not self.tools.allow_tags:
            not_allowed = [p.tool for p in self.prefetch if p.tool not in self.tools.allow]
            if not_allowed:
                raise ValueError(f"prefetch tools must also be in tools.allow: {not_allowed}")
        return self

    def tool_policy(self) -> AgentToolPolicy:
        return AgentToolPolicy.from_definition(
            agent=self.name,
            tools=self.tools.model_dump(),
            skills=self.skills,
            budgets={"max_tool_calls": self.budgets.max_tool_calls,
                     "max_seconds": self.budgets.max_seconds},
            blackboard=self.blackboard.model_dump() if self.blackboard else None,
        )


def load_definition(path: str | Path) -> AgentDefinition:
    p = Path(path)
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise DefinitionError(f"{p}: cannot read YAML: {exc}") from None
    if not isinstance(raw, dict):
        raise DefinitionError(f"{p}: must be a YAML mapping")
    try:
        defn = AgentDefinition.model_validate(raw)
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(str(x) for x in e['loc']) or '(root)'}: {e['msg']}"
                             for e in exc.errors())
        raise DefinitionError(f"{p}: {problems}") from None
    if defn.name != p.stem:
        raise DefinitionError(f"{p}: name {defn.name!r} must equal the file name {p.stem!r}")
    defn.source_path = str(p)
    return defn


def check_references(defn: AgentDefinition, models_cfg: Any = None, knowledge: Any = None,
                     registry: Any = None) -> list[str]:
    """Problems with the model profile, skills or sub-agents this agent names (empty = ok)."""
    problems: list[str] = []
    if registry is not None:
        from harness.runtime.agent_tools import tool_name

        agent_tools = {tool_name(n): n for n in registry.names()}
        wanted = [t for t in defn.tools.allow if t.startswith("ask_")]
        unknown = [t for t in wanted if t not in agent_tools]
        if unknown:
            problems.append(f"unknown sub-agent tools {unknown}; available: "
                            f"{sorted(agent_tools)}")
        if tool_name(defn.name) in wanted:
            problems.append("an agent cannot list itself as a sub-agent")
    if models_cfg is not None and defn.model not in models_cfg.profiles:
        problems.append(f"unknown model profile {defn.model!r}")
    if knowledge is not None:
        known = set(knowledge.names())
        missing = [s for s in defn.skills if s not in known]
        if missing:
            problems.append(f"unknown skills: {missing}")
    return problems
