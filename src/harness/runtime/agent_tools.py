"""Agents as tools: lets a supervisor agent call other agents (plan sections 2 and 8).

Every agent in the registry becomes a built-in tool ``ask_<name>`` (dashes become
underscores: model APIs don't allow ``:`` in tool names). An agent can call it
only if the tool is named explicitly in its ``tools.allow`` list.

Calling the tool runs the other agent as its own full run (own run id, run log,
checkpoint thread, tools and gate) on the SAME case, so its findings land on the
shared blackboard. The caller gets back a short result: verdict, summary,
findings, actor.

Rules, enforced here in code:
- Depth 1: a sub-agent can't call agents (no chains, no recursion).
- An agent can't call itself, and each sub-agent at most ``MAX_CALLS_PER_AGENT``
  times per run.
- Nested budgets: the sub-agent's token and time limits are capped by what the
  caller has left (minus what the caller must keep for its own next turn and
  answer), and the sub-agent's tokens are added to the caller's total.
- Sub-agents run with approvals auto-denied.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from harness.mcp_servers.common import error_envelope
from harness.toolbus.envelope import ToolInfo

if TYPE_CHECKING:
    from harness.policy.gate import RunContext
    from harness.runtime.registry import AgentRegistry
    from harness.runtime.result import AgentResult

MAX_DEPTH = 1
MAX_CALLS_PER_AGENT = 2
MIN_CHILD_TOKENS = 8000        # below this a sub-agent can't do useful work
MIN_CHILD_SECONDS = 20.0
TIME_MARGIN_S = 15.0           # the caller keeps this much time for itself
MAX_TASK_CHARS = 1000

# spawn(agent, task, parent_ctx, max_tokens, max_seconds) -> AgentResult
Spawn = Callable[[str, str, "RunContext", int | None, float | None], Awaitable["AgentResult"]]
Handler = Callable[[dict[str, Any], "RunContext"], Awaitable[dict[str, Any]]]


def tool_name(agent: str) -> str:
    return "ask_" + agent.replace("-", "_")


def _schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "task": {"type": "string", "maxLength": MAX_TASK_CHARS,
                     "description": "What you want this agent to focus on (optional). "
                                    "E.g. an open question from the blackboard."},
        },
        "additionalProperties": False,
    }


def agent_tools(registry: "AgentRegistry", spawn: Spawn) -> dict[str, tuple[ToolInfo, Handler]]:
    tools: dict[str, tuple[ToolInfo, Handler]] = {}
    for name in registry.names():
        defn = registry.get(name)
        b = defn.budgets
        info = ToolInfo(
            name=tool_name(name),
            description=(f"Ask the {name} agent to work on this case. {defn.description.strip()} "
                         f"It runs its own investigation (up to {b.max_tool_calls} tool calls), "
                         "writes what it finds to the shared case blackboard, and returns its "
                         "verdict, summary, findings and actor. Its tokens count toward your "
                         "budget.")[:1000],
            input_schema=_schema(), server="builtin", read_only=False, escalation="none",
            requires_target=False, tags=("builtin", "agent"), kind="builtin",
            version=str(defn.version),
        )
        tools[info.name] = (info, _make_handler(name, spawn))
    return tools


def _make_handler(agent: str, spawn: Spawn) -> Handler:
    source = f"agent:{agent}"

    async def handler(args: dict[str, Any], ctx: "RunContext") -> dict[str, Any]:
        if ctx.depth >= MAX_DEPTH:
            return error_envelope("sub-agents cannot call other agents", source=source)
        if agent == ctx.policy.agent:
            return error_envelope("an agent cannot call itself", source=source)
        if not ctx.case_id:
            return error_envelope("this run has no case; sub-agents need one", source=source)
        used = ctx.subagent_calls.get(agent, 0)
        if used >= MAX_CALLS_PER_AGENT:
            return error_envelope(f"{agent} was already called {used} times in this run "
                                  f"(limit {MAX_CALLS_PER_AGENT}); use what it wrote on the "
                                  "blackboard", source=source)

        max_tokens: int | None = None
        if ctx.token_limit is not None:
            max_tokens = (ctx.token_limit - ctx.tokens_used - ctx.child_tokens
                          - ctx.reserve_tokens)
            if max_tokens < MIN_CHILD_TOKENS:
                return error_envelope(
                    f"not enough token budget left to run {agent} (~{max(0, max_tokens)} "
                    f"available, needs {MIN_CHILD_TOKENS}); give your final answer",
                    source=source)
        max_seconds: float | None = None
        if ctx.policy.budgets.max_seconds is not None:
            max_seconds = ctx.policy.budgets.max_seconds - ctx.elapsed() - TIME_MARGIN_S
            if max_seconds < MIN_CHILD_SECONDS:
                return error_envelope(f"not enough time left to run {agent}; give your final "
                                      "answer", source=source)

        task = str(args.get("task") or "").strip()[:MAX_TASK_CHARS]
        ctx.subagent_calls[agent] = used + 1
        ctx.subagent_started.append(time.time())    # wall clock, comparable with board entry ts
        ctx.runlog.write("subagent_start", subagent=agent, task=task, max_tokens=max_tokens,
                         max_seconds=max_seconds, call=used + 1)
        try:
            result = await spawn(agent, task, ctx, max_tokens, max_seconds)
        except Exception as exc:          # a sub-agent failure is an answer, not a crash
            ctx.runlog.write("subagent_end", subagent=agent, ok=False,
                             error=f"{type(exc).__name__}: {str(exc)[:200]}")
            return error_envelope(f"{agent} could not run: {type(exc).__name__}: "
                                  f"{str(exc)[:200]}", source=source)

        ctx.child_tokens += result.tokens
        ctx.runlog.write("subagent_end", subagent=agent, child_run_id=result.run_id,
                         verdict=result.verdict, stopped_reason=result.stopped_reason,
                         tokens=result.tokens, tool_calls=result.tool_calls,
                         error=result.error)
        if result.verdict is not None:
            ctx.subagent_verdicts.append(result.verdict)
        if result.verdict is None:
            return error_envelope(
                f"{agent} ended without a verdict (stopped: {result.stopped_reason}; "
                f"{result.error or 'no error text'}; run {result.run_id}). Anything it wrote "
                "is on the blackboard.", source=source)
        data = {
            "agent": agent, "run_id": result.run_id, "verdict": result.verdict,
            "confidence": result.confidence, "summary": result.summary,
            "findings": [f.model_dump() for f in result.findings[:15]],
            "actor": result.actor.model_dump() if result.actor else None,
            "stopped_reason": result.stopped_reason,
            "note": ("cut short by budget; treat as partial" if result.stopped_reason == "budget"
                     else None),
            "tokens": result.tokens, "tool_calls": result.tool_calls,
        }
        return {"ok": True, "data": data, "findings": [], "source": source,
                "truncated": False, "error": None}

    return handler
