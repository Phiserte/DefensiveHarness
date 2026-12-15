"""The generic agent loop (ReAct with native tool calling) as a LangGraph graph.

    START → agent ─tool calls─▶ tools ─▶ agent …
              │                  (each call: policy gate → ToolBus; outward → interrupt())
              ├─final text─▶ validate ─ok─▶ END
              │                 └─invalid─▶ agent (bounded retries)
              └─budget tripped─▶ finalize (one last answer, tools off) ─▶ validate ─▶ END

The LLM decides which tools to call, in what order, which skills to load and
when to stop. The graph only enforces: every call goes through the gate,
budgets, human approval for outward tools, and a checked final answer.

State is plain JSON (messages as dicts) so checkpoints can be saved and
replayed. Live objects (ToolBus, provider, RunContext) are passed in ``deps``.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from harness.models.provider import ChatMessage, ProviderError, RateLimited, ToolCall
from harness.policy.gate import RunContext
from harness.runtime import budgets
from harness.runtime.definitions import AgentDefinition
from harness.runtime.prompt import tool_data
from harness.runtime.result import parse_verdict
from harness.toolbus.bus import ToolBus

EvidenceChecker = Callable[[list[str]], "set[str] | None"]
# Open questions on this run's case: [{"ref": "bb:19", "content": "..."}], or None if unknown.
OpenQuestionsReader = Callable[[], "list[dict[str, str]] | None"]


class LoopState(TypedDict, total=False):
    messages: list[dict[str, Any]]
    steps: int                    # model turns
    tool_calls: int               # tool-call attempts (gate counts denied ones too)
    tokens: int
    last_prompt_tokens: int       # size of the most recent model call, for budget look-ahead
    last_completion_tokens: int
    retries: int                  # re-prompts for an invalid final answer
    started_at: float
    models_used: list[str]
    forced_stop: str | None       # budget reason when finalize ran
    final: dict[str, Any] | None  # the accepted VerdictPayload
    stopped_reason: str | None
    error: str | None
    evidence_checked: bool


@dataclass
class LoopDeps:
    bus: ToolBus
    provider: Any                 # harness.models.provider.ModelProvider
    ctx: RunContext
    evidence_checker: EvidenceChecker | None = None
    open_questions: OpenQuestionsReader | None = None


# --------------------------------------------------------------------------- #
# message <-> dict
# --------------------------------------------------------------------------- #


def _ms(t0: float) -> int:
    """Milliseconds since ``t0`` (a ``time.perf_counter()`` reading)."""
    return int((time.perf_counter() - t0) * 1000)


def msg_to_dict(m: ChatMessage) -> dict[str, Any]:
    d: dict[str, Any] = {"role": m.role, "content": m.content}
    if m.tool_calls:
        d["tool_calls"] = [{"id": c.id, "name": c.name, "arguments": c.arguments,
                            "raw_arguments": c.raw_arguments,
                            "arguments_error": c.arguments_error,
                            **({"extra": c.extra} if c.extra else {})} for c in m.tool_calls]
    if m.tool_call_id:
        d["tool_call_id"] = m.tool_call_id
    if m.name:
        d["name"] = m.name
    return d


def dict_to_msg(d: dict[str, Any]) -> ChatMessage:
    calls = [ToolCall(id=c["id"], name=c["name"], arguments=c.get("arguments") or {},
                      raw_arguments=c.get("raw_arguments") or "",
                      arguments_error=c.get("arguments_error"), extra=c.get("extra"))
             for c in d.get("tool_calls") or []]
    return ChatMessage(role=d["role"], content=d.get("content"), tool_calls=calls,
                       tool_call_id=d.get("tool_call_id"), name=d.get("name"))


def _last_assistant(state: LoopState) -> dict[str, Any] | None:
    for m in reversed(state.get("messages") or []):
        if m["role"] == "assistant":
            return m
    return None


def _fixed_approver(granted: bool):
    async def approver(tool: str, target_host: str, summary: str) -> bool:
        return granted
    return approver


# --------------------------------------------------------------------------- #
# graph
# --------------------------------------------------------------------------- #


def build_agent_graph(defn: AgentDefinition, deps: LoopDeps) -> StateGraph:
    """Build (not compile) the loop graph for one agent definition."""
    b = defn.budgets
    policy = deps.ctx.policy
    log = deps.ctx.runlog
    specs = deps.bus.model_specs(policy)
    spec_dicts = [asdict(t) for t in specs]
    specs_hash = hashlib.sha256(json.dumps(spec_dicts, sort_keys=True, default=str)
                                .encode()).hexdigest()[:16]
    specs_logged = False

    def _used(state: LoopState) -> dict[str, Any]:
        """Budget counters so far (logged on every node entry)."""
        started = state.get("started_at")
        return {"steps": state.get("steps", 0), "tool_calls": state.get("tool_calls", 0),
                "tokens": state.get("tokens", 0), "retries": state.get("retries", 0),
                "elapsed_s": round(time.time() - started, 1) if started else None}

    def _enter(node: str, state: LoopState) -> None:
        log.write("node", node=node, step=state.get("steps", 0), used=_used(state),
                  limits=b.model_dump(), message_count=len(state.get("messages") or []))

    def _route(src: str, dst: str, why: str, state: LoopState) -> str:
        log.write("route", **{"from": src, "to": "END" if dst == END else dst, "why": why,
                              "step": state.get("steps", 0)})
        return dst

    async def _chat(state: LoopState, messages: list[ChatMessage], *, kind: str,
                    tool_choice: str = "auto") -> tuple[dict[str, Any], dict[str, Any] | None]:
        """One model call. Returns (state update, assistant message dict or None on error)."""
        nonlocal specs_logged
        step = state.get("steps", 0) + 1
        # The exact context sent to the model, every time.
        req: dict[str, Any] = {"step": step, "kind": kind, "tool_choice": tool_choice,
                               "message_count": len(messages),
                               "messages": [msg_to_dict(m) for m in messages],
                               "tools_count": len(specs), "tools_hash": specs_hash}
        if not specs_logged:
            req["tools"] = spec_dicts          # full definitions once; hash identifies them after
            specs_logged = True
        log.write("llm_request", **req)
        t0 = time.perf_counter()
        try:
            res = await deps.provider.chat(messages, tools=specs or None, tool_choice=tool_choice)
        except RateLimited as exc:
            log.write("run_error", step=step, stopped_reason="rate_limited", error=str(exc),
                      duration_ms=_ms(t0), waited_s=getattr(exc, "waited_s", 0.0))
            return {"stopped_reason": "rate_limited", "error": str(exc)[:1500], "steps": step}, None
        except ProviderError as exc:
            log.write("run_error", step=step, stopped_reason="error",
                      error=f"{type(exc).__name__}: {exc}", duration_ms=_ms(t0),
                      waited_s=getattr(exc, "waited_s", 0.0))
            return {"stopped_reason": "error", "error": f"{type(exc).__name__}: {str(exc)[:400]}",
                    "steps": step}, None

        tokens = state.get("tokens", 0) + res.usage.total_tokens
        models = list(dict.fromkeys([*(state.get("models_used") or []), res.model]))
        log.write("llm_response", step=step, kind=kind, model=res.model,
                  response_id=res.response_id,
                  finish_reason=res.finish_reason, raw_finish_reason=res.raw_finish_reason,
                  attempts=res.attempts, duration_ms=_ms(t0), waited_s=res.waited_s,
                  tokens={"prompt": res.usage.prompt_tokens,
                          "completion": res.usage.completion_tokens,
                          "cached": res.usage.cached_tokens, "run_total": tokens},
                  cost=res.usage.cost,
                  reasoning=res.reasoning,
                  tool_calls=[{"id": c.id, "name": c.name, "arguments": c.arguments,
                               "raw_arguments": c.raw_arguments,
                               "arguments_error": c.arguments_error} for c in res.tool_calls],
                  text=res.text)
        return ({"steps": step, "tokens": tokens, "models_used": models,
                 "last_prompt_tokens": res.usage.prompt_tokens,
                 "last_completion_tokens": res.usage.completion_tokens},
                msg_to_dict(res.as_assistant_message()))

    mode = defn.exit_checks.open_questions

    def _unhandled_questions(payload: Any) -> list[dict[str, Any]]:
        """Open board questions the answer may not leave as they are.

        A question is unhandled if it is neither resolved nor listed in
        open_questions, or if it is BLOCKING and was listed without any agent
        having been asked since it was posted (listing it is then a shortcut).
        """
        if mode == "off" or payload is None or deps.open_questions is None:
            return []
        try:
            open_qs = deps.open_questions()
        except Exception as exc:  # board unreadable: log it; don't block the run on it
            log.write("validation_warning", check="open_questions", error=str(exc)[:300])
            return []
        acked = payload.acknowledged_refs()
        out = []
        for q in open_qs or []:
            if q.get("blocking") and not q.get("delegated"):
                out.append({**q, "why": "blocking: an agent must work on it first"})
            elif q["ref"] not in acked:
                out.append({**q, "why": "not settled and not listed"})
        return out

    # ---- nodes ----------------------------------------------------------------

    async def agent(state: LoopState) -> dict[str, Any]:
        _enter("agent", state)
        messages = [dict_to_msg(m) for m in state["messages"]]
        # Transient budget hint (not stored in history).
        messages.append(ChatMessage.user(budgets.remaining_text(state, b)))
        update, reply = await _chat(state, messages, kind="turn")
        if reply is not None:
            update["messages"] = [*state["messages"], reply]
        return update

    async def tools(state: LoopState) -> dict[str, Any]:
        _enter("tools", state)
        last = _last_assistant(state) or {}
        calls = last.get("tool_calls") or []
        deps.ctx.tool_calls = state.get("tool_calls", 0)
        # For sub-agent tools: what this run has used and must keep for itself.
        deps.ctx.tokens_used = state.get("tokens", 0)
        deps.ctx.reserve_tokens = budgets.reserve_tokens(state)
        deps.ctx.child_tokens = 0

        # Ask for every needed approval BEFORE running anything: on resume
        # LangGraph re-runs this node, and no tool may run twice.
        decisions: dict[str, bool] = {}
        for c in calls:
            if not c.get("arguments_error") and deps.bus.needs_approval(c["name"], policy):
                answer = interrupt({"tool": c["name"], "arguments": c.get("arguments") or {},
                                    "server": (deps.bus.get(c["name"]).server
                                               if deps.bus.get(c["name"]) else None),
                                    "agent": policy.agent})
                decisions[c["id"]] = bool(answer)

        new_msgs: list[dict[str, Any]] = []
        for c in calls:
            if c.get("arguments_error"):
                deps.ctx.tool_calls += 1
                log.write("tool_denied", tool=c["name"], decision="deny", rule="arguments",
                          reason=c["arguments_error"], step=state.get("steps", 0))
                content = tool_data(c["name"], {"ok": False, "error":
                                    f"arguments were not valid JSON: {c['arguments_error']}"})
            else:
                approver = _fixed_approver(decisions[c["id"]]) if c["id"] in decisions else None
                result = await deps.bus.call(c["name"], c.get("arguments") or {}, deps.ctx,
                                             approver=approver)
                content = tool_data(c["name"], result)
            new_msgs.append(msg_to_dict(ChatMessage.tool_result(c["id"], content, name=c["name"])))

        # Sub-agents' tokens count toward this run's budget (nested budgets).
        return {"messages": [*state["messages"], *new_msgs], "tool_calls": deps.ctx.tool_calls,
                "tokens": state.get("tokens", 0) + deps.ctx.child_tokens}

    async def validate(state: LoopState) -> dict[str, Any]:
        _enter("validate", state)
        last = _last_assistant(state) or {}
        payload, problems = parse_verdict(last.get("content"))
        checked = False
        if payload is not None and deps.evidence_checker is not None:
            ids = payload.evidence_ids()
            existing = deps.evidence_checker(ids) if ids else set()
            if existing is not None:
                checked = True
                missing = [i for i in ids if i not in existing]
                if missing:
                    problems.append(f"these evidence_ids do not exist in the event store: {missing[:20]}")

        forced = state.get("forced_stop")
        guard = None
        if (payload is not None and defn.exit_checks.dismiss_needs_agent_verdict
                and payload.verdict == "dismiss" and not deps.ctx.subagent_verdicts):
            if not forced and state.get("retries", 0) < b.max_output_retries:
                guard = "rejected"
                problems.append(
                    "a dismiss needs at least one agent verdict, and none of the agents you "
                    "asked returned one (they failed or were not asked). Ask an agent again, "
                    "or answer escalate with low confidence and say what was not checked.")
            else:           # no retry left: fail safe instead of accepting an unbacked dismiss
                guard = "downgraded"
                note = ("[guard] Downgraded from dismiss: no agent returned a verdict, so the "
                        "alert was not investigated. ")
                payload = payload.model_copy(update={
                    "verdict": "escalate", "confidence": min(payload.confidence, 0.3),
                    "summary": (note + payload.summary)[:4000]})
        unhandled = _unhandled_questions(payload)
        if unhandled:
            listing = "; ".join(f"{q['ref']} [{q['why']}] \"{q['content'][:160]}\""
                                for q in unhandled[:10])
            # A budget-forced answer can't do more work: accept it, but log the gap.
            if mode == "resolve_or_acknowledge" and not forced:
                problems.append(
                    f"{len(unhandled)} open question(s) on the case still need handling: "
                    f"{listing}. Ask the agent best placed to settle them (quote the refs in its "
                    "task). Only after an agent has tried may a question be listed in "
                    "open_questions with why_unresolved and lower confidence.")
        log.write("validation", step=state.get("steps", 0), ok=not problems, problems=problems,
                  evidence_checked=checked, dismiss_guard=guard,
                  open_questions_unhandled=[q["ref"] for q in unhandled] or None,
                  verdict=payload.verdict if payload else None)

        if not problems and payload is not None:
            return {"final": payload.model_dump(), "evidence_checked": checked,
                    "stopped_reason": "budget" if forced else "done"}

        retries = state.get("retries", 0)
        if not forced and retries < b.max_output_retries:
            fix = ("Your final answer was rejected:\n- " + "\n- ".join(problems) +
                   "\nYou may call tools (to check evidence ids, or to settle open "
                   "questions), then reply with ONLY the corrected JSON object.")
            return {"messages": [*state["messages"], msg_to_dict(ChatMessage.user(fix))],
                    "retries": retries + 1}

        update: dict[str, Any] = {"stopped_reason": "budget" if forced else "error",
                                  "error": "invalid final answer: " + "; ".join(problems)[:800],
                                  "evidence_checked": checked}
        if payload is not None:        # keep the parsed answer, flagged by `error`
            update["final"] = payload.model_dump()
        return update

    async def finalize(state: LoopState) -> dict[str, Any]:
        _enter("finalize", state)
        reason = budgets.exceeded(state, b) or "budget"
        log.write("budget_trip", step=state.get("steps", 0), budget=reason,
                  tool_calls=state.get("tool_calls", 0), tokens=state.get("tokens", 0))
        msgs = list(state["messages"])
        last = msgs[-1] if msgs else {}
        for c in (last.get("tool_calls") or []) if last.get("role") == "assistant" else []:
            msgs.append(msg_to_dict(ChatMessage.tool_result(
                c["id"], tool_data(c["name"], {"ok": False, "error": "not run: budget exhausted"}),
                name=c["name"])))
        msgs.append(msg_to_dict(ChatMessage.user(
            f"Budget exhausted ({reason}). Do not call tools. Give your final JSON answer now, "
            "based only on what you found; say in the summary that the investigation was cut short.")))
        update, reply = await _chat(state, [dict_to_msg(m) for m in msgs], kind="finalize",
                                    tool_choice="none")
        update["forced_stop"] = reason
        update["messages"] = [*msgs, reply] if reply is not None else msgs
        return update

    # ---- routing --------------------------------------------------------------

    def after_agent(state: LoopState) -> str:
        if state.get("stopped_reason"):
            return _route("agent", END, f"stopped: {state.get('stopped_reason')}", state)
        last = _last_assistant(state) or {}
        if last.get("tool_calls"):
            names = ",".join(c["name"] for c in last["tool_calls"])
            over = budgets.exceeded(state, b)
            if over:
                return _route("agent", "finalize", f"wants tools ({names}) but budget hit: {over}",
                              state)
            return _route("agent", "tools", f"model requested tools: {names}", state)
        return _route("agent", "validate", "model gave a final answer (no tool calls)", state)

    def after_tools(state: LoopState) -> str:
        over = budgets.exceeded(state, b)
        if over:
            return _route("tools", "finalize", f"budget hit: {over}", state)
        return _route("tools", "agent", "tool results returned to the model", state)

    def after_validate(state: LoopState) -> str:
        if state.get("final") is not None or state.get("stopped_reason"):
            return _route("validate", END, f"finished: {state.get('stopped_reason')}", state)
        over = budgets.exceeded(state, b)
        if over:
            return _route("validate", "finalize", f"answer rejected and budget hit: {over}", state)
        return _route("validate", "agent",
                      f"answer rejected, retry {state.get('retries', 0)}/{b.max_output_retries}",
                      state)

    def after_finalize(state: LoopState) -> str:
        if state.get("stopped_reason"):
            return _route("finalize", END, f"stopped: {state.get('stopped_reason')}", state)
        return _route("finalize", "validate", "forced final answer produced", state)

    g = StateGraph(LoopState)
    g.add_node("agent", agent)
    g.add_node("tools", tools)
    g.add_node("validate", validate)
    g.add_node("finalize", finalize)
    g.add_edge(START, "agent")
    g.add_conditional_edges("agent", after_agent, ["tools", "validate", "finalize", END])
    g.add_conditional_edges("tools", after_tools, ["agent", "finalize"])
    g.add_conditional_edges("validate", after_validate, ["agent", "finalize", END])
    g.add_conditional_edges("finalize", after_finalize, ["validate", END])
    return g
