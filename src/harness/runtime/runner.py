"""Run one agent on one alert: wire everything up, run the graph, return AgentResult.

    result = await run_agent("soc-investigator", {"rule": "...", "entity": "..."})

Steps:
1. Load the agent registry, model profiles and skills; build the ToolBus catalog
   (servers that are down are logged and skipped), the case blackboard, and the
   agents-as-tools (``ask_<agent>``). This environment is shared by the run and
   any sub-agent runs it starts.
2. Per run (top-level or sub-agent): check the definition, create the run id,
   detailed run log (data/runs/<run_id>.jsonl) and RunContext.
3. Run the LangGraph loop with a SQLite checkpointer (data/checkpoints.db).
   When an outward tool needs approval the graph pauses (interrupt); the
   ``approve`` mode answers ("cli" asks on the terminal, "deny" refuses) and
   the run resumes from the checkpoint. Sub-agents always use "deny".
4. Build the AgentResult from the final state and write ``run_end``.
   If the agent uses the case blackboard, its accepted verdict is also recorded
   there as a ``decision`` entry, so the next agent on the case sees it.

Every run belongs to a case (``case_id``). Pass an existing case id to have a
second agent continue on the same blackboard; otherwise a new case is opened.
Sub-agents always join their caller's case.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.runtime.result import Actor, AgentResult, Finding, OpenQuestion

DEFAULT_CHECKPOINTS = Path(__file__).resolve().parents[3] / "data" / "checkpoints.db"
DEFAULT_BLACKBOARD = Path(__file__).resolve().parents[3] / "data" / "blackboard.db"


class RunSetupError(RuntimeError):
    """The run could not start (bad agent, config, or catalog)."""


def _evidence_checker(servers_config: str | Path | None):
    """Read-only lookup of event ids in the local store, or None if there is no store."""
    from harness.db import database_url
    from harness.ingest.store import TelemetryStore
    from harness.mcp_servers.common import load_servers_config

    target: Any = database_url()            # Postgres when configured, else the SQLite file
    if target is None:
        target = load_servers_config(servers_config).store_path
        if not Path(target).is_file():
            return None
    store = TelemetryStore(target, read_only=True)

    def check(ids: list[str]) -> set[str] | None:
        try:
            return store.existing_event_ids(ids)
        except Exception:
            return None
    return check


async def _ask(mode: str, request: dict[str, Any]) -> bool:
    from harness.policy.approval import auto_deny, cli_approver

    approver = cli_approver if mode == "cli" else auto_deny
    target = str((request.get("arguments") or {}).get("target_host", "")) or "(no target)"
    summary = f"agent {request.get('agent')} wants {request.get('tool')} " \
              f"via {request.get('server')} with {request.get('arguments')}"
    try:
        return bool(await approver(tool=str(request.get("tool")), target_host=target,
                                   summary=summary[:500]))
    except Exception:
        return False


@dataclass
class RunEnv:
    """Everything one top-level run and its sub-agent runs share."""
    registry: Any
    models: Any
    knowledge: Any
    bus: Any
    board: Any
    evidence_checker: Any
    saver: Any = None
    server_errors: dict[str, str] = field(default_factory=dict)
    echo: bool = True


async def run_agent(name: str, alert: dict[str, Any], *, approve: str = "deny",
                    agents_dir: str | Path | None = None,
                    servers_config: str | Path | None = None,
                    models_config: str | Path | None = None,
                    checkpoints: str | Path | None = None,
                    blackboard: str | Path | None = None,
                    case_id: str | None = None,
                    echo: bool = True) -> AgentResult:
    from harness.blackboard import Blackboard
    from harness.db import database_url
    from harness.models.config import load_models
    from harness.models.provider import ProviderError
    from harness.runtime.registry import AgentRegistry
    from harness.skills.knowledge import KnowledgeCatalog
    from harness.toolbus.bus import ToolBus

    # 1. shared environment
    registry = AgentRegistry(agents_dir)
    try:
        registry.get(name)
    except KeyError as exc:
        raise RunSetupError(str(exc)) from None
    try:
        models = load_models(models_config)
    except ProviderError as exc:
        raise RunSetupError(f"models config: {exc}") from None
    evidence_checker = _evidence_checker(servers_config)
    db_url = database_url()                 # one Postgres database for everything, if set
    board = Blackboard(Path(blackboard) if blackboard else (db_url or DEFAULT_BLACKBOARD),
                       evidence_checker=evidence_checker)
    if case_id and not board.case_exists(case_id):
        raise RunSetupError(f"unknown case {case_id!r}")
    knowledge = KnowledgeCatalog()
    bus = ToolBus.from_config(servers_config, knowledge=knowledge, blackboard=board)
    env = RunEnv(registry=registry, models=models, knowledge=knowledge, bus=bus, board=board,
                 evidence_checker=evidence_checker, echo=echo)
    await prepare_env(env)

    if db_url and not checkpoints:
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

        async with AsyncPostgresSaver.from_conn_string(db_url) as saver:
            await saver.setup()             # creates the checkpoint tables if missing
            env.saver = saver
            return await run_in_env(env, name, alert, case_id=case_id, approve=approve)

    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    ckpt = Path(checkpoints) if checkpoints else DEFAULT_CHECKPOINTS
    ckpt.parent.mkdir(parents=True, exist_ok=True)
    async with AsyncSqliteSaver.from_conn_string(str(ckpt)) as saver:
        env.saver = saver
        return await run_in_env(env, name, alert, case_id=case_id, approve=approve)


async def prepare_env(env: RunEnv) -> None:
    """Register the agents-as-tools and build the tool catalog."""
    from harness.runtime.agent_tools import agent_tools
    from harness.toolbus.bus import ToolBusError

    async def spawn(agent: str, task: str, parent: Any, max_tokens: int | None,
                    max_seconds: float | None) -> AgentResult:
        return await _run(env, agent, parent.alert or {}, case_id=parent.case_id,
                          approve="deny", task=task, parent=parent,
                          max_tokens=max_tokens, max_seconds=max_seconds)

    try:
        env.bus.add_builtins(agent_tools(env.registry, spawn))
        env.server_errors = await env.bus.refresh()
    except ToolBusError as exc:
        raise RunSetupError(str(exc)) from None


async def run_in_env(env: RunEnv, name: str, alert: dict[str, Any], *,
                     case_id: str | None = None, approve: str = "deny") -> AgentResult:
    """A top-level run in a prepared environment (opens a case if none is given)."""
    if case_id and not env.board.case_exists(case_id):
        raise RunSetupError(f"unknown case {case_id!r}")
    return await _run(env, name, alert, case_id=case_id or env.board.open_case(alert),
                      approve=approve)


async def _run(env: RunEnv, name: str, alert: dict[str, Any], *, case_id: str,
               approve: str, task: str = "", parent: Any = None,
               max_tokens: int | None = None, max_seconds: float | None = None) -> AgentResult:
    """One agent run (top-level, or a sub-agent when ``parent`` is given)."""
    from langgraph.errors import GraphRecursionError
    from langgraph.types import Command

    from harness.blackboard import digest
    from harness.models.provider import ProviderError
    from harness.policy.gate import RunContext
    from harness.runtime import budgets as _b
    from harness.runtime.definitions import check_references
    from harness.runtime.graph import LoopDeps
    from harness.runtime.prompt import alert_message, system_prompt
    from harness.tracing.runlog import RunLog

    # 2. definition, budgets (capped by the caller), model
    try:
        defn = env.registry.get(name)
    except KeyError as exc:
        raise RunSetupError(str(exc)) from None
    problems = check_references(defn, env.models, env.knowledge, env.registry)
    if problems:
        raise RunSetupError(f"agent {name!r}: " + "; ".join(problems))
    caps: dict[str, Any] = {}
    if max_tokens is not None and max_tokens < defn.budgets.max_tokens:
        caps["max_tokens"] = int(max_tokens)
    if max_seconds is not None and max_seconds < defn.budgets.max_seconds:
        caps["max_seconds"] = float(max_seconds)
    if caps:
        defn = defn.model_copy(update={"budgets": defn.budgets.model_copy(update=caps)})
    try:
        provider = env.models.provider_for(defn.model)
    except ProviderError as exc:
        raise RunSetupError(f"model profile {defn.model!r}: {exc}") from None

    # run context + log
    run_id = time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
    runlog = RunLog.for_run(run_id, detail=True, echo=env.echo)
    if parent is not None:
        runlog.label = f"run {name}"
    policy = defn.tool_policy()
    ctx = RunContext(policy=policy, run_id=run_id, runlog=runlog, case_id=case_id,
                     agent_version=defn.version, alert=alert,
                     depth=(parent.depth + 1) if parent is not None else 0,
                     token_limit=defn.budgets.max_tokens)
    bus = env.bus
    visible = [t.name for t in bus.tools_for(policy)]
    missing_tools = sorted(set(defn.tools.allow) - set(t.name for t in bus.catalog()))
    sys_prompt = system_prompt(defn, env.knowledge.catalog_text(defn.skills) if defn.skills else "")
    board_digest = digest(env.board, case_id) if defn.blackboard else ""
    runlog.write("run_start", agent=defn.name, agent_version=defn.version, model=defn.model,
                 case_id=case_id, board_digest=board_digest, alert=alert,
                 parent_run_id=parent.run_id if parent is not None else None,
                 parent_agent=parent.policy.agent if parent is not None else None,
                 task=task or None, budget_caps=caps or None,
                 visible_tools=visible, missing_tools=missing_tools,
                 server_errors=env.server_errors, skills=defn.skills,
                 budgets=defn.budgets.model_dump(), system_prompt=sys_prompt)
    if not visible:
        await provider.aclose()
        raise RunSetupError(f"agent {name!r} has no usable tools (servers down? "
                            f"errors: {env.server_errors})")

    def open_questions() -> list[dict[str, Any]]:
        # "delegated": an agent was started by this run after the question was posted,
        # i.e. someone was given the chance to work on it.
        return [{"ref": f"bb:{e.id}", "content": e.content, "blocking": e.blocking,
                 "delegated": any(t > e.ts for t in ctx.subagent_started)}
                for e in env.board.read(case_id, kinds=["question"]) if e.resolved_by is None]

    deps = LoopDeps(bus=bus, provider=provider, ctx=ctx, evidence_checker=env.evidence_checker,
                    open_questions=open_questions if defn.blackboard else None)
    prefetched = ""
    if defn.prefetch:
        from harness.runtime.prefetch import format_prefetched, run_prefetch
        prefetched = format_prefetched(await run_prefetch(bus, ctx, defn.prefetch, alert))
    first = alert_message(alert, case_id if defn.blackboard else None, board_digest,
                          task=task, requested_by=parent.policy.agent if parent is not None else "",
                          prefetched=prefetched)
    initial = {
        "messages": [{"role": "system", "content": sys_prompt},
                     {"role": "user", "content": first}],
        "steps": 0, "tool_calls": 0, "tokens": 0, "retries": 0,
        "started_at": time.time(), "models_used": [], "forced_stop": None,
        "final": None, "stopped_reason": None, "error": None, "evidence_checked": False,
    }

    # 3. run the graph
    config = {"configurable": {"thread_id": run_id},
              "recursion_limit": defn.budgets.max_steps * 3 + 20}
    state: dict[str, Any] = dict(initial)
    try:
        app = env.registry.graph_builder(defn)(defn, deps).compile(checkpointer=env.saver)
        await app.ainvoke(initial, config)
        while True:
            snap = await app.aget_state(config)
            state = dict(snap.values or {})
            pending = list(getattr(snap, "interrupts", ()) or ())
            if not pending:
                break
            request = pending[0].value if isinstance(pending[0].value, dict) else {}
            runlog.write("approval_requested", tool=request.get("tool"),
                         arguments=request.get("arguments"), server=request.get("server"))
            granted = await _ask(approve, request)
            runlog.write("approval_answered", tool=request.get("tool"), granted=granted,
                         mode=approve)
            await app.ainvoke(Command(resume=granted), config)
    except GraphRecursionError:
        state["stopped_reason"], state["error"] = "error", "graph step limit reached"
    except Exception as exc:  # never lose the run log on an unexpected failure
        state["stopped_reason"] = "error"
        state["error"] = f"{type(exc).__name__}: {str(exc)[:400]}"
        runlog.write("run_error", stopped_reason="error", error=state["error"])
    finally:
        await provider.aclose()

    # 4. result
    final = state.get("final") or {}
    result = AgentResult(
        agent=defn.name, run_id=run_id, case_id=case_id,
        verdict=final.get("verdict"), summary=final.get("summary", ""),
        findings=[Finding(**f) for f in final.get("findings") or []],
        actor=Actor(**final["actor"]) if final.get("actor") else None,
        confidence=final.get("confidence"),
        open_questions=[OpenQuestion(**q) for q in final.get("open_questions") or []],
        stopped_reason=state.get("stopped_reason") or "error",
        error=state.get("error") or (None if final else "run ended without a final answer"),
        evidence_checked=bool(state.get("evidence_checked")),
        steps=int(state.get("steps", 0)), tool_calls=int(state.get("tool_calls", 0)),
        tokens=int(state.get("tokens", 0)), seconds=round(_b.elapsed(state), 1),
        models_used=list(state.get("models_used") or []), runlog=str(runlog.path),
        parent_run_id=parent.run_id if parent is not None else None,
        subagent_runs=list(ctx.subagent_runs),
    )
    if defn.blackboard is not None:
        record_decision(env.board, result, author=f"{defn.name}@{defn.version}", runlog=runlog)
    runlog.write("run_end", **result.model_dump())
    if parent is not None:
        parent.subagent_runs.append(run_id)
    return result


def record_decision(board: Any, result: AgentResult, *, author: str, runlog: Any) -> None:
    """Put an accepted verdict on the case board as a ``decision`` entry.

    Only clean verdicts are recorded (not runs that ended with an error). The
    evidence is what the verdict cited, which validation already checked.
    """
    from harness.blackboard import BlackboardError, NewEntry

    if not (result.case_id and result.verdict and result.error is None
            and result.confidence is not None):
        return
    evidence = list(dict.fromkeys(
        [i for f in result.findings for i in f.evidence_ids] +
        (result.actor.evidence_ids if result.actor else [])))[:50]
    try:
        written = board.write(result.case_id, [NewEntry(
            kind="decision", content=f"{result.verdict}: {result.summary}"[:2000],
            evidence_ids=evidence, confidence=result.confidence)],
            author=author, run_id=result.run_id, provenance="model")
        runlog.write("blackboard_decision", case_id=result.case_id,
                     ref=f"bb:{written[0].id}", verdict=result.verdict)
    except BlackboardError as exc:
        runlog.write("blackboard_decision", case_id=result.case_id, error=str(exc)[:300])
