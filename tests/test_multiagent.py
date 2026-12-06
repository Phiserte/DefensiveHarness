"""Phase 6: agents as tools (supervisor → triage → investigator), with scripted models."""

import asyncio
import json

import pytest

from harness.blackboard import Blackboard
from harness.models.provider import ChatResult, ToolCall, Usage
from harness.policy.gate import AgentToolPolicy, Budgets, RunContext
from harness.runtime.agent_tools import MAX_CALLS_PER_AGENT, MIN_CHILD_TOKENS, agent_tools
from harness.runtime.definitions import check_references
from harness.runtime.registry import AgentRegistry
from harness.runtime.result import AgentResult
from harness.runtime.runner import RunEnv, prepare_env, run_in_env
from harness.skills.knowledge import KnowledgeCatalog
from harness.toolbus.bus import ToolBus

REAL_IDS = {"ev-1", "ev-2", "ev-3"}


def checker(ids):
    return {i for i in ids if i in REAL_IDS}


# ---- scripted models ---------------------------------------------------------


class Script:
    """One queue of replies shared by every agent: runs are strictly sequential."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []                  # (agent, messages) per model call


class ScriptedProvider:
    def __init__(self, script):
        self.script = script

    @property
    def name(self):
        return "scripted"

    async def chat(self, messages, tools=None, tool_choice="auto"):
        system = messages[0].content or ""
        agent = ("supervisor" if "SOC lead" in system else
                 "triage" if "triage analyst" in system else "investigator")
        self.script.calls.append((agent, messages, [t.name for t in tools or []]))
        return self.script.replies.pop(0)

    async def aclose(self):
        pass


class FakeModels:
    def __init__(self, script):
        self.script = script
        self.profiles = {"reasoning-free": object()}

    def provider_for(self, profile):
        return ScriptedProvider(self.script)


def call(name, **args):
    return ChatResult(text=None, tool_calls=[ToolCall(id=f"c-{name}", name=name, arguments=args)],
                      finish_reason="tool_calls", model="scripted",
                      usage=Usage(prompt_tokens=100, completion_tokens=20))


def answer(verdict, ids, conf=0.9, summary="summary", open_questions=None):
    body = {"verdict": verdict, "summary": summary, "confidence": conf, "actor": None,
            "findings": [{"detail": "d", "evidence_ids": ids, "confidence": conf}]}
    if open_questions is not None:
        body["open_questions"] = open_questions
    return ChatResult(text=json.dumps(body), tool_calls=[], finish_reason="stop", model="scripted",
                      usage=Usage(prompt_tokens=100, completion_tokens=20))


@pytest.fixture
def env(tmp_path, monkeypatch):
    from langgraph.checkpoint.memory import MemorySaver

    import harness.tracing.runlog as runlog
    monkeypatch.setattr(runlog, "DEFAULT_RUNS_DIR", tmp_path / "runs")

    def make(replies):
        script = Script(replies)
        board = Blackboard(tmp_path / "bb.db", evidence_checker=checker)
        knowledge = KnowledgeCatalog()
        e = RunEnv(registry=AgentRegistry(), models=FakeModels(script), knowledge=knowledge,
                   bus=ToolBus({}, knowledge=knowledge, blackboard=board), board=board,
                   evidence_checker=checker, saver=MemorySaver(), echo=False)
        asyncio.run(prepare_env(e))
        return e, script
    return make


ALERT = {"rule": "ssm-secret-read", "entity": "arn:aws:sts::1:assumed-role/soc-lab-RoleB/s"}


# ---- the whole flow ------------------------------------------------------------


def test_supervisor_runs_triage_then_investigator_on_one_board(env):
    e, script = env([
        call("ask_soc_triage", task="first look"),                                   # supervisor
        call("bb_write", entries=[                                                   # triage
            {"kind": "finding", "content": "RoleB read the lab secret",
             "evidence_ids": ["ev-1"], "confidence": 0.8},
            {"kind": "question", "content": "Who is behind RoleB?"}]),
        answer("escalate", ["ev-1"], 0.7),                                           # triage
        call("ask_soc_investigator", task="answer bb:2"),                            # supervisor
        call("bb_write", entries=[                                                   # investigator
            {"kind": "actor", "content": "root=user/soc-lab-baseline via RoleA",
             "evidence_ids": ["ev-1", "ev-2"], "confidence": 0.9, "answers": "bb:2"}]),
        answer("urgent", ["ev-1", "ev-2"]),                                          # investigator
        call("bb_read"),                                                             # supervisor
        answer("urgent", ["ev-1", "ev-2"], summary="secret read via role chain"),    # supervisor
    ])
    result = asyncio.run(run_in_env(e, "soc-supervisor", ALERT))

    assert result.verdict == "urgent" and result.stopped_reason == "done", result.error
    assert len(result.subagent_runs) == 2
    # the order the model chose, and who made each call
    assert [a for a, _, _ in script.calls] == ["supervisor", "triage", "triage", "supervisor",
                                              "investigator", "investigator", "supervisor",
                                              "supervisor"]
    # nested budgets: the supervisor's total includes both sub-agents (8 calls x 120)
    assert result.tokens == 8 * 120

    board = e.board
    entries = board.read(result.case_id)
    assert [(x.kind, x.author.split("@")[0]) for x in entries] == [
        ("finding", "soc-triage"), ("question", "soc-triage"), ("decision", "soc-triage"),
        ("actor", "soc-investigator"), ("decision", "soc-investigator"),
        ("decision", "soc-supervisor")]
    question, actor = entries[1], entries[3]
    assert board.get(question.id).resolved_by == actor.id

    # the investigator was told the task and saw triage's question in its board digest
    inv_first = next(m for a, m, _ in script.calls if a == "investigator")[1].content
    assert "answer bb:2" in inv_first and "Who is behind RoleB?" in inv_first
    # sub-agents never see agent tools; the supervisor has no telemetry tools
    tools_by_agent = {a: set(t) for a, _, t in script.calls}
    assert not any(t.startswith("ask_") for t in tools_by_agent["triage"] | tools_by_agent["investigator"])
    assert {"ask_soc_triage", "ask_soc_investigator"} <= tools_by_agent["supervisor"]
    assert "query_events" not in tools_by_agent["supervisor"]


def test_sub_agent_without_verdict_is_reported_not_crashed(env):
    e, _ = env([
        call("ask_soc_triage"),
        ChatResult(text="I think it's fine", tool_calls=[], finish_reason="stop",
                   model="scripted", usage=Usage(prompt_tokens=100, completion_tokens=20)),
        ChatResult(text="still not json", tool_calls=[], finish_reason="stop",
                   model="scripted", usage=Usage(prompt_tokens=100, completion_tokens=20)),
        answer("escalate", ["ev-1"], 0.4),
    ])
    result = asyncio.run(run_in_env(e, "soc-supervisor", ALERT))
    assert result.verdict == "escalate"
    tool_msg = [m for m in e.models.script.calls[-1][1] if m.role == "tool"][-1].content
    assert "ended without a verdict" in tool_msg


# ---- exit check: open questions --------------------------------------------------


def _triage_leaves_question():
    return [
        call("ask_soc_triage"),                                                      # supervisor
        call("bb_write", entries=[                                                   # triage
            {"kind": "finding", "content": "RoleB read the lab secret",
             "evidence_ids": ["ev-1"], "confidence": 0.8},
            {"kind": "question", "content": "What can RoleB read?"}]),
        answer("urgent", ["ev-1"], 0.9),                                             # triage
    ]


def test_supervisor_cannot_close_case_over_open_question(env):
    """The 2026-12-06 e2e: triage said urgent, left questions, supervisor stopped anyway."""
    e, script = env([
        *_triage_leaves_question(),
        answer("urgent", ["ev-1"], 0.9),                       # supervisor tries to stop: refused
        call("ask_soc_investigator", task="settle bb:2"),      # supervisor, after the refusal
        call("bb_write", entries=[{"kind": "finding", "content": "RoleB can read /soc-lab/*",
                                   "evidence_ids": ["ev-2"], "confidence": 0.9,
                                   "answers": "bb:2"}]),       # investigator
        answer("urgent", ["ev-1", "ev-2"]),                    # investigator
        answer("urgent", ["ev-1", "ev-2"]),                    # supervisor: accepted
    ])
    result = asyncio.run(run_in_env(e, "soc-supervisor", ALERT))
    assert result.verdict == "urgent" and result.stopped_reason == "done", result.error
    assert len(result.subagent_runs) == 2
    refusal = [m for a, msgs, _ in script.calls if a == "supervisor" for m in msgs
               if m.role == "user" and "open question" in (m.content or "")]
    assert refusal and "bb:2" in refusal[-1].content and "What can RoleB read?" in refusal[-1].content


def test_supervisor_may_acknowledge_open_question(env):
    e, _ = env([
        *_triage_leaves_question(),
        answer("urgent", ["ev-1"], 0.7, open_questions=[
            {"ref": "bb:2", "why_unresolved": "no IAM policy tool available"}]),
    ])
    result = asyncio.run(run_in_env(e, "soc-supervisor", ALERT))
    assert result.verdict == "urgent" and result.stopped_reason == "done", result.error
    assert [q.ref for q in result.open_questions] == ["bb:2"]
    assert len(result.subagent_runs) == 1


def test_supervisor_refused_until_retries_run_out(env):
    e, _ = env([*_triage_leaves_question(), *[answer("urgent", ["ev-1"])] * 3])
    result = asyncio.run(run_in_env(e, "soc-supervisor", ALERT))
    assert result.stopped_reason == "error" and "open question" in (result.error or "")
    assert result.verdict == "urgent"        # the parsed answer is kept, flagged by error


def test_supervisor_cannot_answer_questions_itself(env):
    """2026-12-06 Gemini e2e: the supervisor 'answered' triage's question by restating it."""
    e, script = env([
        *_triage_leaves_question(),
        call("bb_write", entries=[{"kind": "note", "content": "restated triage",
                                   "answers": "bb:2"}]),          # supervisor: denied by gate
        call("ask_soc_investigator", task="settle bb:2"),
        call("bb_write", entries=[{"kind": "finding", "content": "RoleB can read /soc-lab/*",
                                   "evidence_ids": ["ev-2"], "confidence": 0.9,
                                   "answers": "bb:2"}]),          # investigator may answer
        answer("urgent", ["ev-1", "ev-2"]),                       # investigator
        answer("urgent", ["ev-1", "ev-2"]),                       # supervisor
    ])
    result = asyncio.run(run_in_env(e, "soc-supervisor", ALERT))
    assert result.stopped_reason == "done", result.error
    denied = [m.content for a, msgs, _ in script.calls if a == "supervisor" for m in msgs
              if m.role == "tool" and "may not answer board questions" in (m.content or "")]
    assert denied
    q = next(x for x in e.board.read(result.case_id) if x.kind == "question")
    assert e.board.get(q.resolved_by).author.startswith("soc-investigator")


def _triage_leaves_blocking_question():
    return [
        call("ask_soc_triage"),
        call("bb_write", entries=[{"kind": "question", "content": "What else did RoleB access?",
                                   "blocking": True}]),
        answer("urgent", ["ev-1"], 0.9),
    ]


def test_blocking_question_cannot_just_be_acknowledged(env):
    e, script = env([
        *_triage_leaves_blocking_question(),
        answer("urgent", ["ev-1"], 0.7, open_questions=[            # supervisor: refused
            {"ref": "bb:1", "why_unresolved": "skipping it"}]),
        call("ask_soc_investigator", task="settle bb:1"),
        answer("urgent", ["ev-1"], 0.6),                            # investigator: can't settle
        answer("urgent", ["ev-1"], 0.7, open_questions=[            # supervisor: now accepted
            {"ref": "bb:1", "why_unresolved": "investigator could not determine it"}]),
    ])
    result = asyncio.run(run_in_env(e, "soc-supervisor", ALERT))
    assert result.stopped_reason == "done", result.error
    assert len(result.subagent_runs) == 2
    refusal = [m.content for a, msgs, _ in script.calls if a == "supervisor" for m in msgs
               if m.role == "user" and "blocking: an agent must work on it first" in (m.content or "")]
    assert refusal
    # the investigator saw the question flagged in its board digest
    inv_first = next(m for a, m, _ in script.calls if a == "investigator")[1].content
    assert "question BLOCKING" in inv_first


def test_exit_check_needs_blackboard():
    from harness.runtime.definitions import AgentDefinition
    with pytest.raises(ValueError, match="blackboard"):
        AgentDefinition(name="x-agent", description="d", model="m", prompt="p" * 30,
                        exit_checks={"open_questions": "warn"})


# ---- handler rules ---------------------------------------------------------------


def _handler_env(spawn_result=None, raises=None):
    seen = []

    async def spawn(agent, task, parent, max_tokens, max_seconds):
        seen.append({"agent": agent, "task": task, "max_tokens": max_tokens,
                     "max_seconds": max_seconds})
        if raises:
            raise raises
        return spawn_result or AgentResult(agent=agent, run_id="child-1", verdict="escalate",
                                           summary="s", confidence=0.6, stopped_reason="done",
                                           tokens=5000, tool_calls=3)
    tools = agent_tools(AgentRegistry(), spawn)
    return tools["ask_soc_triage"][1], seen


def _ctx(**kw):
    policy = AgentToolPolicy(agent="soc-supervisor", allow=frozenset({"ask_soc_triage"}),
                             budgets=Budgets(max_tool_calls=8, max_seconds=600))
    base = dict(policy=policy, case_id="case-1", token_limit=40000)
    base.update(kw)
    return RunContext(**base)


def _run(handler, ctx, **args):
    return asyncio.run(handler(args, ctx))


class TestHandlerRules:
    def test_sub_agents_cannot_call_agents(self):
        h, seen = _handler_env()
        res = _run(h, _ctx(depth=1))
        assert not res["ok"] and "cannot call other agents" in res["error"] and not seen

    def test_cannot_call_itself(self):
        h, _ = _handler_env()
        ctx = _ctx()
        ctx.policy = AgentToolPolicy(agent="soc-triage", allow=frozenset({"ask_soc_triage"}))
        assert "cannot call itself" in _run(h, ctx)["error"]

    def test_call_limit_per_agent(self):
        h, seen = _handler_env()
        ctx = _ctx()
        for _ in range(MAX_CALLS_PER_AGENT):
            assert _run(h, ctx)["ok"]
        res = _run(h, ctx)
        assert not res["ok"] and "limit" in res["error"] and len(seen) == MAX_CALLS_PER_AGENT

    def test_budget_is_capped_and_child_tokens_counted(self):
        h, seen = _handler_env()
        ctx = _ctx(tokens_used=10000, reserve_tokens=6000)
        res = _run(h, ctx, task="look at RoleB")
        assert res["ok"] and seen[0]["max_tokens"] == 40000 - 10000 - 6000
        assert seen[0]["task"] == "look at RoleB"
        assert ctx.child_tokens == 5000
        # a second call in the same turn sees the first child's tokens as spent
        _run(h, ctx)
        assert seen[1]["max_tokens"] == 40000 - 10000 - 6000 - 5000

    def test_refuses_when_budget_too_small(self):
        h, seen = _handler_env()
        res = _run(h, _ctx(tokens_used=40000 - MIN_CHILD_TOKENS - 1000, reserve_tokens=1500))
        assert not res["ok"] and "not enough token budget" in res["error"] and not seen

    def test_spawn_failure_is_an_answer(self):
        h, _ = _handler_env(raises=RuntimeError("model down"))
        res = _run(h, _ctx())
        assert not res["ok"] and "could not run" in res["error"]


class TestVisibilityAndReferences:
    def test_agent_tools_need_explicit_allow(self):
        async def spawn(*a):
            raise AssertionError
        info = agent_tools(AgentRegistry(), spawn)["ask_soc_triage"][0]
        assert not AgentToolPolicy(agent="x", allow_tags=frozenset({"builtin", "agent"})).permits(info)
        assert AgentToolPolicy(agent="x", allow=frozenset({"ask_soc_triage"})).permits(info)

    def test_check_references(self):
        reg = AgentRegistry()
        assert check_references(reg.get("soc-supervisor"), registry=reg) == []
        bad = reg.get("soc-supervisor").model_copy(update={"tools": reg.get(
            "soc-supervisor").tools.model_copy(update={"allow": ["ask_soc_ghost",
                                                                  "ask_soc_supervisor"]})})
        problems = " ".join(check_references(bad, registry=reg))
        assert "ask_soc_ghost" in problems and "cannot list itself" in problems


class TestAnswers:
    def _bus_ctx(self, tmp_path):
        board = Blackboard(tmp_path / "bb.db", evidence_checker=checker)
        case = board.open_case({})
        bus = ToolBus({}, blackboard=board)
        ctx = RunContext(policy=AgentToolPolicy.from_definition(
            "inv", blackboard={"read": True, "write": ["question", "fact", "note"]}), case_id=case)
        return board, case, bus, ctx

    def test_answer_links_question(self, tmp_path):
        board, case, bus, ctx = self._bus_ctx(tmp_path)
        asyncio.run(bus.call("bb_write", {"entries": [{"kind": "question", "content": "Q?"}]}, ctx))
        res = asyncio.run(bus.call("bb_write", {"entries": [
            {"kind": "fact", "content": "A", "evidence_ids": ["ev-1"], "answers": "bb:1"}]}, ctx))
        assert res["data"]["written"][0]["answered"] == "bb:1"
        assert board.get(1).resolved_by == 2

    def test_bad_answers_write_nothing(self, tmp_path):
        board, case, bus, ctx = self._bus_ctx(tmp_path)
        asyncio.run(bus.call("bb_write", {"entries": [{"kind": "note", "content": "n"}]}, ctx))
        res = asyncio.run(bus.call("bb_write", {"entries": [
            {"kind": "note", "content": "x", "answers": "bb:1"}]}, ctx))
        assert not res["ok"] and "not a question" in res["error"]
        assert len(board.read(case)) == 1
