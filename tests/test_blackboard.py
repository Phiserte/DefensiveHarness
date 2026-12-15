"""Phase 5: case blackboard (store, digest, gate rules, tools, and a full LangGraph run)."""

import asyncio
import json
import sqlite3

import pytest

from harness.blackboard import Blackboard, BlackboardError, NewEntry, digest
from harness.models.provider import ChatResult, ToolCall, Usage
from harness.policy.gate import AgentToolPolicy, RunContext
from harness.runtime.definitions import AgentDefinition
from harness.runtime.result import AgentResult
from harness.runtime.runner import record_decision
from harness.toolbus.bus import ToolBus
from harness.tracing.runlog import NullRunLog

REAL_IDS = {"ev-1", "ev-2", "ev-3"}


def checker(ids):
    return {i for i in ids if i in REAL_IDS}


@pytest.fixture
def board(tmp_path):
    return Blackboard(tmp_path / "bb.db", evidence_checker=checker)


@pytest.fixture
def case(board):
    return board.open_case({"rule": "ssm-secret-read", "entity": "soc-lab-RoleB"})


def fact(content="GetParameter /soc-lab/lab-secret by RoleB", ids=("ev-1",)):
    return NewEntry(kind="fact", content=content, evidence_ids=list(ids))


# ---- store --------------------------------------------------------------------


class TestStore:
    def test_write_and_read_back(self, board, case):
        written = board.write(case, [fact()], author="soc-investigator@1", run_id="r1")
        assert written[0].kind == "fact" and written[0].author == "soc-investigator@1"
        rows = board.read(case)
        assert [r.content for r in rows] == ["GetParameter /soc-lab/lab-secret by RoleB"]
        assert rows[0].evidence_ids == ["ev-1"] and rows[0].run_id == "r1"

    def test_invented_evidence_refused_and_nothing_written(self, board, case):
        with pytest.raises(BlackboardError, match="do not exist"):
            board.write(case, [fact(), fact("made up", ids=("ev-999",))], author="a")
        assert board.read(case) == []              # all or nothing

    def test_fail_closed_without_event_store(self, tmp_path):
        b = Blackboard(tmp_path / "x.db", evidence_checker=None)
        c = b.open_case({})
        with pytest.raises(BlackboardError, match="cannot verify"):
            b.write(c, [fact()], author="a")
        b.write(c, [NewEntry(kind="note", content="no evidence needed")], author="a")
        broken = Blackboard(tmp_path / "y.db", evidence_checker=lambda ids: None)
        with pytest.raises(BlackboardError, match="unavailable"):
            broken.write(broken.open_case({}), [fact()], author="a")

    @pytest.mark.parametrize("entry, msg", [
        (NewEntry(kind="fact", content="no evidence"), "must cite"),
        (NewEntry(kind="finding", content="x", evidence_ids=["ev-1"]), "confidence is required"),
        (NewEntry(kind="decision", content="looks fine", confidence=0.9), "must start with"),
        (NewEntry(kind="gossip", content="x"), "kind must be one of"),
        (NewEntry(kind="note", content="   "), "empty"),
        (NewEntry(kind="note", content="x" * 2001), "longer than"),
        (NewEntry(kind="note", content="x", confidence=1.5), "between"),
    ])
    def test_typed_entries(self, board, case, entry, msg):
        with pytest.raises(BlackboardError, match=msg):
            board.write(case, [entry], author="a")

    def test_decision_accepts_verdict_prefix(self, board, case):
        board.write(case, [NewEntry(kind="decision", content="Urgent: secret read via chain",
                                    confidence=0.9)], author="a")

    def test_append_only_even_with_raw_sql(self, board, case):
        board.write(case, [fact()], author="a")
        with sqlite3.connect(board.path) as c:
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                c.execute("UPDATE entries SET content='rewritten'")
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                c.execute("DELETE FROM entries")

    def test_supersede_hides_old_but_keeps_history(self, board, case):
        old = board.write(case, [NewEntry(kind="finding", content="actor is RoleA",
                                          evidence_ids=["ev-1"], confidence=0.5)], author="a")[0]
        new = board.write(case, [NewEntry(kind="finding", content="actor is soc-lab-baseline",
                                          evidence_ids=["ev-2"], confidence=0.9,
                                          supersedes=f"bb:{old.id}")], author="b")[0]
        assert [e.id for e in board.read(case)] == [new.id]
        history = board.read(case, include_superseded=True)
        assert [e.id for e in history] == [old.id, new.id]
        assert history[0].superseded_by == new.id

    def test_cannot_supersede_other_case(self, board, case):
        other = board.open_case({"rule": "other"})
        e = board.write(other, [fact()], author="a")[0]
        with pytest.raises(BlackboardError, match="not an entry of this case"):
            board.write(case, [NewEntry(kind="note", content="x", supersedes=e.id)], author="a")

    def test_resolve_question(self, board, case):
        q = board.write(case, [NewEntry(kind="question", content="Who is behind RoleB?")],
                        author="triage")[0]
        a = board.write(case, [NewEntry(kind="actor", content="user/soc-lab-baseline via RoleA",
                                        evidence_ids=["ev-1", "ev-2"], confidence=0.9)],
                        author="inv")[0]
        board.resolve(case, q.id, a.id, author="inv")
        assert board.get(q.id).resolved_by == a.id
        with pytest.raises(BlackboardError, match="already resolved"):
            board.resolve(case, q.id, a.id, author="inv")
        with pytest.raises(BlackboardError, match="not a question"):
            board.resolve(case, a.id, q.id, author="inv")

    def test_blocking_only_on_questions(self, board, case):
        q = board.write(case, [NewEntry(kind="question", content="what else?", blocking=True)],
                        author="t")[0]
        assert board.get(q.id).blocking is True
        with pytest.raises(BlackboardError, match="only a question can be blocking"):
            board.write(case, [NewEntry(kind="note", content="x", blocking=True)], author="t")
        assert "question BLOCKING" in digest(board, case)

    def test_old_board_gets_blocking_column(self, tmp_path):
        db = tmp_path / "old.db"
        b = Blackboard(db, evidence_checker=checker)
        c = b.open_case({})
        b.write(c, [NewEntry(kind="question", content="q")], author="t")
        with sqlite3.connect(db) as conn:                 # simulate a board from before the column
            conn.executescript("DROP TRIGGER entries_no_update; DROP TRIGGER entries_no_delete;"
                               "ALTER TABLE entries DROP COLUMN blocking;")
        b2 = Blackboard(db, evidence_checker=checker)
        assert b2.read(c)[0].blocking is False
        with sqlite3.connect(db) as conn:                 # triggers are back after reopening
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                conn.execute("DELETE FROM entries")

    def test_query_by_text_and_evidence(self, board, case):
        board.write(case, [fact(), fact("EC2 DescribeInstances in eu-west-1", ids=("ev-3",))],
                    author="a")
        assert len(board.query(case, text="eu-west")) == 1
        assert board.query(case, evidence_id="ev-1")[0].content.startswith("GetParameter")
        assert board.query(case, text="100%") == []       # LIKE wildcards are escaped


class TestDigest:
    def test_digest_shows_actor_and_open_questions(self, board, case):
        assert digest(board, case) == ""
        board.write(case, [
            NewEntry(kind="question", content="Was the secret read before?"),
            NewEntry(kind="actor", content="root=user/soc-lab-baseline, 2 hops",
                     evidence_ids=["ev-1"], confidence=0.9),
            NewEntry(kind="finding", content="off-region eu-west-1", evidence_ids=["ev-3"],
                     confidence=0.8),
        ], author="soc-investigator@1")
        text = digest(board, case)
        assert "Actor (latest)" in text and "soc-lab-baseline" in text
        assert "Open questions" in text and "1 open question" in text
        assert "[ev-3]" in text


# ---- gate + tools ------------------------------------------------------------


def _policy(**bb):
    return AgentToolPolicy.from_definition("soc-investigator", tools={"allow": []},
                                           blackboard=bb or None)


def _call(bus, name, args, ctx):
    return asyncio.run(bus.call(name, args, ctx))


class TestGateAndTools:
    def test_no_blackboard_section_means_no_board_tools(self, board):
        bus = ToolBus({}, blackboard=board)
        assert not [t for t in bus.tools_for(_policy()) if t.name.startswith("bb_")]

    def test_read_only_agent(self, board):
        bus = ToolBus({}, blackboard=board)
        names = {t.name for t in bus.tools_for(_policy(read=True))}
        assert {"bb_read", "bb_query"} <= names and "bb_write" not in names

    def test_writes_need_no_human_approval(self, board):
        bus = ToolBus({}, blackboard=board)
        assert not bus.needs_approval("bb_write", _policy(read=True, write=["fact"]))

    def test_gate_refuses_kinds_the_agent_may_not_write(self, board, case):
        bus = ToolBus({}, blackboard=board)
        ctx = RunContext(policy=_policy(read=True, write=["fact"]), case_id=case)
        res = _call(bus, "bb_write", {"entries": [
            {"kind": "decision", "content": "dismiss: fine", "confidence": 0.9}]}, ctx)
        assert res["ok"] is False and "may not write" in res["error"]
        assert board.read(case) == []

    def test_invented_evidence_via_tool_is_reported_to_agent(self, board, case):
        bus = ToolBus({}, blackboard=board)
        ctx = RunContext(policy=_policy(read=True, write=["fact"]), case_id=case)
        res = _call(bus, "bb_write", {"entries": [
            {"kind": "fact", "content": "x", "evidence_ids": ["ev-404"]}]}, ctx)
        assert res["ok"] is False and "ev-404" in res["error"]

    def test_todays_triage_batch_is_written_in_one_call(self, board, case):
        """2026-12-06 e2e: one evidence-less fact sank 8 entries and cost a retry turn."""
        bus = ToolBus({}, blackboard=board)
        ctx = RunContext(policy=_policy(read=True, write=["fact", "finding", "question", "note"]),
                         case_id=case)
        res = _call(bus, "bb_write", {"entries": [
            {"kind": "fact", "content": "GetParameter by RoleB", "evidence_ids": ["ev-1"]},
            {"kind": "fact", "content": "soc-lab-baseline has ReadOnlyAccess, no MFA",
             "evidence_ids": []},
            {"kind": "finding", "content": "denied CreateAccessKey", "evidence_ids": ["ev-2"],
             "confidence": 0.85},
            {"kind": "question", "content": "What can RoleA and RoleB do?"},
            {"kind": "question", "content": "Is 203.0.113.7 known?"},
        ]}, ctx)
        assert res["ok"] and "refused" not in res["data"], res
        written = res["data"]["written"]
        assert [w["kind"] for w in written] == ["fact", "note", "finding", "question", "question"]
        assert written[1]["stored_as"].startswith("note")
        assert len([e for e in board.read(case) if e.kind == "question"]) == 2

    def test_bad_entries_are_refused_alone(self, board, case):
        bus = ToolBus({}, blackboard=board)
        ctx = RunContext(policy=_policy(read=True, write=["fact", "finding", "question"]),
                         case_id=case)
        res = _call(bus, "bb_write", {"entries": [
            {"kind": "fact", "content": "invented", "evidence_ids": ["ev-404"]},   # refused
            {"kind": "finding", "content": "no confidence", "evidence_ids": ["ev-1"]},  # refused
            {"kind": "question", "content": "kept"},
            {"kind": "question", "content": "bad answers", "answers": "bb:999"},   # refused
        ]}, ctx)
        assert res["ok"]
        assert [w["entry"] for w in res["data"]["written"]] == [2]
        refused = {r["entry"]: r["error"] for r in res["data"]["refused"]}
        assert set(refused) == {0, 1, 3}
        assert "ev-404" in refused[0] and "confidence" in refused[1] and "bb:999" in refused[3]
        assert [e.content for e in board.read(case)] == ["kept"]     # invented evidence never stored

    def test_fact_without_evidence_refused_if_agent_cannot_write_notes(self, board, case):
        bus = ToolBus({}, blackboard=board)
        ctx = RunContext(policy=_policy(read=True, write=["fact"]), case_id=case)
        res = _call(bus, "bb_write", {"entries": [
            {"kind": "fact", "content": "no ids", "evidence_ids": []}]}, ctx)
        assert not res["ok"] and "must cite" in res["error"]
        assert board.read(case) == []

    def test_write_each_fails_closed_per_entry(self, tmp_path):
        b = Blackboard(tmp_path / "x.db", evidence_checker=lambda ids: None)
        c = b.open_case({})
        out = b.write_each(c, [fact(), NewEntry(kind="note", content="no evidence")], author="a")
        assert "unavailable" in out[0].error and out[1].entry.kind == "note"
        assert [e.kind for e in b.read(c)] == ["note"]

    def test_agent_without_answer_right_cannot_close_questions(self, board, case):
        bus = ToolBus({}, blackboard=board)
        q = board.write(case, [NewEntry(kind="question", content="q")], author="t")[0]
        n = board.write(case, [NewEntry(kind="note", content="n")], author="t")[0]
        pol = AgentToolPolicy.from_definition("soc-supervisor", tools={"allow": []}, blackboard={
            "read": True, "write": ["note"], "answer_questions": False})
        ctx = RunContext(policy=pol, case_id=case)
        res = _call(bus, "bb_write", {"entries": [
            {"kind": "note", "content": "x", "answers": f"bb:{q.id}"}]}, ctx)
        assert not res["ok"] and "may not answer" in res["error"]
        res = _call(bus, "bb_resolve", {"question": f"bb:{q.id}", "answer": f"bb:{n.id}"}, ctx)
        assert not res["ok"] and "may not answer" in res["error"]
        assert board.get(q.id).resolved_by is None
        # plain notes are still fine
        assert _call(bus, "bb_write", {"entries": [{"kind": "note", "content": "ok"}]}, ctx)["ok"]

    def test_run_without_case_gets_clear_error(self, board):
        bus = ToolBus({}, blackboard=board)
        ctx = RunContext(policy=_policy(read=True))
        res = _call(bus, "bb_read", {}, ctx)
        assert res["ok"] is False and "no case" in res["error"]

    def test_second_agent_reads_first_agents_entries(self, board, case):
        bus = ToolBus({}, blackboard=board)
        writer = RunContext(policy=_policy(read=True, write=["fact", "question"]), case_id=case,
                            agent_version="1", run_id="run-a")
        res = _call(bus, "bb_write", {"entries": [
            {"kind": "fact", "content": "RoleB read the secret", "evidence_ids": ["ev-1"]},
            {"kind": "question", "content": "Who assumed RoleA?"}]}, writer)
        assert res["ok"], res
        assert [w["ref"] for w in res["data"]["written"]] == ["bb:1", "bb:2"]

        reader = RunContext(policy=AgentToolPolicy.from_definition(
            "soc-triage", blackboard={"read": True}), case_id=case)
        got = _call(bus, "bb_read", {"kinds": ["question"]}, reader)
        assert got["ok"] and got["data"]["entries"][0]["content"] == "Who assumed RoleA?"
        assert got["data"]["entries"][0]["author"] == "soc-investigator@1"
        assert got["data"]["entries"][0]["resolved_by"] is None
        # other cases are invisible
        other = board.open_case({"rule": "other"})
        reader.case_id = other
        assert _call(bus, "bb_read", {}, reader)["data"]["count"] == 0


# ---- runtime ----------------------------------------------------------------


class TestRecordDecision:
    def _result(self, case, **kw):
        base = dict(agent="soc-investigator", run_id="r9", case_id=case, verdict="urgent",
                    summary="RoleB read the lab secret via a 2-hop chain.", confidence=0.9,
                    stopped_reason="done",
                    findings=[{"detail": "secret read", "evidence_ids": ["ev-1"], "confidence": 0.9}])
        base.update(kw)
        return AgentResult(**base)

    def test_accepted_verdict_becomes_decision(self, board, case):
        record_decision(board, self._result(case), author="soc-investigator@1", runlog=NullRunLog())
        d = board.read(case, kinds=["decision"])
        assert len(d) == 1 and d[0].content.startswith("urgent:") and d[0].evidence_ids == ["ev-1"]

    def test_failed_run_records_nothing(self, board, case):
        record_decision(board, self._result(case, error="invalid final answer"),
                        author="a", runlog=NullRunLog())
        assert board.read(case) == []


class ScriptedProvider:
    """Plays back fixed model replies, and records what it was sent."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.seen = []

    @property
    def name(self):
        return "scripted"

    async def chat(self, messages, tools=None, tool_choice="auto"):
        self.seen.append(messages)
        return self.replies.pop(0)

    async def aclose(self):
        pass


def _reply(text=None, calls=()):
    return ChatResult(text=text, tool_calls=list(calls),
                      finish_reason="tool_calls" if calls else "stop", model="scripted",
                      usage=Usage(prompt_tokens=100, completion_tokens=20))


def test_full_graph_run_writes_to_board(board, case):
    from langgraph.checkpoint.memory import MemorySaver

    from harness.runtime.graph import LoopDeps, build_agent_graph

    defn = AgentDefinition.model_validate({
        "name": "soc-investigator", "description": "test", "model": "scripted",
        "prompt": "You investigate alerts and write to the board.",
        "tools": {"allow": []},
        "blackboard": {"read": True, "write": ["fact", "finding"]},
    })
    final = {"verdict": "urgent", "summary": "Secret read via role chain.",
             "findings": [{"detail": "secret read", "evidence_ids": ["ev-1"], "confidence": 0.9}],
             "actor": None, "confidence": 0.9}
    provider = ScriptedProvider([
        _reply(calls=[ToolCall(id="c1", name="bb_write", arguments={"entries": [
            {"kind": "fact", "content": "RoleB read /soc-lab/lab-secret", "evidence_ids": ["ev-1"]},
            {"kind": "finding", "content": "chain hides the real actor", "evidence_ids": ["ev-2"],
             "confidence": 0.8}]})]),
        _reply(text=json.dumps(final)),
    ])
    bus = ToolBus({}, blackboard=board)
    ctx = RunContext(policy=defn.tool_policy(), case_id=case, agent_version="1")
    deps = LoopDeps(bus=bus, provider=provider, ctx=ctx, evidence_checker=checker)
    app = build_agent_graph(defn, deps).compile(checkpointer=MemorySaver())
    state = asyncio.run(app.ainvoke(
        {"messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "alert"}],
         "steps": 0, "tool_calls": 0, "tokens": 0, "retries": 0, "started_at": 0},
        {"configurable": {"thread_id": "t1"}}))

    assert state["final"]["verdict"] == "urgent" and state["stopped_reason"] == "done"
    kinds = [e.kind for e in board.read(case)]
    assert kinds == ["fact", "finding"]
    # the model was told what was written
    tool_msg = provider.seen[1][-2]
    assert "bb:1" in (tool_msg.content or "") and "bb:2" in tool_msg.content
