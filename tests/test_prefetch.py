"""Pre-fetch: fixed lookups run before the first model turn."""

import asyncio

import pytest

from harness.policy.gate import AgentToolPolicy, RunContext
from harness.runtime.definitions import AgentDefinition, PrefetchSpec
from harness.runtime.prefetch import format_prefetched, resolve_args, run_prefetch
from harness.runtime.prompt import alert_message

ALERT = {"alert_id": "a1", "eventId": "ev-1", "principal": "arn:aws:iam::1:user/u",
         "eventTime": "2026-12-09T17:13:28Z"}


def test_resolve_args_fills_alert_fields_and_time():
    out = resolve_args({"event_id": "{alert.eventId}", "as_of": "{alert_time}", "k": "fixed"}, ALERT)
    assert out == {"event_id": "ev-1", "as_of": "2026-12-09T17:13:28Z", "k": "fixed"}


def test_resolve_args_none_when_a_field_is_missing():
    assert resolve_args({"entity": "{alert.principal}"}, {"eventId": "x"}) is None
    assert resolve_args({"as_of": "{alert_time}"}, {"eventId": "x"}) is None
    assert resolve_args({"entity": "{alert.principal}"}, {"principal": ""}) is None


class FakeLog:
    def __init__(self):
        self.events = []

    def write(self, event, **kw):
        self.events.append((event, kw))


class FakeBus:
    def __init__(self):
        self.calls = []

    async def call(self, name, args, ctx):
        ctx.tool_calls += 1
        self.calls.append((name, args))
        return {"ok": True, "data": {"tool": name, "args": args}, "findings": [],
                "source": "fake", "truncated": False, "error": None}


def _ctx():
    policy = AgentToolPolicy.from_definition(agent="t", tools={"allow": ["get_event"]}, skills=[],
                                             budgets={"max_tool_calls": 6, "max_seconds": 60})
    return RunContext(policy=policy, runlog=FakeLog())


def test_run_prefetch_calls_tools_skips_missing_and_is_free_in_budget():
    bus, ctx = FakeBus(), _ctx()
    specs = [PrefetchSpec(tool="get_event", args={"event_id": "{alert.eventId}"}),
             PrefetchSpec(tool="lookup_principal", args={"entity": "{alert.nope}"})]
    done = asyncio.run(run_prefetch(bus, ctx, specs, ALERT))
    assert bus.calls == [("get_event", {"event_id": "ev-1"})]
    assert [d.get("skipped", False) for d in done] == [False, True]
    assert ctx.tool_calls == 0                       # not charged to the agent's budget
    assert [e for e, _ in ctx.runlog.events] == ["prefetch_skipped", "prefetch_done"]


def test_prefetched_block_is_labelled_data_in_the_first_message():
    done = [{"tool": "get_event", "args": {}, "result": {"ok": True, "data": {"x": 1}}}]
    text = format_prefetched(done)
    assert text.startswith('<tool_data tool="get_event">')
    msg = alert_message(ALERT, prefetched=text)
    assert "already ran these lookups" in msg and text in msg
    assert "already ran these lookups" not in alert_message(ALERT)    # absent when unused


def _defn(**over):
    base = dict(name="t-agent", description="d", model="m", prompt="x" * 30,
                tools={"allow": ["get_event"]})
    base.update(over)
    return AgentDefinition(**base)


def test_prefetch_tool_must_be_allowed():
    ok = _defn(prefetch=[{"tool": "get_event", "args": {"event_id": "{alert.eventId}"}}])
    assert ok.prefetch[0].tool == "get_event"
    with pytest.raises(ValueError, match="prefetch tools must also be in tools.allow"):
        _defn(prefetch=[{"tool": "query_events"}])
    assert _defn().prefetch == []                    # default: off


def test_shipped_triage_agent_loads_with_prefetch():
    from harness.runtime.definitions import load_definition
    d = load_definition("agents/soc-triage.yaml")
    assert [p.tool for p in d.prefetch] == ["get_event", "lookup_principal", "compare_to_baseline"]
