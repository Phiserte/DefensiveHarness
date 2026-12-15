"""Caching: per-case tool-result cache in the bus, and a stable, measurable prompt prefix."""

import asyncio

from harness.models.openrouter import ModelProfile, OpenRouterProvider, OpenRouterSettings
from harness.policy.gate import AgentToolPolicy, RunContext
from harness.runtime.definitions import AgentDefinition
from harness.runtime.prompt import alert_message, system_prompt
from harness.toolbus.bus import ToolBus
from harness.toolbus.envelope import ToolInfo

READ = ToolInfo(name="get_event", description="d", input_schema={"type": "object"}, server="s",
                read_only=True, escalation="none")
WRITE = ToolInfo(name="poke", description="d", input_schema={"type": "object"}, server="s",
                 read_only=False)


class FakeLog:
    detail = False

    def __init__(self):
        self.events = []

    def write(self, event, **kw):
        self.events.append((event, kw))


class FakeClient:
    def __init__(self, ok=True):
        self.calls = 0
        self.ok = ok

    async def call_tool(self, name, args):
        self.calls += 1
        return {"ok": self.ok, "data": {"n": self.calls, "args": args}, "findings": [],
                "source": "fake", "truncated": False, "error": None if self.ok else "boom"}


def _bus(ok=True, ttl=300.0):
    client = FakeClient(ok)
    bus = ToolBus({"s": client}, cache_ttl_s=ttl)
    bus._catalog = {READ.name: READ, WRITE.name: WRITE}
    return bus, client


def _ctx(case="c1", allow=("get_event", "poke")):
    policy = AgentToolPolicy.from_definition(agent="t", tools={"allow": list(allow)}, skills=[],
                                             budgets={"max_tool_calls": 20, "max_seconds": 60})
    return RunContext(policy=policy, runlog=FakeLog(), case_id=case)


def _call(bus, ctx, name="get_event", **args):
    return asyncio.run(bus.call(name, args, ctx))


def test_second_identical_call_is_served_from_cache():
    bus, client = _bus()
    first = _call(bus, _ctx(), event_id="e1")
    second = _call(bus, _ctx(), event_id="e1")          # another agent, same case
    assert client.calls == 1 and second == first
    assert bus.cache_stats() == {"hits": 1, "misses": 1, "entries": 1}


def test_cache_hit_is_logged_and_result_copy_is_safe():
    bus, client = _bus()
    ctx = _ctx()
    _call(bus, ctx, event_id="e1")["data"]["n"] = 999   # a caller altering its copy
    again = _call(bus, ctx, event_id="e1")
    assert again["data"]["n"] == 1                      # the cache was not changed
    hits = [kw["cache_hit"] for ev, kw in ctx.runlog.events if ev == "tool_result"]
    assert hits == [False, True]


def test_different_args_or_case_do_not_share():
    bus, client = _bus()
    _call(bus, _ctx(), event_id="e1")
    _call(bus, _ctx(), event_id="e2")
    _call(bus, _ctx(case="c2"), event_id="e1")
    assert client.calls == 3 and bus.cache_stats()["hits"] == 0


def test_gate_still_applies_to_a_cached_result():
    bus, client = _bus()
    _call(bus, _ctx(), event_id="e1")
    denied = _call(bus, _ctx(allow=("poke",)), event_id="e1")   # this agent may not use get_event
    assert denied["ok"] is False and "not allowed" in denied["error"]
    assert client.calls == 1 and bus.cache_stats()["hits"] == 0


def test_errors_are_not_cached():
    bus, client = _bus(ok=False)
    _call(bus, _ctx(), event_id="e1")
    _call(bus, _ctx(), event_id="e1")
    assert client.calls == 2 and bus.cache_stats()["entries"] == 0


def test_tools_that_can_write_are_never_cached():
    bus, client = _bus()
    ctx = _ctx()
    _call(bus, ctx, name="poke")
    _call(bus, ctx, name="poke")
    assert bus.cache_stats()["entries"] == 0


def test_no_case_or_ttl_zero_disables_the_cache():
    bus, client = _bus()
    _call(bus, _ctx(case=None), event_id="e1")
    _call(bus, _ctx(case=None), event_id="e1")
    assert client.calls == 2
    off, client2 = _bus(ttl=0)
    _call(off, _ctx(), event_id="e1")
    _call(off, _ctx(), event_id="e1")
    assert client2.calls == 2


def test_expired_entry_is_fetched_again(monkeypatch):
    bus, client = _bus(ttl=10)
    clock = [1000.0]
    monkeypatch.setattr("harness.toolbus.bus.time.monotonic", lambda: clock[0])

    def ctx():
        # RunContext.started binds the real clock, so pin it to the fake one; otherwise the
        # time budget depends on the machine's uptime (fails on a freshly booted CI runner).
        c = _ctx()
        c.started = clock[0]
        return c

    _call(bus, ctx(), event_id="e1")
    clock[0] += 11
    _call(bus, ctx(), event_id="e1")
    assert client.calls == 2


# ---- provider prefix cache -----------------------------------------------------

def test_system_prompt_is_stable_and_free_of_alert_content():
    defn = AgentDefinition(name="cache-test", version=1, description="d", model="m", runtime="loop",
                           prompt="You are a SOC analyst. Investigate the alert.", tools={"allow": ["get_event"]})
    a, b = system_prompt(defn, "skills text"), system_prompt(defn, "skills text")
    assert a == b                                       # identical bytes across cases and turns
    alert = {"alert_id": "UNIQUE-ALERT-MARKER", "eventTime": "2026-12-12T01:02:03Z"}
    assert "UNIQUE-ALERT-MARKER" not in a
    assert "UNIQUE-ALERT-MARKER" in alert_message(alert)    # alert text lives in the user message


def test_cached_prompt_tokens_are_read_from_usage():
    p = OpenRouterProvider(ModelProfile("p", "gemini-3.5-flash-lite"),
                           OpenRouterSettings(provider="gemini", require_free=False))
    data = {"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 5,
                      "prompt_tokens_details": {"cached_tokens": 64}}}
    assert p._parse(data, 1).usage.cached_tokens == 64
    del data["usage"]["prompt_tokens_details"]
    assert p._parse(data, 1).usage.cached_tokens == 0
