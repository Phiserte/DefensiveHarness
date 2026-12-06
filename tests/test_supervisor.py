"""Tests for the supervisor: routing, orchestration, and budgets."""

import json
from pathlib import Path

from harness.mcp.telemetry_server import InProcessMCPClient
from harness.soc.llm import MockLLM
from harness.soc.supervisor import SupervisorAgent, build_supervisor, rules_route

FIXTURE = Path(__file__).parent / "fixtures" / "cloudtrail_assumerole.json"
ALICE = "arn:aws:iam::123456789012:user/alice"


def _events():
    return json.loads(FIXTURE.read_text())


class TestRulesRouting:
    def test_alert_routes_to_triage(self):
        d = rules_route({"alert": {"rule": "r"}, "input_text": ""})
        assert d.route == "triage"

    def test_events_route_to_trace_roles(self):
        d = rules_route({"events": [{}], "input_text": ""})
        assert d.route == "trace_roles"

    def test_empty_request_is_rejected(self):
        assert rules_route({"input_text": ""}).route == "reject"


class TestOrchestration:
    async def test_alert_flows_through_triage(self):
        sup = build_supervisor(llm=None, mcp_client=InProcessMCPClient())
        final = await sup.run(alert={"rule": "iam", "severity": "critical", "entity": ALICE})
        assert final["route"] == "triage"
        assert final["triage"]["decision"] == "urgent"
        assert final["status"] == "done"

    async def test_events_flow_through_role_tracer(self):
        sup = build_supervisor(llm=None, mcp_client=InProcessMCPClient())
        final = await sup.run(events=_events())
        assert final["route"] == "trace_roles"
        assert final["actor"] is not None
        assert final["actor"]["root_actor"] == ALICE

    async def test_llm_routes_to_investigator(self):
        llm = MockLLM('{"route": "investigate", "reason": "gather", "confidence": 0.9}')
        sup = build_supervisor(llm=llm, mcp_client=InProcessMCPClient())
        final = await sup.run(
            input_text="look into alice",
            alert={"rule": "odd", "entity": ALICE},
        )
        assert final["route"] == "investigate"
        assert final["route_source"] == "llm"
        assert final["evidence"] is not None
        assert final["evidence"]["entity"] == ALICE

    async def test_empty_request_is_rejected(self):
        sup = build_supervisor(llm=None)
        final = await sup.run(input_text="")
        assert final["route"] == "reject"
        assert final["status"] == "rejected"
        assert final["answer"].startswith("Rejected")


class TestBudgets:
    async def test_step_budget_short_circuits(self):
        sup = build_supervisor(llm=None, mcp_client=InProcessMCPClient())
        final = await sup.run(
            alert={"rule": "iam", "severity": "critical", "entity": ALICE},
            step_budget=1,  # classify consumes it; specialist cannot run
        )
        assert final["status"] == "budget_exceeded"
        assert final["triage"] is None

    async def test_cost_budget_forces_rules_routing(self):
        # LLM would route to investigate, but the cost budget is exhausted,
        # so classify must fall back to deterministic rules.
        llm = MockLLM('{"route": "investigate", "reason": "x", "confidence": 0.9}')
        sup = build_supervisor(llm=llm, mcp_client=InProcessMCPClient())
        final = await sup.run(
            alert={"rule": "iam", "severity": "high", "entity": ALICE},
            cost_budget=0,
        )
        assert final["route_source"] == "rules"
        assert len(llm.calls) == 0  # LLM never invoked
