"""Tests for the investigator agent and the telemetry MCP server."""

import pytest

from harness.mcp.telemetry_server import (
    MAX_LIMIT,
    InProcessMCPClient,
    TelemetryServer,
    ToolError,
    sanitize,
)
from harness.soc.contracts import Alert
from harness.soc.investigator import InvestigatorAgent

ALICE = "arn:aws:iam::123456789012:user/alice"


class TestTelemetryServer:
    def test_lists_three_tools(self):
        names = {t["name"] for t in TelemetryServer().list_tools()}
        assert names == {"query_events", "get_baseline", "lookup_iam"}

    def test_query_limit_is_capped(self):
        res = TelemetryServer().call_tool("query_events", {"entity": ALICE, "limit": 10_000})
        assert res["limit"] <= MAX_LIMIT

    def test_unknown_tool_raises(self):
        with pytest.raises(ToolError):
            TelemetryServer().call_tool("drop_table", {})

    def test_get_baseline_requires_entity(self):
        with pytest.raises(ToolError):
            TelemetryServer().call_tool("get_baseline", {})

    def test_lookup_iam_returns_metadata(self):
        res = TelemetryServer().call_tool("lookup_iam", {"entity": ALICE})
        assert res["found"] is True
        assert res["iam"]["type"] == "IAMUser"


class TestSanitize:
    def test_caps_long_strings(self):
        out = sanitize("x" * 5000, max_str=100)
        assert len(out) <= 100 + len("…(truncated)")

    def test_caps_list_length(self):
        out = sanitize(list(range(500)), max_items=10)
        assert len(out) == 11  # 10 items + truncation marker

    def test_passes_through_small_scalars(self):
        assert sanitize({"a": 1, "b": True, "c": None}) == {"a": 1, "b": True, "c": None}


class TestInvestigator:
    async def test_assembles_evidence_with_trace(self):
        agent = InvestigatorAgent(client=InProcessMCPClient())
        evidence = await agent.investigate(Alert(rule="odd-activity", entity=ALICE))
        # three tool calls traced, all successful
        tools_called = [t["tool"] for t in evidence.trace]
        assert tools_called == ["lookup_iam", "query_events", "get_baseline"]
        assert all(t["ok"] for t in evidence.trace)

    async def test_detects_off_baseline_activity(self):
        agent = InvestigatorAgent(client=InProcessMCPClient())
        evidence = await agent.investigate(Alert(rule="odd-activity", entity=ALICE))
        anomalies = [i for i in evidence.items if i["kind"] == "anomaly"]
        details = " ".join(i["detail"] for i in anomalies)
        assert anomalies  # something flagged
        assert "region" in details.lower()
        assert "anomaly" in evidence.summary.lower()

    async def test_no_entity_short_circuits(self):
        agent = InvestigatorAgent(client=InProcessMCPClient())
        evidence = await agent.investigate(Alert(rule="x", entity=""))
        assert evidence.trace == []
        assert "nothing to investigate" in evidence.summary.lower()

    async def test_tool_failure_is_captured_not_raised(self):
        class BrokenClient:
            async def list_tools(self):
                return []

            async def call_tool(self, name, arguments=None):
                raise RuntimeError("transport down")

        agent = InvestigatorAgent(client=BrokenClient())
        evidence = await agent.investigate(Alert(rule="x", entity=ALICE))
        assert any(t["ok"] is False for t in evidence.trace)
