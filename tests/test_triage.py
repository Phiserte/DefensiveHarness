"""Tests for the triage agent: rules fallback, LLM path, and accuracy scoring."""

import pytest

from harness.soc.contracts import Alert
from harness.soc.llm import MockLLM
from harness.soc.triage import TriageAgent, accuracy, rules_verdict


class TestRulesVerdict:
    def test_critical_is_urgent(self):
        v = rules_verdict(Alert(rule="r", severity="critical"))
        assert v.decision == "urgent"
        assert v.source == "rules"

    def test_high_is_escalate(self):
        assert rules_verdict(Alert(rule="r", severity="high")).decision == "escalate"

    def test_low_benign_is_dismiss(self):
        assert rules_verdict(Alert(rule="r", severity="low")).decision == "dismiss"

    def test_successful_sensitive_action_is_urgent(self):
        alert = Alert(
            rule="iam-change",
            severity="low",
            events=[{"eventName": "PutUserPolicy", "errorCode": ""}],
        )
        assert rules_verdict(alert).decision == "urgent"

    def test_denied_sensitive_action_is_escalate(self):
        alert = Alert(
            rule="iam-change",
            severity="low",
            events=[{"eventName": "PutUserPolicy", "errorCode": "AccessDenied"}],
        )
        assert rules_verdict(alert).decision == "escalate"


class TestTriageAgent:
    async def test_no_llm_uses_rules(self):
        agent = TriageAgent(llm=None)
        v = await agent.triage(Alert(rule="r", severity="critical"))
        assert v.decision == "urgent"
        assert v.source == "rules"

    async def test_llm_verdict_is_used(self):
        llm = MockLLM('{"decision": "dismiss", "reason": "benign", "confidence": 0.9}')
        agent = TriageAgent(llm=llm)
        v = await agent.triage(Alert(rule="r", severity="critical"))
        assert v.decision == "dismiss"
        assert v.source == "llm"

    async def test_invalid_llm_output_falls_back_to_rules(self):
        llm = MockLLM("I cannot comply with JSON today")
        agent = TriageAgent(llm=llm, max_retries=2)
        v = await agent.triage(Alert(rule="r", severity="critical"))
        assert v.source == "rules"
        assert v.decision == "urgent"
        assert "LLM fallback" in v.reason

    async def test_accepts_dict_alert(self):
        agent = TriageAgent(llm=None)
        v = await agent.triage({"rule": "r", "severity": "high"})
        assert v.decision == "escalate"


class TestAccuracy:
    async def test_scores_rules_agent(self):
        agent = TriageAgent(llm=None)
        labeled = [
            (Alert(rule="a", severity="critical"), "urgent"),
            (Alert(rule="b", severity="high"), "escalate"),
            (Alert(rule="c", severity="low"), "dismiss"),
        ]
        report = await accuracy(agent, labeled)
        assert report["n"] == 3
        assert report["accuracy"] == pytest.approx(1.0)
        assert set(report["confusion_matrix"]) == {"dismiss", "escalate", "urgent"}
