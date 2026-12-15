"""Tests for assumed-role search in the event store and the token-budget look-ahead."""

import json
import sqlite3

from harness.ingest.store import EventFilter, TelemetryStore
from harness.mcp_servers.telemetry_server import _compact
from harness.runtime import budgets
from harness.runtime.definitions import BudgetSpec

ROLE = "arn:aws:iam::123456789012:role/log-delivery"


def _assume(eid: str, t: str) -> dict:
    return {"eventId": eid, "eventTime": t, "eventName": "AssumeRole",
            "principal": "AWSService", "principalType": "AWSService",
            "requestParameters": {"roleArn": ROLE, "roleSessionName": "S"}}


def _call(eid: str, t: str) -> dict:
    return {"eventId": eid, "eventTime": t, "eventName": "PutLogEvents",
            "principal": "arn:aws:sts::123456789012:assumed-role/log-delivery/S",
            "requestParameters": {"logGroupName": "g"}}


EVENTS = [_assume("a1", "2026-12-05T01:00:00Z"), _assume("a2", "2026-12-05T02:00:00Z"),
          _call("c1", "2026-12-05T02:01:00Z")]


class TestTargetRoleSearch:
    def test_role_name_finds_who_assumed_it(self, tmp_path):
        db = tmp_path / "t.db"
        TelemetryStore(db, read_only=False).upsert_events(EVENTS)
        store = TelemetryStore(db)
        rows, n = store.query_events(EventFilter(entity="log-delivery", include_target_role=True), 10)
        assert n == 3                                 # 2 AssumeRole into it + 1 call by it
        assert {r["eventId"] for r in rows} == {"a1", "a2", "c1"}

    def test_default_filter_only_counts_what_entity_did(self, tmp_path):
        db = tmp_path / "t.db"
        TelemetryStore(db, read_only=False).upsert_events(EVENTS)
        store = TelemetryStore(db)
        _, n = store.query_events(EventFilter(entity="log-delivery"), 10)
        assert n == 1                                 # baselines/stats must not change
        assert store.event_stats(EventFilter(entity="log-delivery"))["total"] == 1

    def test_old_store_is_migrated_and_backfilled(self, tmp_path):
        db = tmp_path / "old.db"
        with sqlite3.connect(db) as c:               # schema before target_role existed
            c.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY, event_time TEXT NOT NULL, "
                      "event_name TEXT NOT NULL, event_source TEXT, principal TEXT, "
                      "principal_type TEXT, access_key_id TEXT, source_ip TEXT, aws_region TEXT, "
                      "error_code TEXT, read_only INTEGER, doc TEXT NOT NULL, "
                      "ingested_at REAL NOT NULL)")
            for e in EVENTS:
                c.execute("INSERT INTO events VALUES (?,?,?,'',?,'','','','','',0,?,0)",
                          (e["eventId"], e["eventTime"], e["eventName"], e["principal"],
                           json.dumps(e)))
        f = EventFilter(entity=ROLE, include_target_role=True)
        # read-only before migration: falls back to the stored JSON
        assert TelemetryStore(db).query_events(f, 10)[1] == 2
        TelemetryStore(db, read_only=False)          # migrate
        store = TelemetryStore(db)
        assert store._target_role_expr == "target_role"
        assert store.query_events(f, 10)[1] == 2

    def test_compact_shows_target_role(self):
        assert _compact(EVENTS[0])["targetRole"] == ROLE
        assert "targetRole" not in _compact(EVENTS[2])


class TestTokenLookAhead:
    B = BudgetSpec(max_tokens=40000)

    def _state(self, used, prompt, completion, tool_chars=0):
        msgs = [{"role": "assistant", "content": "x"}]
        if tool_chars:
            msgs.append({"role": "tool", "content": "y" * tool_chars})
        return {"tokens": used, "last_prompt_tokens": prompt,
                "last_completion_tokens": completion, "messages": msgs}

    def test_no_estimate_before_first_call(self):
        assert budgets.estimate_next_call({"tokens": 0}) == 0
        assert budgets.exceeded({"tokens": 0}, self.B) is None

    def test_estimate_counts_new_tool_output(self):
        small = budgets.estimate_next_call(self._state(0, 5000, 100))
        big = budgets.estimate_next_call(self._state(0, 5000, 100, tool_chars=8000))
        assert big - small >= 2000

    def test_trips_when_turn_plus_final_answer_wont_fit(self):
        # the real run: 39,520 used before the 9,361-token final call
        assert budgets.exceeded(self._state(39520, 5647, 117, 11000), self.B)
        # plenty left: no trip
        assert budgets.exceeded(self._state(10000, 5000, 100), self.B) is None

    def test_hard_limit_still_applies(self):
        assert budgets.exceeded({"tokens": 40000}, self.B) == "max_tokens (40000)"

    def test_model_sees_tokens_left(self):
        assert "30000 tokens" in budgets.remaining_text({"tokens": 10000}, self.B)
