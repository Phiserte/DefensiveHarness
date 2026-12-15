"""Tests for the AssumeRole role-chain tracer."""

import json
from pathlib import Path

from harness.analysis.rolechain import (
    build_chains,
    normalize_event,
    normalize_events,
    trace_actor,
)

FIXTURE = Path(__file__).parent / "fixtures" / "cloudtrail_assumerole.json"

ALICE = "arn:aws:iam::123456789012:user/alice"
ADMIN_ROLE = "arn:aws:iam::123456789012:role/AdminRole"
XACCT_ROLE = "arn:aws:iam::999988887777:role/CrossAcctRole"


def _load():
    return json.loads(FIXTURE.read_text())


class TestNormalize:
    def test_ignores_non_assume_events(self):
        assert normalize_event({"eventName": "DescribeInstances"}) is None

    def test_parses_snake_case_fields(self):
        raw = _load()
        hop = next(h for h in (normalize_event(e) for e in raw) if h and h.role_arn == XACCT_ROLE)
        assert hop.source_key == "ASIAADMIN00000000001"
        assert hop.issued_key == "ASIAXACCT00000000001"

    def test_dedupes_and_drops_noise(self):
        hops = normalize_events(_load())
        # 2 noise events dropped, 1 duplicate AssumeRole collapsed -> 4 hops
        assert len(hops) == 4
        # time-ordered
        assert [h.ts for h in hops] == sorted(h.ts for h in hops)

    def test_missing_response_elements_leaves_empty_minted_key(self):
        hops = normalize_events(_load())
        failed = next(h for h in hops if "ForbiddenRole" in h.role_arn)
        assert failed.issued_key == ""


class TestChainResolution:
    def test_single_actor_merges_all_hops(self):
        identity = trace_actor(_load())
        assert identity is not None
        assert identity.root_actor == ALICE
        assert len(identity.hops) == 4
        assert identity.depth == 3

    def test_members_include_cross_account_role(self):
        identity = trace_actor(_load())
        assert XACCT_ROLE in identity.members

    def test_flags_cross_account_and_deep_chaining(self):
        identity = trace_actor(_load())
        joined = " ".join(identity.anomalies)
        assert "Cross-account" in joined
        assert "Deep role chaining" in joined

    def test_focus_resolves_same_actor_from_any_hop(self):
        by_root = trace_actor(_load(), focus=ALICE)
        by_mid = trace_actor(_load(), focus=ADMIN_ROLE)
        assert by_root is not None and by_mid is not None
        assert by_root.root_actor == by_mid.root_actor == ALICE

    def test_unknown_focus_returns_none(self):
        assert trace_actor(_load(), focus="arn:aws:iam::123456789012:role/DoesNotExist") is None

    def test_no_events_returns_none(self):
        assert trace_actor([{"eventName": "ListBuckets"}]) is None


class TestCycleHandling:
    def test_self_contained_cycle_is_flagged(self):
        # k1 mints k2, k2 mints k1 — no root in the data
        events = [
            {
                "eventID": "c1",
                "eventTime": "2026-01-01T00:00:00Z",
                "eventName": "AssumeRole",
                "userIdentity": {"arn": "role/A", "accessKeyId": "KEY1"},
                "requestParameters": {"roleArn": "role/B"},
                "responseElements": {"credentials": {"accessKeyId": "KEY2"}},
            },
            {
                "eventID": "c2",
                "eventTime": "2026-01-01T00:01:00Z",
                "eventName": "AssumeRole",
                "userIdentity": {"arn": "role/B", "accessKeyId": "KEY2"},
                "requestParameters": {"roleArn": "role/A"},
                "responseElements": {"credentials": {"accessKeyId": "KEY1"}},
            },
        ]
        chains = build_chains(normalize_events(events))
        assert len(chains) == 1
        joined = " ".join(chains[0].anomalies)
        assert "Cycle" in joined or "No root identity" in joined
        # both hops still merged into the one identity
        assert len(chains[0].hops) == 2
