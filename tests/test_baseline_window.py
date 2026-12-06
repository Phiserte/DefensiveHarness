"""compare_to_baseline must look at the alert's time, not "now" (bug from the 2026-12-06 e2e).

Timeline mirrors the cloud lab: normal activity on 12-03, the staged incident
on 12-05 09:55, and the check runs a day later.
"""

import asyncio
import json

from harness.ingest.store import TelemetryStore
from harness.mcp_servers.analytics_server import build

USER = "arn:aws:iam::123456789012:user/soc-lab-baseline"
ALERT_TIME = "2026-12-05T09:55:17Z"


def _ev(eid, t, name, region="us-east-1", err=""):
    return {"eventId": eid, "eventTime": t, "eventName": name, "principal": USER,
            "awsRegion": region, "sourceIP": "198.51.100.7", "errorCode": err}


EVENTS = [
    # normal days
    _ev("n1", "2026-12-03T15:12:21Z", "GetCallerIdentity"),
    _ev("n2", "2026-12-03T15:12:24Z", "ListBuckets"),
    _ev("n3", "2026-12-03T15:12:27Z", "DescribeInstances"),
    _ev("n4", "2026-12-03T15:12:28Z", "GetUser"),
    _ev("n5", "2026-12-03T15:15:41Z", "GetCallerIdentity"),
    _ev("n6", "2026-12-03T15:15:44Z", "ListBuckets"),
    # the incident: before and just after the alert time
    _ev("i1", "2026-12-05T09:55:14Z", "AssumeRole"),
    _ev("i2", "2026-12-05T09:55:20Z", "DescribeInstances", region="eu-west-1"),
    _ev("i3", "2026-12-05T09:55:22Z", "CreateAccessKey", err="AccessDenied"),
    _ev("i4", "2026-12-05T09:55:24Z", "PutUserPolicy", err="AccessDenied"),
]


def _call(tmp_path, **args):
    db = tmp_path / "t.db"
    TelemetryStore(db, read_only=False).upsert_events(EVENTS)
    res = asyncio.run(build(TelemetryStore(db)).call_tool("compare_to_baseline", {"entity": USER, **args}))
    return json.loads(res.content[0].text)


def test_as_of_alert_time_keeps_incident_out_of_baseline(tmp_path):
    out = _call(tmp_path, as_of=ALERT_TIME)
    data = out["data"]
    assert data["recent_window"]["events"] == 4          # includes the denied calls after the alert
    assert data["baseline_window"]["events"] == 6
    assert "CreateAccessKey" not in data["baseline"]["typical_event_names"]
    assert "eu-west-1" not in data["baseline"]["typical_regions"]
    by_kind = {}
    for f in out["findings"]:
        by_kind.setdefault(f["kind"], set()).update(f["evidence_ids"])
    assert by_kind["denied_sensitive_action"] == {"i3", "i4"}
    assert by_kind["new_region"] == {"i2"}
    assert "coverage" not in by_kind


def test_missing_as_of_on_old_alert_is_flagged_not_silent(tmp_path):
    out = _call(tmp_path, as_of="2026-12-06T11:17:00Z")  # a day later, like defaulting to now
    assert out["data"]["recent_window"]["events"] == 0
    coverage = [f for f in out["findings"] if f["kind"] == "coverage"]
    assert coverage and "alert's event time" in coverage[0]["detail"]


def test_default_as_of_says_so(tmp_path):
    out = _call(tmp_path)
    assert out["data"]["as_of_defaulted_to_now"] is True
    coverage = [f for f in out["findings"] if f["kind"] == "coverage"]
    assert coverage and "as_of was not given" in coverage[0]["detail"]


def test_alert_message_states_alert_time():
    from harness.runtime.prompt import alert_message, alert_time
    alert = {"rule": "ssm-secret-read", "approx_time": ALERT_TIME}
    assert alert_time(alert) == ALERT_TIME
    assert f"Alert time: {ALERT_TIME}" in alert_message(alert)
    assert "Alert time" not in alert_message({"rule": "x"})
