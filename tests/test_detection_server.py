"""detection_server: Sigma rules from detections/ run over events in the store."""

import asyncio
import json

from harness.ingest.store import TelemetryStore
from harness.mcp_servers.detection_server import build

ROOT_RULE = "8ad1600d-e9dc-4251-b0ee-a65268f29add"          # sigma/aws_root_account_usage
TRAIL_RULE = "4db60cc0-36fb-42b7-9b58-a5b53019fb74"         # sigma/aws_cloudtrail_disable_logging
IAM_DENIED_RULE = "8799287c-44f6-41e8-8063-04cd3dd7d62a"    # local/aws_iam_sensitive_write_denied

USER = "arn:aws:iam::123456789012:user/soc-lab-baseline"


def _ev(eid, t, name, source, principal=USER, err="", **extra):
    return {"eventId": eid, "eventTime": t, "eventName": name, "eventSource": source,
            "principal": principal, "awsRegion": "us-east-1", "sourceIP": "198.51.100.7",
            "errorCode": err, "userIdentity": {"type": "IAMUser", "arn": principal}, **extra}


EVENTS = [
    # (not ListBuckets: SigmaHQ's aws_enum_buckets flags that for IAM users)
    _ev("benign", "2026-12-05T09:50:00Z", "DescribeInstances", "ec2.amazonaws.com"),
    _ev("root", "2026-12-05T09:51:00Z", "ConsoleLogin", "signin.amazonaws.com",
        principal="arn:aws:iam::123456789012:root",
        userIdentity={"type": "Root", "arn": "arn:aws:iam::123456789012:root"}),
    _ev("trail", "2026-12-05T09:52:00Z", "StopLogging", "cloudtrail.amazonaws.com"),
    _ev("deny1", "2026-12-05T09:55:22Z", "CreateAccessKey", "iam.amazonaws.com", err="AccessDenied"),
    _ev("deny2", "2026-12-05T09:55:24Z", "PutUserPolicy", "iam.amazonaws.com", err="AccessDenied"),
    _ev("allowed", "2026-12-05T09:56:00Z", "CreateAccessKey", "iam.amazonaws.com"),
]

WINDOW = {"since": "2026-12-05T00:00:00Z", "until": "2026-12-06T00:00:00Z"}


def _call(tmp_path, tool, args):
    db = tmp_path / "t.db"
    TelemetryStore(db, read_only=False).upsert_events(EVENTS)
    res = asyncio.run(build(TelemetryStore(db)).call_tool(tool, args))
    return json.loads(res.content[0].text)


def _evidence_by_rule(out):
    return {f["data"]["rule_id"]: set(f["evidence_ids"])
            for f in out["findings"] if f["kind"] == "detection"}


def test_rules_match_the_right_events(tmp_path):
    out = _call(tmp_path, "run_detections", WINDOW)
    assert out["ok"]
    assert out["data"]["events_scanned"] == len(EVENTS)
    hits = _evidence_by_rule(out)
    assert hits[ROOT_RULE] == {"root"}
    assert hits[TRAIL_RULE] == {"trail"}
    assert hits[IAM_DENIED_RULE] == {"deny1", "deny2"}      # the allowed call is not a hit
    assert all("benign" not in ids for ids in hits.values())


def test_entity_narrows_the_run(tmp_path):
    out = _call(tmp_path, "run_detections", {**WINDOW, "entity": "root"})
    hits = _evidence_by_rule(out)
    assert ROOT_RULE in hits
    assert IAM_DENIED_RULE not in hits and TRAIL_RULE not in hits


def test_min_level_filters_and_is_validated(tmp_path):
    out = _call(tmp_path, "run_detections", {**WINDOW, "min_level": "critical"})
    assert ROOT_RULE not in _evidence_by_rule(out)            # root usage is medium
    bad = _call(tmp_path, "run_detections", {**WINDOW, "min_level": "severe"})
    assert not bad["ok"] and "min_level" in bad["error"]


def test_bad_time_is_an_error_not_a_crash(tmp_path):
    out = _call(tmp_path, "run_detections", {"since": "yesterday"})
    assert not out["ok"]


def test_list_rules_includes_vendored_and_local(tmp_path):
    out = _call(tmp_path, "list_rules", {})
    ids = {r["id"] for r in out["data"]["rules"]}
    assert {ROOT_RULE, TRAIL_RULE, IAM_DENIED_RULE} <= ids
    assert out["data"]["rules_loaded"] >= 50
    persistence = _call(tmp_path, "list_rules", {"tactic": "persistence"})
    assert all("persistence" in r["attack_tactics"] for r in persistence["data"]["rules"])
