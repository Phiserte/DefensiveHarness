"""Live monitor: alert queue, detector, loop, cost limits, failure handling.

Runs on SQLite and (when HARNESS_TEST_PG_URL is set) Postgres. The model is faked, so
no test spends tokens.
"""

import asyncio
import threading
import time
from types import SimpleNamespace

import pytest

from harness.detect.sigma_engine import SigmaEngine
from harness.ingest.store import TelemetryStore
from harness.monitor import AlertStore, Detector, Monitor, MonitorConfig, NewAlert

RULE = """\
title: Test IAM user created
id: 11111111-1111-4111-8111-111111111111
status: test
description: A new IAM user was created.
level: high
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateUser
  condition: selection
falsepositives:
  - Normal onboarding
tags:
  - attack.persistence
  - attack.t1136.003
"""

ALICE = "arn:aws:iam::1:user/alice"
BOB = "arn:aws:iam::1:user/bob"


def _ev(eid, who=ALICE, name="CreateUser", source="iam.amazonaws.com",
        t="2026-12-12T10:00:00Z"):
    return {"eventId": eid, "eventTime": t, "eventName": name, "eventSource": source,
            "principal": who, "principalType": "IAMUser", "accessKeyId": "AKIAX",
            "sourceIP": "198.51.100.7", "awsRegion": "ap-south-1", "errorCode": "",
            "readOnly": False}


def _na(fp, priority=2, level="medium"):
    return NewAlert(fingerprint=fp, rule_id="r", rule_title="Rule " + fp, level=level,
                    priority=priority, principal=ALICE, event_time="t",
                    alert={"alert_id": fp, "principal": ALICE})


class FakeRun:
    """Stands in for run_agent: records calls, returns a canned result or raises."""

    def __init__(self, verdict="escalate", tokens=1000, stopped="done", boom=False):
        self.calls, self.verdict, self.tokens = [], verdict, tokens
        self.stopped, self.boom = stopped, boom

    async def __call__(self, agent, alert):
        self.calls.append((agent, alert["alert_id"]))
        if self.boom:
            raise RuntimeError("model unavailable")
        return SimpleNamespace(verdict=self.verdict if self.stopped == "done" else None,
                               confidence=0.8, case_id="case-1", run_id="run-1",
                               tokens=self.tokens, stopped_reason=self.stopped, error="x")


@pytest.fixture
def rules_dir(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "create_user.yml").write_text(RULE)
    return d


@pytest.fixture
def alerts(target):
    a = AlertStore(target)
    yield a
    a.close()


def _monitor(tmp_path, alerts, rules_dir, run=None, ingest=None, **cfg):
    store = TelemetryStore(tmp_path / "events.db", read_only=False)
    config = MonitorConfig(**{"interval_s": 0.05, **cfg})
    det = Detector(SigmaEngine.from_dirs([rules_dir]), min_level="medium")
    return Monitor(store=store, alerts=alerts, detector=det, config=config,
                   run_agent=run or FakeRun(), ingest=ingest), store


# ---- alert queue ---------------------------------------------------------------

def test_add_ignores_a_duplicate_fingerprint(alerts):
    assert alerts.add(_na("a")) is True
    assert alerts.add(_na("a")) is False
    assert alerts.counts()["new"] == 1


def test_claim_takes_most_urgent_then_oldest_and_only_once(alerts):
    alerts.add(_na("low1", priority=1))
    time.sleep(0.01)
    alerts.add(_na("high1", priority=3))
    time.sleep(0.01)
    alerts.add(_na("high2", priority=3))
    order = [alerts.claim_next().fingerprint for _ in range(3)]
    assert order == ["high1", "high2", "low1"]
    assert alerts.claim_next() is None
    assert alerts.counts()["investigating"] == 3


def test_concurrent_workers_never_claim_the_same_alert(alerts):
    for i in range(12):
        alerts.add(_na(f"a{i}"))
    got, lock = [], threading.Lock()

    def worker():
        while (a := alerts.claim_next()) is not None:
            with lock:
                got.append(a.fingerprint)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(got) == sorted(f"a{i}" for i in range(12))      # each exactly once


def test_failed_alert_waits_out_its_cooldown(alerts):
    alerts.add(_na("a"))
    a = alerts.claim_next(max_attempts=3)
    assert alerts.fail(a.fingerprint, "boom", max_attempts=3, retry_delay_s=0.2) == "new"
    assert alerts.claim_next(max_attempts=3) is None                     # still cooling down
    time.sleep(0.25)
    assert alerts.claim_next(max_attempts=3).attempts == 2


def test_fail_retries_then_gives_up(alerts):
    alerts.add(_na("a"))
    first = alerts.claim_next(max_attempts=2)
    assert alerts.fail(first.fingerprint, "boom", max_attempts=2, tokens=50) == "new"
    second = alerts.claim_next(max_attempts=2)
    assert second.attempts == 2
    assert alerts.fail(second.fingerprint, "boom again", max_attempts=2, tokens=70) == "failed"
    assert alerts.claim_next(max_attempts=2) is None
    row = alerts.get("a")
    assert row.status == "failed" and row.tokens == 120 and "boom again" in row.error


def test_finish_adds_to_tokens_already_spent(alerts):
    alerts.add(_na("a"))
    a = alerts.claim_next()
    alerts.fail(a.fingerprint, "x", max_attempts=3, tokens=40)
    a = alerts.claim_next(max_attempts=3)
    alerts.finish(a.fingerprint, verdict="dismiss", confidence=0.9, case_id="c", run_id="r",
                  tokens=60)
    row = alerts.get("a")
    assert (row.status, row.verdict, row.tokens, row.error) == ("done", "dismiss", 100, None)


def test_stale_investigations_are_requeued(alerts):
    alerts.add(_na("a"))
    alerts.claim_next()
    assert alerts.requeue_stale(older_than_s=3600) == 0           # recent: left alone
    time.sleep(0.05)
    assert alerts.requeue_stale(older_than_s=0.01) == 1
    assert alerts.claim_next().fingerprint == "a"


def test_window_counters_and_state(alerts):
    alerts.add(_na("a"))
    a = alerts.claim_next()
    alerts.finish(a.fingerprint, verdict="dismiss", confidence=0.5, case_id=None, run_id=None,
                  tokens=900)
    assert alerts.started_since(time.time() - 60) == 1
    assert alerts.started_since(time.time() + 60) == 0
    assert alerts.tokens_since(time.time() - 60) == 900
    assert alerts.get_state("k", "dflt") == "dflt"
    alerts.set_state("k", "v1")
    alerts.set_state("k", "v2")
    assert alerts.get_state("k") == "v2"


# ---- detector ------------------------------------------------------------------

def test_detector_groups_by_rule_principal_and_bucket(rules_dir):
    det = Detector(SigmaEngine.from_dirs([rules_dir]), min_level="medium", dedupe_hours=6)
    events = [_ev("e1"), _ev("e2", t="2026-12-12T10:30:00Z"), _ev("e3", who=BOB),
              _ev("e4", t="2026-12-12T20:00:00Z"),                      # next 6h bucket
              _ev("e5", name="ListUsers")]                              # no rule matches
    found = {(a.principal, a.event_time): a for a in det.alerts_for(events)}
    assert len(found) == 3
    first = found[(ALICE, "2026-12-12T10:00:00Z")]
    assert first.alert["match_count"] == 2 and first.alert["event_ids"] == ["e1", "e2"]
    assert first.alert["level"] == "high" and first.priority > 0
    assert first.alert["source"] == "sigma-monitor" and first.alert["eventId"] == "e1"
    again = det.alerts_for([_ev("e1"), _ev("e2", t="2026-12-12T10:30:00Z")])[0]
    assert again.fingerprint == first.fingerprint                       # stable across scans


def test_detector_respects_min_level(rules_dir):
    det = Detector(SigmaEngine.from_dirs([rules_dir]), min_level="critical")
    assert det.alerts_for([_ev("e1")]) == []
    with pytest.raises(ValueError):
        Detector(SigmaEngine.from_dirs([rules_dir]), min_level="nonsense")


# ---- the loop ------------------------------------------------------------------

def test_cycle_detects_queues_investigates_and_does_not_repeat(tmp_path, alerts, rules_dir):
    run = FakeRun()
    mon, store = _monitor(tmp_path, alerts, rules_dir, run=run)
    store.upsert_events([_ev("e1"), _ev("e2"), _ev("e3", who=BOB)])
    s = asyncio.run(mon.cycle())
    assert s["detected"]["alerts_new"] == 2 and len(s["investigated"]) == 2
    assert s["counts"]["done"] == 2 and len(run.calls) == 2
    s2 = asyncio.run(mon.cycle())                                       # nothing new arrived
    assert s2["detected"]["scanned"] == 0 and len(run.calls) == 2
    store.close()


def test_late_arriving_old_events_are_still_detected(tmp_path, alerts, rules_dir):
    mon, store = _monitor(tmp_path, alerts, rules_dir)
    store.upsert_events([_ev("e1")])
    asyncio.run(mon.cycle())
    time.sleep(0.02)
    store.upsert_events([_ev("late", who=BOB, t="2020-01-01T00:00:00Z")])   # old event time
    s = asyncio.run(mon.cycle())
    assert s["detected"]["alerts_new"] == 1                              # cursor is arrival time
    store.close()


def test_same_detection_found_again_is_not_a_new_alert(tmp_path, alerts, rules_dir):
    mon, store = _monitor(tmp_path, alerts, rules_dir, investigate=False)
    store.upsert_events([_ev("e1")])
    asyncio.run(mon.cycle())
    time.sleep(0.02)
    store.upsert_events([_ev("e9", t="2026-12-12T10:45:00Z")])           # same rule, principal, bucket
    s = asyncio.run(mon.cycle())
    assert s["detected"] == {"scanned": 1, "alerts_new": 0, "alerts_seen": 1}
    assert alerts.counts()["new"] == 1
    store.close()


def test_dry_run_queues_but_never_calls_the_agent(tmp_path, alerts, rules_dir):
    run = FakeRun()
    mon, store = _monitor(tmp_path, alerts, rules_dir, run=run, investigate=False)
    store.upsert_events([_ev("e1")])
    s = asyncio.run(mon.cycle())
    assert s["investigated"] == [] and run.calls == [] and alerts.counts()["new"] == 1
    store.close()


def test_hourly_limit_leaves_the_rest_waiting(tmp_path, alerts, rules_dir):
    run = FakeRun()
    mon, store = _monitor(tmp_path, alerts, rules_dir, run=run, max_per_hour=1)
    store.upsert_events([_ev("e1"), _ev("e2", who=BOB)])
    s = asyncio.run(mon.cycle())
    assert len(run.calls) == 1 and s["counts"]["new"] == 1 and s["counts"]["done"] == 1
    store.close()


def test_daily_token_cap_stops_investigations(tmp_path, alerts, rules_dir):
    run = FakeRun(tokens=900)
    mon, store = _monitor(tmp_path, alerts, rules_dir, run=run, daily_token_cap=1000)
    store.upsert_events([_ev("e1"), _ev("e2", who=BOB), _ev("e3", who="arn:aws:iam::1:user/c")])
    asyncio.run(mon.cycle())
    assert len(run.calls) == 2                       # 900 < 1000 allows a second; 1800 stops the third
    assert alerts.counts()["new"] == 1
    store.close()


def test_kill_switch_pauses_everything(tmp_path, alerts, rules_dir, monkeypatch):
    run = FakeRun()
    mon, store = _monitor(tmp_path, alerts, rules_dir, run=run)
    store.upsert_events([_ev("e1")])
    mon.pause()
    assert asyncio.run(mon.cycle())["paused"] is True and run.calls == []
    assert alerts.counts()["new"] == 0                                   # not even detected
    mon.pause(False)
    monkeypatch.setenv("HARNESS_MONITOR_PAUSED", "1")                    # env switch works too
    assert asyncio.run(mon.cycle())["paused"] is True
    monkeypatch.delenv("HARNESS_MONITOR_PAUSED")
    assert asyncio.run(mon.cycle())["paused"] is False and len(run.calls) == 1
    store.close()


def test_agent_failure_is_retried_then_marked_failed(tmp_path, alerts, rules_dir):
    run = FakeRun(boom=True)
    mon, store = _monitor(tmp_path, alerts, rules_dir, run=run, max_attempts=2,
                          retry_delay_s=0.1)
    store.upsert_events([_ev("e1")])
    asyncio.run(mon.cycle())
    assert alerts.counts()["new"] == 1 and len(run.calls) == 1           # back in the queue, cooling
    asyncio.run(mon.cycle())
    assert len(run.calls) == 1                                           # no instant retry
    time.sleep(0.15)
    asyncio.run(mon.cycle())
    assert alerts.counts()["failed"] == 1 and len(run.calls) == 2
    time.sleep(0.15)
    asyncio.run(mon.cycle())
    assert len(run.calls) == 2                                           # no more attempts
    store.close()


def test_incomplete_run_is_retried_not_recorded_as_a_verdict(tmp_path, alerts, rules_dir):
    run = FakeRun(stopped="rate_limited")
    mon, store = _monitor(tmp_path, alerts, rules_dir, run=run, max_attempts=3)
    store.upsert_events([_ev("e1")])
    asyncio.run(mon.cycle())
    row = alerts.list()[0]
    assert row.status == "new" and row.verdict is None and len(run.calls) == 1
    store.close()


def test_a_failed_ingest_does_not_stop_detection(tmp_path, alerts, rules_dir):
    def broken(_snapshot):
        raise ConnectionError("aws unreachable")

    run = FakeRun()
    mon, store = _monitor(tmp_path, alerts, rules_dir, run=run, ingest=broken)
    store.upsert_events([_ev("e1")])
    s = asyncio.run(mon.cycle())
    assert s["ingest"] == {"error": "ConnectionError"} and len(run.calls) == 1
    store.close()


def test_ingest_runs_each_cycle_and_iam_snapshot_only_when_due(tmp_path, alerts, rules_dir):
    seen = []

    def ingest(snapshot):
        seen.append(snapshot)
        return {"events_fetched": 0, "events_new": 0}

    mon, store = _monitor(tmp_path, alerts, rules_dir, ingest=ingest, iam_every_s=3600)
    asyncio.run(mon.cycle())
    asyncio.run(mon.cycle())
    assert seen == [True, False]
    store.close()


def test_run_forever_stops_on_signal(tmp_path, alerts, rules_dir):
    mon, store = _monitor(tmp_path, alerts, rules_dir)

    async def go():
        task = asyncio.create_task(mon.run_forever())
        await asyncio.sleep(0.2)
        mon.stop.set()
        await asyncio.wait_for(task, timeout=3)

    asyncio.run(go())
    store.close()


def test_the_log_carries_the_alert_and_the_verdict_text(tmp_path, alerts, rules_dir, capsys):
    import json as _json

    class Run(FakeRun):
        async def __call__(self, agent, alert):
            res = await super().__call__(agent, alert)
            res.summary = "Alice created a user from a new IP."
            res.findings = [SimpleNamespace(detail="CreateUser by alice", confidence=0.8)]
            return res

    mon, store = _monitor(tmp_path, alerts, rules_dir, run=Run())
    store.upsert_events([_ev("e1")])
    asyncio.run(mon.cycle())
    lines = [_json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    queued = next(x for x in lines if x["event"] == "alert_queued")
    assert queued["rule"] == "Test IAM user created" and queued["principal"] == ALICE
    assert queued["level"] == "high" and queued["matches"] == 1
    done = next(x for x in lines if x["event"] == "investigated")
    assert done["verdict"] == "escalate" and "new IP" in done["summary"]
    assert done["findings"] == [{"detail": "CreateUser by alice", "confidence": 0.8}]
    store.close()


def test_verbose_flag_turns_on_the_agent_step_echo(tmp_path, alerts, rules_dir, monkeypatch):
    seen = {}

    async def fake_default(agent, alert, echo=False):
        seen["echo"] = echo
        return SimpleNamespace(verdict="dismiss", confidence=0.5, case_id="c", run_id="r",
                               tokens=1, stopped_reason="done", error=None)

    monkeypatch.setattr("harness.monitor.loop._default_run_agent", fake_default)
    store = TelemetryStore(tmp_path / "e.db", read_only=False)
    det = Detector(SigmaEngine.from_dirs([rules_dir]), min_level="medium")
    mon = Monitor(store=store, alerts=alerts, detector=det,
                  config=MonitorConfig(verbose=True))
    store.upsert_events([_ev("e1")])
    asyncio.run(mon.cycle())
    assert seen == {"echo": True}
    store.close()


def test_ignored_principals_never_raise_alerts(rules_dir):
    own = "arn:aws:sts::1:assumed-role/monitor-task/abc123"
    det = Detector(SigmaEngine.from_dirs([rules_dir]), min_level="medium",
                   ignore_principals=["assumed-role/monitor-task/"])
    found = det.alerts_for([_ev("e1", who=own), _ev("e2", who=ALICE)])
    assert [a.principal for a in found] == [ALICE]
    assert Detector(SigmaEngine.from_dirs([rules_dir])).alerts_for([_ev("e1", who=own)])  # off by default
