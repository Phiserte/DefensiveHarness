"""The live monitor: ingest -> detect -> alert -> investigate, on a loop.

One cycle:
  1. If paused (state flag or HARNESS_MONITOR_PAUSED=1), do nothing.
  2. Ingest recent CloudTrail into the store (errors are logged, never fatal).
  3. Read events that arrived since the last cycle, run the Sigma rules, queue
     one alert per (rule, principal, time bucket); duplicates are ignored.
  4. Investigate queued alerts, most urgent first, until a limit is reached.

Cost limits are part of the loop, not an add-on, so a noisy rule cannot run up a bill:
``max_per_hour`` investigations, ``daily_token_cap`` tokens per 24 h, ``max_attempts``
tries per alert. When a limit is hit the remaining alerts simply wait in the queue.
Every event is one JSON line on stdout (CloudWatch-friendly).
"""

from __future__ import annotations

import asyncio
import functools
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from harness.monitor.alerts import Alert, AlertStore
from harness.monitor.detector import Detector

STATE_CURSOR = "scan_cursor"           # ingested_at of the last event scanned
STATE_PAUSED = "paused"                # "1" pauses the loop (kill switch)
STATE_IAM_AT = "last_iam_snapshot"

RunAgent = Callable[[str, dict[str, Any]], Awaitable[Any]]
Ingest = Callable[[bool], dict[str, Any]]      # (snapshot_iam) -> summary


@dataclass
class MonitorConfig:
    agent: str = "soc-supervisor"
    interval_s: float = 300.0
    min_level: str = "medium"
    dedupe_hours: float = 6.0
    max_per_hour: int = 6
    daily_token_cap: int = 1_500_000
    max_attempts: int = 2
    retry_delay_s: float = 120.0           # cooldown before a failed alert is tried again
    initial_lookback_h: float = 24.0       # first start: only look this far back
    scan_limit: int = 50_000
    stale_after_s: float = 1800.0          # an 'investigating' alert older than this is requeued
    iam_every_s: float = 3600.0
    investigate: bool = True               # False = detect and queue only (dry run)
    verbose: bool = False                  # stream every agent step (tool calls, tokens) to the log


def _log(event: str, **kw: Any) -> None:
    print(json.dumps({"ts": round(time.time(), 3), "event": event, **kw}, default=str),
          flush=True)


class Monitor:
    def __init__(self, *, store: Any, alerts: AlertStore, detector: Detector,
                 config: MonitorConfig | None = None, run_agent: RunAgent | None = None,
                 ingest: Ingest | None = None) -> None:
        self.store = store                     # a writable TelemetryStore
        self.alerts = alerts
        self.detector = detector
        self.cfg = config or MonitorConfig()
        self._run_agent = run_agent or functools.partial(_default_run_agent,
                                                         echo=self.cfg.verbose)
        self._ingest = ingest
        self.stop = asyncio.Event()

    # ---- controls -------------------------------------------------------------

    def paused(self) -> bool:
        return (os.getenv("HARNESS_MONITOR_PAUSED", "") == "1"
                or self.alerts.get_state(STATE_PAUSED) == "1")

    def pause(self, on: bool = True) -> None:
        self.alerts.set_state(STATE_PAUSED, "1" if on else "0")

    # ---- one cycle ------------------------------------------------------------

    async def cycle(self) -> dict[str, Any]:
        if self.paused():
            _log("paused")
            return {"paused": True, "counts": self.alerts.counts()}
        summary: dict[str, Any] = {"paused": False}
        requeued = self.alerts.requeue_stale(self.cfg.stale_after_s)
        if requeued:
            _log("requeued_stale", count=requeued)
        summary["ingest"] = await self._do_ingest()
        summary["detected"] = self._detect()
        summary["investigated"] = await self._investigate() if self.cfg.investigate else []
        summary["counts"] = self.alerts.counts()
        _log("cycle", detected=summary["detected"], investigated=len(summary["investigated"]),
             counts=summary["counts"])
        return summary

    async def _do_ingest(self) -> dict[str, Any] | None:
        if self._ingest is None:
            return None
        now = time.time()
        due = now - float(self.alerts.get_state(STATE_IAM_AT, "0") or 0) >= self.cfg.iam_every_s
        try:
            result = await asyncio.to_thread(self._ingest, due)
        except Exception as exc:               # a failed pull must not stop detection/investigation
            _log("ingest_failed", error=f"{type(exc).__name__}: {str(exc)[:300]}")
            return {"error": type(exc).__name__}
        if due:
            self.alerts.set_state(STATE_IAM_AT, str(now))
        _log("ingest", fetched=result.get("events_fetched"), new=result.get("events_new"))
        return {"fetched": result.get("events_fetched"), "new": result.get("events_new")}

    def _detect(self) -> dict[str, int]:
        saved = self.alerts.get_state(STATE_CURSOR)
        cursor = float(saved) if saved else time.time() - self.cfg.initial_lookback_h * 3600
        rows = self.store.events_after(cursor, limit=self.cfg.scan_limit)
        if not rows:
            return {"scanned": 0, "alerts_new": 0, "alerts_seen": 0}
        if len(rows) >= self.cfg.scan_limit and rows[0][0] != rows[-1][0]:
            # The page may have cut a batch in half: stop before the last timestamp and
            # pick it up next cycle, so no event is skipped.
            last = rows[-1][0]
            rows = [r for r in rows if r[0] < last]
        found = self.detector.alerts_for([ev for _, ev in rows])
        added = 0
        for a in found:
            if self.alerts.add(a):
                added += 1
                _log("alert_queued", fingerprint=a.fingerprint, rule=a.rule_title, level=a.level,
                     principal=a.principal, matches=a.alert.get("match_count"),
                     event_time=a.event_time)
        self.alerts.set_state(STATE_CURSOR, repr(rows[-1][0]))
        return {"scanned": len(rows), "alerts_new": added, "alerts_seen": len(found) - added}

    # ---- investigations -------------------------------------------------------

    def _limit_reached(self) -> str:
        now = time.time()
        if self.alerts.started_since(now - 3600) >= self.cfg.max_per_hour:
            return "hourly_limit"
        if self.alerts.tokens_since(now - 86400) >= self.cfg.daily_token_cap:
            return "daily_token_cap"
        return ""

    async def _investigate(self) -> list[dict[str, Any]]:
        done: list[dict[str, Any]] = []
        while not self.stop.is_set():
            if self.paused():
                break
            reason = self._limit_reached()
            if reason:
                _log("limit_reached", limit=reason, waiting=self.alerts.counts()["new"])
                break
            alert = self.alerts.claim_next(self.cfg.max_attempts)
            if alert is None:
                break
            done.append(await self._investigate_one(alert))
        return done

    async def _investigate_one(self, alert: Alert) -> dict[str, Any]:
        _log("investigating", fingerprint=alert.fingerprint, level=alert.level,
             rule=alert.rule_title, attempt=alert.attempts)
        try:
            res = await self._run_agent(self.cfg.agent, alert.alert)
        except Exception as exc:
            status = self.alerts.fail(alert.fingerprint, f"{type(exc).__name__}: {exc}",
                                      max_attempts=self.cfg.max_attempts,
                                      retry_delay_s=self.cfg.retry_delay_s)
            _log("investigation_error", fingerprint=alert.fingerprint, status=status,
                 error=type(exc).__name__)
            return {"fingerprint": alert.fingerprint, "status": status}
        if getattr(res, "stopped_reason", "") in ("rate_limited", "error") or not getattr(
                res, "verdict", None):
            status = self.alerts.fail(
                alert.fingerprint, f"{res.stopped_reason}: {str(res.error or '')[:300]}",
                max_attempts=self.cfg.max_attempts, tokens=res.tokens,
                case_id=res.case_id, run_id=res.run_id, retry_delay_s=self.cfg.retry_delay_s)
            _log("investigation_incomplete", fingerprint=alert.fingerprint, status=status,
                 reason=res.stopped_reason)
            return {"fingerprint": alert.fingerprint, "status": status}
        self.alerts.finish(alert.fingerprint, verdict=res.verdict, confidence=res.confidence,
                           case_id=res.case_id, run_id=res.run_id, tokens=res.tokens)
        _log("investigated", fingerprint=alert.fingerprint, verdict=res.verdict,
             confidence=res.confidence, tokens=res.tokens, case_id=res.case_id,
             summary=str(getattr(res, "summary", "") or "")[:1500],
             findings=[{"detail": str(f.detail)[:300], "confidence": f.confidence}
                       for f in (getattr(res, "findings", None) or [])[:5]])
        return {"fingerprint": alert.fingerprint, "status": "done", "verdict": res.verdict}

    # ---- forever --------------------------------------------------------------

    async def run_forever(self) -> None:
        _log("monitor_started", agent=self.cfg.agent, interval_s=self.cfg.interval_s,
             min_level=self.cfg.min_level, max_per_hour=self.cfg.max_per_hour,
             daily_token_cap=self.cfg.daily_token_cap, investigate=self.cfg.investigate)
        while not self.stop.is_set():
            try:
                await self.cycle()
            except Exception as exc:           # one bad cycle must not kill the monitor
                _log("cycle_error", error=f"{type(exc).__name__}: {str(exc)[:300]}")
            try:
                await asyncio.wait_for(self.stop.wait(), timeout=self.cfg.interval_s)
            except asyncio.TimeoutError:
                pass
        _log("monitor_stopped")


async def _default_run_agent(agent: str, alert: dict[str, Any], echo: bool = False) -> Any:
    from harness.runtime.runner import run_agent

    return await run_agent(agent, alert, echo=echo)
