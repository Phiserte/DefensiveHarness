"""Turn Sigma rule hits into alerts.

Hits are grouped by (rule, principal, time bucket): fifty matching events from one
principal inside a bucket become ONE alert citing up to 50 event ids, not fifty
investigations. The fingerprint is stable, so the same group found again (a later
scan, a restart) is the same alert and the queue ignores it.
"""

from __future__ import annotations

import hashlib
from typing import Any

from harness.detect.sigma_engine import LEVEL_RANK, SigmaEngine
from harness.mcp_servers.common import parse_iso
from harness.monitor.alerts import NewAlert

MAX_EVENT_IDS = 50


class Detector:
    def __init__(self, engine: SigmaEngine, *, min_level: str = "medium",
                 dedupe_hours: float = 6.0, ignore_principals: list[str] | None = None) -> None:
        if min_level not in LEVEL_RANK:
            raise ValueError(f"min_level must be one of {sorted(LEVEL_RANK, key=LEVEL_RANK.get)}")
        self.engine = engine
        self.min_level = min_level
        self.bucket_s = max(60.0, float(dedupe_hours) * 3600.0)
        # Principals whose events never raise alerts (the monitor's own role, whose routine
        # AssumeRole calls would otherwise make it investigate itself). Plain substring match.
        self.ignore_principals = [p for p in (ignore_principals or []) if p]

    def alerts_for(self, events: list[dict[str, Any]]) -> list[NewAlert]:
        groups: dict[tuple[str, str, int], dict[str, Any]] = {}
        for ev in events:
            who = str(ev.get("principal") or "")
            if any(p in who for p in self.ignore_principals):
                continue
            matches = self.engine.match(ev, min_level=self.min_level)
            if not matches:
                continue
            principal = str(ev.get("principal") or "")
            bucket = self._bucket(ev)
            for info in matches:
                g = groups.setdefault((info.id, principal, bucket), {
                    "info": info, "first": ev, "count": 0, "ids": []})
                g["count"] += 1
                eid = ev.get("eventId")
                if eid and len(g["ids"]) < MAX_EVENT_IDS and eid not in g["ids"]:
                    g["ids"].append(str(eid))
                if str(ev.get("eventTime") or "") < str(g["first"].get("eventTime") or ""):
                    g["first"] = ev
        return [self._alert(key, g) for key, g in groups.items()]

    def _bucket(self, ev: dict[str, Any]) -> int:
        try:
            return int(parse_iso(str(ev.get("eventTime"))).timestamp() // self.bucket_s)
        except (ValueError, TypeError):
            return 0

    def _alert(self, key: tuple[str, str, int], g: dict[str, Any]) -> NewAlert:
        rule_id, principal, bucket = key
        info, first = g["info"], g["first"]
        fingerprint = hashlib.sha256(f"{rule_id}|{principal}|{bucket}".encode()).hexdigest()[:16]
        alert = {
            "alert_id": fingerprint,
            "source": "sigma-monitor",
            "reason": f"Detection rule matched: {info.title}",
            "rule_id": rule_id,
            "level": info.level,
            "attack_techniques": list(info.attack_techniques),
            "match_count": g["count"],
            "event_ids": g["ids"],
            "eventId": first.get("eventId"),
            "eventTime": first.get("eventTime"),
            "eventName": first.get("eventName"),
            "eventSource": first.get("eventSource"),
            "principal": principal,
            "sourceIP": first.get("sourceIP"),
            "awsRegion": first.get("awsRegion"),
            "errorCode": first.get("errorCode") or "",
        }
        return NewAlert(fingerprint=fingerprint, rule_id=rule_id, rule_title=info.title,
                        level=info.level, priority=LEVEL_RANK[info.level], principal=principal,
                        event_time=str(first.get("eventTime") or ""), alert=alert)
