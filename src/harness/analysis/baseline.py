"""Rules-based behaviour baseline and deviation checks (no I/O).

Pure functions over lists of normalized events, so they can be unit-tested,
served by the analytics MCP server, and later replaced or complemented by an
ML model exposing the same tool contract.

Ported from the old ``InvestigatorAgent._compare_to_baseline`` and
``aws_telemetry.build_baselines``; the history/recent split is now an input.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

# API calls that matter for credential access, persistence, privilege change,
# or defence evasion.
SENSITIVE_EVENTS = frozenset({
    "GetParameter", "GetParameters", "GetSecretValue",
    "CreateAccessKey", "UpdateAccessKey", "CreateUser", "CreateLoginProfile",
    "UpdateLoginProfile", "PutUserPolicy", "AttachUserPolicy", "PutRolePolicy",
    "AttachRolePolicy", "UpdateAssumeRolePolicy", "AddUserToGroup",
    "DeleteTrail", "StopLogging", "UpdateTrail", "PutEventSelectors",
    "PutBucketPolicy", "DeleteBucketPolicy",
})

MIN_BASELINE_EVENTS = 5   # fewer than this -> baseline is weak; say so


def build_baseline(history: list[dict[str, Any]]) -> dict[str, Any]:
    """Normal-activity profile from historical events of one principal."""
    hours: set[int] = set()
    days: set[str] = set()
    for e in history:
        t = _parse(e.get("eventTime", ""))
        if t:
            hours.add(t.hour)
            days.add(t.strftime("%Y-%m-%d"))
    names = Counter(str(e.get("eventName", "")) for e in history)
    return {
        "sample_size": len(history),
        "typical_regions": sorted({str(e.get("awsRegion")) for e in history if e.get("awsRegion")}),
        "typical_source_ips": sorted({str(e.get("sourceIP")) for e in history if e.get("sourceIP")}),
        "typical_event_names": [n for n, _ in names.most_common(25)],
        "typical_hours_utc": sorted(hours),
        "active_days": len(days),
        "avg_events_per_active_day": round(len(history) / max(1, len(days)), 1),
        "error_rate": round(sum(1 for e in history if e.get("errorCode")) / max(1, len(history)), 3),
        "weak": len(history) < MIN_BASELINE_EVENTS,
    }


def compare(recent: list[dict[str, Any]], baseline: dict[str, Any]) -> list[dict[str, Any]]:
    """Deviation findings for recent events vs a baseline.

    Each finding: {kind, detail, evidence_ids, confidence, data}. Evidence ids
    are the recent events that triggered it. Confidence is lowered when the
    baseline is weak.
    """
    if not recent:
        return []
    weak = bool(baseline.get("weak")) or not baseline.get("sample_size")
    damp = 0.6 if weak else 1.0

    regions = set(baseline.get("typical_regions") or [])
    ips = set(baseline.get("typical_source_ips") or [])
    names = set(baseline.get("typical_event_names") or [])
    hours = set(baseline.get("typical_hours_utc") or [])

    new_region: dict[str, list[str]] = {}
    new_ip: dict[str, list[str]] = {}
    new_name: dict[str, list[str]] = {}
    sensitive_ok: dict[str, list[str]] = {}
    sensitive_denied: dict[str, list[str]] = {}
    off_hours: list[str] = []

    for e in recent:
        eid = str(e.get("eventId", ""))
        region, ip = str(e.get("awsRegion", "")), str(e.get("sourceIP", ""))
        name, err = str(e.get("eventName", "")), str(e.get("errorCode", ""))
        if regions and region and region not in regions:
            new_region.setdefault(region, []).append(eid)
        if ips and ip and ip not in ips:
            new_ip.setdefault(ip, []).append(eid)
        if names and name and name not in names:
            new_name.setdefault(name, []).append(eid)
        if name in SENSITIVE_EVENTS:
            (sensitive_denied if err else sensitive_ok).setdefault(name, []).append(eid)
        t = _parse(e.get("eventTime", ""))
        if hours and t and t.hour not in hours:
            off_hours.append(eid)

    out: list[dict[str, Any]] = []

    def add(kind: str, detail: str, ids: list[str], conf: float, **data: Any) -> None:
        out.append({"kind": kind, "detail": detail, "evidence_ids": ids[:50],
                    "confidence": round(conf * damp, 2), "data": data})

    for name, ids in sorted(sensitive_ok.items()):
        add("sensitive_action", f"Sensitive action {name} succeeded.", ids, 0.8, event_name=name)
    for name, ids in sorted(sensitive_denied.items()):
        add("denied_sensitive_action",
            f"Sensitive action {name} was attempted and denied (possible probing or "
            "privilege-escalation attempt).", ids, 0.85, event_name=name)
    for region, ids in sorted(new_region.items()):
        add("new_region", f"Activity in region {region}, not seen in baseline "
            f"{sorted(regions)}.", ids, 0.75, region=region)
    for ip, ids in sorted(new_ip.items()):
        add("new_source_ip", f"Activity from source IP {ip}, not seen in baseline.",
            ids, 0.6, source_ip=ip)
    unseen = {n: ids for n, ids in new_name.items() if n not in SENSITIVE_EVENTS}
    if unseen:
        add("new_event_names", f"{len(unseen)} API call type(s) never seen in baseline.",
            [i for ids in unseen.values() for i in ids], 0.5, event_names=sorted(unseen))
    if off_hours:
        add("off_hours", f"{len(off_hours)} event(s) outside the principal's usual UTC hours "
            f"{sorted(hours)}.", off_hours, 0.4, count=len(off_hours))
    if weak:
        out.append({"kind": "coverage", "detail": f"Baseline is weak "
                    f"({baseline.get('sample_size', 0)} events); deviations are low confidence.",
                    "evidence_ids": [], "confidence": 0.9, "data": {}})
    return out


def _parse(ts: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
