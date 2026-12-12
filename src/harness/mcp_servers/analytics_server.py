"""Analytics MCP server: role-chain tracing and behaviour baselines.

Tools:
  trace_roles          stitch AssumeRole hops into one actor; show what the
                       final session did
  get_baseline         a principal's normal activity over a history window
  compare_to_baseline  recent activity vs baseline -> deviation findings

These are rules today (``analysis/rolechain.py``, ``analysis/baseline.py``). An ML
server can offer the same or extra tools with the same result envelope, and
agents won't need changing. Reads the local store only.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from harness.analysis.baseline import build_baseline, compare
from harness.ingest.store import HARD_ROW_CAP, EventFilter, TelemetryStore
from harness.mcp_servers.common import (
    bounded_hours,
    envelope,
    error_envelope,
    finding,
    parse_iso,
    to_iso,
    utcnow,
)
from harness.analysis.rolechain import trace_actor

SOURCE_TRACE = "rules:rolechain-v1"
SOURCE_BASELINE = "rules:baseline-v1"
_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False,
                             idempotent_hint=True, open_world_hint=False)
_FOLLOW_ON_LIMIT = 20


def _as_of(value: str):
    return parse_iso(value) if value else utcnow()


def _compact(e: dict[str, Any]) -> dict[str, Any]:
    return {k: e.get(k) for k in ("eventId", "eventTime", "eventName", "principal",
                                  "sourceIP", "awsRegion", "errorCode")}


def build(store: TelemetryStore) -> MCPServer:
    server = MCPServer(
        name="analytics",
        instructions=(
            "Read-only analysis over ingested telemetry: role-chain tracing and "
            "behaviour baselines. Findings cite event ids; confidence reflects data quality."
        ),
        version="1",
    )

    def _events(entity: str, since: str, until: str) -> tuple[list[dict[str, Any]], bool]:
        rows, total = store.query_events(
            EventFilter(entity=entity, since=since, until=until), HARD_ROW_CAP)
        return rows, total > len(rows)

    # ---- role chains --------------------------------------------------------

    @server.tool(annotations=_READ_ONLY)
    def trace_roles(focus: str = "", since_hours: float = 168.0) -> dict[str, Any]:
        """Resolve who is really behind a role session by linking AssumeRole hops
        (each hop's minted access key is the next hop's calling key).

        focus: any id in the chain (assumed-role ARN, role ARN, user ARN, access key).
        Empty focus returns the longest chain in the window. Also lists what the
        last session in the chain did.
        """
        since = to_iso(utcnow() - timedelta(hours=bounded_hours(since_hours, 168.0)))
        assumes, total = store.query_events(
            EventFilter(name_prefix="AssumeRole", since=since), HARD_ROW_CAP)
        identity = trace_actor(assumes, focus=focus.strip() or None)
        truncated = total > len(assumes)
        if identity is None:
            return envelope(
                {"focus": focus or None, "resolved": False, "assume_events_scanned": len(assumes)},
                source=SOURCE_TRACE, truncated=truncated,
                findings=[finding("No AssumeRole chain found for this focus in the window.",
                                  confidence=0.6, kind="coverage")],
            )

        hop_ids = [h.event_id for h in identity.hops if h.event_id]
        hops = [{"event_id": h.event_id, "from": h.source_identity, "role": h.role_arn,
                 "session_name": h.session_name, "assumed_arn": h.assumed_arn,
                 "event_name": h.event_name} for h in identity.hops]

        # what did the chain's final credentials do?
        follow: list[dict[str, Any]] = []
        last_keys = [h.issued_key for h in identity.hops if h.issued_key]
        for key in last_keys[-3:]:
            rows, _ = store.query_events(EventFilter(entity=key, since=since), _FOLLOW_ON_LIMIT)
            follow += [_compact(r) for r in rows if r.get("eventName", "").find("AssumeRole") != 0]

        findings = [finding(
            f"Actor resolved to root {identity.root_actor} across {identity.depth} hop(s).",
            evidence_ids=hop_ids, confidence=0.9 if identity.root_actor else 0.5,
            kind="actor", root_actor=identity.root_actor, depth=identity.depth)]
        findings += [finding(a, evidence_ids=hop_ids, confidence=0.7, kind="chain_anomaly")
                     for a in identity.anomalies]
        if follow:
            findings.append(finding(
                f"Final session(s) made {len(follow)} further call(s).",
                evidence_ids=[f["eventId"] for f in follow], confidence=0.9, kind="actor_activity",
                event_names=sorted({f["eventName"] for f in follow})))

        return envelope(
            {"focus": focus or None, "resolved": True, "root_actor": identity.root_actor,
             "depth": identity.depth, "hops": hops, "members": identity.members,
             "anomalies": identity.anomalies, "final_session_activity": follow[:_FOLLOW_ON_LIMIT]},
            source=SOURCE_TRACE, findings=findings, truncated=truncated,
        )

    # ---- baselines ----------------------------------------------------------

    @server.tool(annotations=_READ_ONLY)
    def get_baseline(entity: str, history_hours: float = 168.0,
                     exclude_recent_hours: float = 2.0, as_of: str = "") -> dict[str, Any]:
        """Normal-activity profile for a principal: usual regions, IPs, API calls,
        hours and volume, from events between (as_of - history_hours) and
        (as_of - exclude_recent_hours). as_of: ISO-8601 time, default now; when
        checking an alert, set it to the alert's event time so the alert's own
        activity is not counted as normal."""
        if not entity or not entity.strip():
            return error_envelope("entity is required", source=SOURCE_BASELINE)
        try:
            now = _as_of(as_of)
        except ValueError:
            return error_envelope("as_of must be an ISO-8601 time", source=SOURCE_BASELINE)
        hist_h = bounded_hours(history_hours, 168.0)
        excl_h = min(bounded_hours(exclude_recent_hours, 2.0), hist_h)
        since, until = to_iso(now - timedelta(hours=hist_h)), to_iso(now - timedelta(hours=excl_h))
        history, truncated = _events(entity.strip(), since, until)
        base = build_baseline(history)
        findings = []
        if base["weak"]:
            findings.append(finding(f"Baseline is weak ({base['sample_size']} events in window).",
                                    confidence=0.9, kind="coverage"))
        return envelope({"entity": entity, "window": {"since": since, "until": until},
                         "baseline": base}, source=SOURCE_BASELINE,
                        findings=findings, truncated=truncated)

    @server.tool(annotations=_READ_ONLY)
    def compare_to_baseline(entity: str, as_of: str = "", recent_hours: float = 2.0,
                            after_hours: float = 1.0, history_hours: float = 168.0) -> dict[str, Any]:
        """Compare a principal's activity around a moment with its normal baseline.

        as_of: SET THIS TO THE ALERT'S EVENT TIME (ISO-8601). Default is now, which
        is only right for live activity: for an older alert, "now" puts the
        incident inside the baseline and the recent window comes back empty.
        Recent window = [as_of - recent_hours, as_of + after_hours] (catches what
        the actor did just before and after the alert). Baseline = the
        history_hours before the recent window. Returns findings for new
        regions/IPs/API calls, sensitive actions (succeeded or denied) and
        off-hours activity, each citing the events involved."""
        if not entity or not entity.strip():
            return error_envelope("entity is required", source=SOURCE_BASELINE)
        try:
            anchor = _as_of(as_of)
        except ValueError:
            return error_envelope("as_of must be an ISO-8601 time", source=SOURCE_BASELINE)
        rec_h = max(0.1, bounded_hours(recent_hours, 2.0))
        aft_h = bounded_hours(after_hours, 1.0, maximum=24.0)
        hist_h = bounded_hours(history_hours, 168.0)
        split = anchor - timedelta(hours=rec_h)
        until = anchor + timedelta(hours=aft_h)
        recent, rt = _events(entity.strip(), to_iso(split), to_iso(until))
        history, ht = _events(entity.strip(), to_iso(split - timedelta(hours=hist_h)), to_iso(split))
        base = build_baseline(history)
        findings = compare(recent, base)
        if not recent:
            # Say so loudly: an empty recent window usually means as_of is wrong,
            # and then the baseline may contain the very activity being checked.
            findings.append(finding(
                f"No activity by this entity in the recent window {to_iso(split)} .. "
                f"{to_iso(until)}, so nothing was compared. "
                + ("as_of was not given (defaulted to now): if you are checking an alert, "
                   "call again with as_of set to the alert's event time; until then the "
                   "baseline below may include the alert's own activity."
                   if not as_of else "Check that as_of is the alert's event time."),
                confidence=0.9, kind="coverage"))
        return envelope(
            {"entity": entity,
             "as_of": to_iso(anchor), "as_of_defaulted_to_now": not as_of,
             "recent_window": {"since": to_iso(split), "until": to_iso(until),
                               "events": len(recent)},
             "baseline_window": {"since": to_iso(split - timedelta(hours=hist_h)),
                                 "until": to_iso(split), "events": len(history)},
             "baseline": base},
            source=SOURCE_BASELINE, findings=findings, truncated=rt or ht,
        )

    return server
