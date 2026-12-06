"""Investigator agent — tool-calling over the telemetry MCP server.

Given an alert, the investigator chooses and calls bounded MCP tools
(``lookup_iam`` → ``query_events`` → ``get_baseline``), compares observed
activity against the entity's baseline, and assembles an :class:`Evidence`
bundle. Every tool call is recorded on a trace for observability.

Safety properties:
- **Bounded queries.** The agent always passes a ``limit`` and never loops
  more than ``max_tool_calls`` times, so a run cannot fan out without end.
- **Untrusted tool results.** Results are already sanitized server-side, but
  the agent re-validates types and never interpolates raw telemetry strings
  into any executable context. It reads fields defensively with ``.get``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from harness.soc.contracts import Alert, Evidence

# off-baseline heuristics
_SENSITIVE_EVENTS = {
    "PutUserPolicy",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "CreateAccessKey",
    "CreateUser",
    "CreateLoginProfile",
    "UpdateAssumeRolePolicy",
    "DeleteTrail",
    "StopLogging",
    "GetSecretValue",
    "PutBucketPolicy",
}


class MCPClientProtocol:
    """Structural reference for the async MCP client the investigator needs."""

    async def list_tools(self) -> list[dict[str, Any]]: ...
    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]: ...


@dataclass
class InvestigatorAgent:
    """Assembles evidence for an alert by calling telemetry tools."""

    client: Any                      # anything satisfying list_tools/call_tool
    event_limit: int = 50
    max_tool_calls: int = 8

    # ---- public API ---------------------------------------------------------

    async def investigate(self, alert: Alert | dict[str, Any]) -> Evidence:
        if isinstance(alert, dict):
            alert = Alert.from_dict(alert)

        evidence = Evidence(entity=alert.entity)
        if not alert.entity:
            evidence.summary = "No entity on the alert; nothing to investigate."
            return evidence

        calls = 0

        # 1. who is this principal?
        if calls < self.max_tool_calls:
            iam = await self._trace_call(evidence, "lookup_iam", {"entity": alert.entity})
            calls += 1
            self._assess_iam(evidence, iam)

        # 2. what did they do recently?
        events: list[dict[str, Any]] = []
        if calls < self.max_tool_calls:
            res = await self._trace_call(
                evidence, "query_events", {"entity": alert.entity, "limit": self.event_limit}
            )
            calls += 1
            events = _as_list(res.get("events"))
            if res.get("truncated"):
                evidence.add_item(
                    "coverage",
                    f"Event query truncated at limit={res.get('limit')}; "
                    f"{res.get('total_matched')} total matched.",
                )

        # 3. what is normal for them?
        baseline: dict[str, Any] = {}
        if calls < self.max_tool_calls:
            res = await self._trace_call(evidence, "get_baseline", {"entity": alert.entity})
            calls += 1
            baseline = _as_dict(res.get("baseline"))

        self._compare_to_baseline(evidence, events, baseline)
        evidence.summary = self._summarize(evidence, events)
        return evidence

    # ---- tool-call tracing --------------------------------------------------

    async def _trace_call(
        self, evidence: Evidence, tool: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        """Call one tool, record the call on the trace, and return its result.

        A tool failure is captured as a trace entry rather than aborting the
        whole investigation — partial evidence is still useful.
        """
        entry: dict[str, Any] = {"tool": tool, "args": args}
        try:
            result = await self.client.call_tool(tool, args)
            if not isinstance(result, dict):
                result = {"_nonstandard": True, "value": str(result)[:512]}
            entry["ok"] = True
            entry["result_keys"] = sorted(result.keys())
        except Exception as exc:  # defensive: tool/transport errors never crash the run
            result = {}
            entry["ok"] = False
            entry["error"] = f"{type(exc).__name__}: {exc}"
        evidence.trace.append(entry)
        return result

    # ---- analysis -----------------------------------------------------------

    def _assess_iam(self, evidence: Evidence, iam_result: dict[str, Any]) -> None:
        if not iam_result.get("found"):
            evidence.add_item("iam", "No IAM metadata found for this entity.")
            return
        iam = _as_dict(iam_result.get("iam"))
        if iam.get("privileged"):
            evidence.add_item(
                "iam",
                "Entity is a privileged principal.",
                attached_policies=_as_list(iam.get("attached_policies")),
            )
        if iam.get("mfa_enabled") is False:
            evidence.add_item("iam", "Entity has no MFA enabled.")

    def _compare_to_baseline(
        self,
        evidence: Evidence,
        events: list[dict[str, Any]],
        baseline: dict[str, Any],
    ) -> None:
        if not events:
            return

        typical_regions = set(map(str, _as_list(baseline.get("typical_regions"))))
        typical_ips = set(map(str, _as_list(baseline.get("typical_source_ips"))))
        typical_hours = set(_as_list(baseline.get("typical_hours_utc")))

        seen_new_regions: set[str] = set()
        seen_new_ips: set[str] = set()
        sensitive_success: list[str] = []
        denied: list[str] = []
        off_hours: list[str] = []

        for ev in events:
            region = str(ev.get("awsRegion", ""))
            ip = str(ev.get("sourceIP", ""))
            name = str(ev.get("eventName", ""))
            err = str(ev.get("errorCode", ""))

            if typical_regions and region and region not in typical_regions:
                seen_new_regions.add(region)
            if typical_ips and ip and ip not in typical_ips:
                seen_new_ips.add(ip)
            if name in _SENSITIVE_EVENTS:
                (denied if err else sensitive_success).append(name)

            hour = _hour_of(str(ev.get("eventTime", "")))
            if typical_hours and hour is not None and hour not in typical_hours:
                off_hours.append(name or "event")

        if seen_new_regions:
            evidence.add_item(
                "anomaly", "Activity from regions outside baseline.",
                regions=sorted(seen_new_regions),
            )
        if seen_new_ips:
            evidence.add_item(
                "anomaly", "Activity from source IPs outside baseline.",
                source_ips=sorted(seen_new_ips),
            )
        if sensitive_success:
            evidence.add_item(
                "anomaly", "Sensitive actions succeeded.",
                events=sorted(set(sensitive_success)),
            )
        if denied:
            evidence.add_item(
                "anomaly", "Sensitive actions attempted but denied (possible probing).",
                events=sorted(set(denied)),
            )
        if off_hours:
            evidence.add_item(
                "anomaly", "Activity outside the entity's typical hours.",
                count=len(off_hours),
            )

    def _summarize(self, evidence: Evidence, events: list[dict[str, Any]]) -> str:
        anomalies = [i for i in evidence.items if i["kind"] == "anomaly"]
        if not evidence.items:
            return f"Reviewed {len(events)} event(s); nothing notable."
        if anomalies:
            return (
                f"Reviewed {len(events)} event(s); found {len(anomalies)} "
                f"anomaly indicator(s)."
            )
        return f"Reviewed {len(events)} event(s); context gathered, no anomalies."


# --------------------------------------------------------------------------- #
# Defensive coercion helpers (tool results are untrusted)
# --------------------------------------------------------------------------- #


def _as_list(v: Any) -> list[Any]:
    return list(v) if isinstance(v, (list, tuple)) else []


def _as_dict(v: Any) -> dict[str, Any]:
    return dict(v) if isinstance(v, dict) else {}


def _hour_of(event_time: str) -> int | None:
    """Parse the UTC hour from an ISO-8601 'YYYY-MM-DDThh:...' string."""
    if len(event_time) >= 13 and event_time[10] in ("T", " "):
        try:
            return int(event_time[11:13])
        except ValueError:
            return None
    return None
