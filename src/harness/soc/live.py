"""Run the SOC fleet end to end against live telemetry.

For each alert derived from real CloudTrail:

1. **Supervisor** gets the alert and picks a route itself (LLM, or rules when
   no model / budget spent) — normally triage.
2. If triage does not dismiss it, the supervisor is asked to **investigate**
   the entity (investigator calls the telemetry MCP tools against real data).
3. If the entity or its events involve role assumption, the supervisor is asked
   to **trace roles** across all fetched events to find the root actor.

Every stage's route, source (llm/rules), and trace is kept in the report so you
can see what the agents actually decided.
"""

from __future__ import annotations

from typing import Any

from harness.soc.supervisor import SupervisorAgent


def _involves_roles(alert: dict[str, Any]) -> bool:
    entity = str(alert.get("entity", ""))
    return ":assumed-role/" in entity or any(
        str(e.get("eventName", "")).startswith("AssumeRole") for e in alert.get("events", [])
    )


def _stage(state: dict[str, Any]) -> dict[str, Any]:
    return {
        "route": state.get("route"),
        "route_source": state.get("route_source"),
        "route_reason": state.get("route_reason"),
        "status": state.get("status"),
        "triage": state.get("triage"),
        "evidence": state.get("evidence"),
        "actor": state.get("actor"),
        "answer": state.get("answer"),
        "token_cost": state.get("token_cost", 0),
        "error": state.get("error"),
    }


async def run_alert(
    supervisor: SupervisorAgent,
    alert: dict[str, Any],
    all_events: list[dict[str, Any]],
    cost_budget: int = 20000,
) -> dict[str, Any]:
    entity = alert.get("entity", "")
    report: dict[str, Any] = {"alert": {k: v for k, v in alert.items() if k != "events"},
                              "stages": []}

    s1 = await supervisor.run(
        input_text=f"New detection '{alert['rule']}' fired: {alert.get('description', '')}. "
                   "Decide whether to dismiss or escalate.",
        alert=alert, cost_budget=cost_budget,
    )
    report["stages"].append({"stage": "initial", **_stage(s1)})

    triage = s1.get("triage") or {}
    if triage.get("decision") == "dismiss":
        report["outcome"] = "dismissed"
        return report

    s2 = await supervisor.run(
        input_text=f"Investigate the recent activity of {entity} and compare it to its baseline.",
        alert=alert, cost_budget=cost_budget,
    )
    report["stages"].append({"stage": "investigate", **_stage(s2)})

    if _involves_roles(alert):
        s3 = await supervisor.run(
            input_text=f"Who is the real actor behind {entity}? Follow the AssumeRole chain.",
            events=all_events, focus=entity, cost_budget=cost_budget,
        )
        report["stages"].append({"stage": "trace_roles", **_stage(s3)})

    report["outcome"] = triage.get("decision") or "investigated"
    return report


async def run_live(
    supervisor: SupervisorAgent,
    alerts: list[dict[str, Any]],
    all_events: list[dict[str, Any]],
    max_alerts: int = 10,
    cost_budget: int = 20000,
) -> list[dict[str, Any]]:
    return [
        await run_alert(supervisor, a, all_events, cost_budget)
        for a in alerts[:max(0, max_alerts)]
    ]
