"""Pre-fetch: run an agent's fixed lookups before its first model turn.

Some lookups are the same for every alert of a kind (the alert's full event, who
the principal is, how the principal's baseline compares). Letting the model pick
them costs one model turn each, and every turn re-sends the whole conversation.
Instead the harness runs them up front and puts the results in the first
message. They are still ordinary tool calls: they go through the tool bus, so
the policy gate, the content guard and the run log all apply.

They do not count against the agent's ``max_tool_calls`` budget (the model did
not choose them), and the model may still call any tool itself.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from harness.runtime.prompt import alert_time, tool_data

if TYPE_CHECKING:
    from harness.policy.gate import RunContext
    from harness.runtime.definitions import PrefetchSpec
    from harness.toolbus.bus import ToolBus

_ALERT_REF = re.compile(r"^\{alert\.([A-Za-z0-9_]+)\}$")


def resolve_args(args: dict[str, str], alert: dict[str, Any]) -> dict[str, str] | None:
    """Fill ``{alert.<field>}`` / ``{alert_time}`` in ``args``; None if a field is missing."""
    out: dict[str, str] = {}
    for key, template in args.items():
        value = template
        m = _ALERT_REF.match(template)
        if m:
            raw = alert.get(m.group(1))
            value = str(raw).strip() if raw not in (None, "") else ""
        elif template == "{alert_time}":
            value = alert_time(alert)
        if not value:
            return None
        out[key] = value
    return out


async def run_prefetch(bus: "ToolBus", ctx: "RunContext", specs: list["PrefetchSpec"],
                       alert: dict[str, Any]) -> list[dict[str, Any]]:
    """Run each lookup in order. Returns [{tool, args, result | skipped}]."""
    done: list[dict[str, Any]] = []
    for spec in specs:
        args = resolve_args(spec.args, alert)
        if args is None:
            ctx.runlog.write("prefetch_skipped", tool=spec.tool,
                             reason="alert is missing a field this lookup needs")
            done.append({"tool": spec.tool, "args": None, "skipped": True})
            continue
        result = await bus.call(spec.tool, args, ctx)
        done.append({"tool": spec.tool, "args": args, "result": result})
    ctx.tool_calls = 0          # fixed lookups are free: the budget is for the model's own calls
    ctx.runlog.write("prefetch_done", tools=[d["tool"] for d in done],
                     skipped=[d["tool"] for d in done if d.get("skipped")])
    return done


def format_prefetched(done: list[dict[str, Any]]) -> str:
    """Labelled tool-data blocks for the first message ('' if nothing was fetched)."""
    blocks = [tool_data(d["tool"], d["result"]) for d in done if not d.get("skipped")]
    return "\n".join(blocks)
