"""Template tool skill. Copy the folder and edit."""

from __future__ import annotations

from typing import Any


def run(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
    """args: validated against manifest `parameters`.
    ctx.store: read-only telemetry store. ctx.finding(detail, evidence_ids, confidence, kind, **data).
    Return data + findings; the server wraps them in the standard envelope.
    """
    return {
        "data": {"echo": args.get("example")},
        "findings": [ctx.finding("Template skill ran.", confidence=0.1, kind="example")],
        "truncated": False,
    }
