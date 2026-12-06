"""Telemetry MCP server — read-only defensive data source.

Exposes three tools the Investigator agent calls:

- ``query_events``  — filter CloudTrail-style events (bounded result count).
- ``get_baseline``  — a principal's normal-activity profile for comparison.
- ``lookup_iam``    — IAM metadata for a principal (type, policies, privilege).

Design goals:
- **Bounded by construction.** Every query is capped server-side
  (``MAX_LIMIT``). A caller cannot ask for an unbounded scan.
- **Read-only.** No tool mutates anything; there is no write path.
- **Transport-agnostic.** ``TelemetryServer`` is a plain object with
  ``list_tools()`` (JSON-Schema descriptors) and ``call_tool(name, args)``.
  ``InProcessMCPClient`` is what the investigator uses in tests and local runs;
  :func:`serve_stdio` wraps the same object as a real MCP stdio server when the
  optional ``mcp`` package is installed.

The event/baseline/IAM stores are injected (defaulting to a small sample set),
so the same server backs unit tests and a live telemetry feed without code
changes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_LIMIT = 100           # hard server-side cap on rows returned per query
DEFAULT_LIMIT = 50


# --------------------------------------------------------------------------- #
# Sample data store (used when no store is injected)
# --------------------------------------------------------------------------- #


def _sample_events() -> list[dict[str, Any]]:
    return [
        {
            "eventId": "e1",
            "eventTime": "2026-11-10T08:00:00Z",
            "eventName": "ConsoleLogin",
            "principal": "arn:aws:iam::123456789012:user/alice",
            "accessKeyId": "AKIAALICE0000000001",
            "sourceIP": "203.0.113.10",
            "awsRegion": "us-east-1",
            "errorCode": "",
        },
        {
            "eventId": "e2",
            "eventTime": "2026-11-10T08:05:00Z",
            "eventName": "DescribeInstances",
            "principal": "arn:aws:iam::123456789012:user/alice",
            "accessKeyId": "AKIAALICE0000000001",
            "sourceIP": "203.0.113.10",
            "awsRegion": "us-east-1",
            "errorCode": "",
        },
        {
            "eventId": "e3",
            "eventTime": "2026-11-11T02:14:00Z",
            "eventName": "GetSecretValue",
            "principal": "arn:aws:iam::123456789012:user/alice",
            "accessKeyId": "AKIAALICE0000000001",
            "sourceIP": "198.51.100.77",
            "awsRegion": "ap-southeast-2",
            "errorCode": "",
        },
        {
            "eventId": "e4",
            "eventTime": "2026-11-11T02:15:00Z",
            "eventName": "PutUserPolicy",
            "principal": "arn:aws:iam::123456789012:user/alice",
            "accessKeyId": "AKIAALICE0000000001",
            "sourceIP": "198.51.100.77",
            "awsRegion": "ap-southeast-2",
            "errorCode": "AccessDenied",
        },
    ]


def _sample_baselines() -> dict[str, dict[str, Any]]:
    return {
        "arn:aws:iam::123456789012:user/alice": {
            "typical_regions": ["us-east-1"],
            "typical_event_names": ["ConsoleLogin", "DescribeInstances", "ListBuckets"],
            "typical_hours_utc": list(range(13, 23)),   # works afternoons UTC
            "typical_source_ips": ["203.0.113.10"],
            "avg_events_per_day": 40,
        }
    }


def _sample_iam() -> dict[str, dict[str, Any]]:
    return {
        "arn:aws:iam::123456789012:user/alice": {
            "type": "IAMUser",
            "created": "2024-02-01T00:00:00Z",
            "attached_policies": ["ReadOnlyAccess"],
            "inline_policies": [],
            "privileged": False,
            "mfa_enabled": True,
        }
    }


# --------------------------------------------------------------------------- #
# Untrusted-data sanitizer
# --------------------------------------------------------------------------- #


def sanitize(obj: Any, max_str: int = 512, max_items: int = 200, _depth: int = 0) -> Any:
    """Return a bounded, JSON-safe copy of telemetry data.

    Telemetry rows are untrusted input: a ``sourceIP``, ``roleSessionName`` or
    error message could carry prompt-injection text or absurd length. This caps
    string length, list/dict size, and nesting depth, and drops values that are
    not plain JSON types — so nothing huge or weird reaches a prompt or a log.
    """
    if _depth > 6:
        return "…(truncated: too deep)"
    if isinstance(obj, str):
        return obj if len(obj) <= max_str else obj[:max_str] + "…(truncated)"
    if isinstance(obj, bool) or obj is None or isinstance(obj, (int, float)):
        return obj
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(obj.items()):
            if i >= max_items:
                out["…"] = f"(truncated: {len(obj) - max_items} more keys)"
                break
            out[str(k)[:max_str]] = sanitize(v, max_str, max_items, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        capped = list(obj)[:max_items]
        result = [sanitize(v, max_str, max_items, _depth + 1) for v in capped]
        if len(obj) > max_items:
            result.append(f"…(truncated: {len(obj) - max_items} more items)")
        return result
    # unknown type → stringify defensively
    return repr(obj)[:max_str]


# --------------------------------------------------------------------------- #
# Server
# --------------------------------------------------------------------------- #


class ToolError(Exception):
    """Raised for malformed tool arguments."""


@dataclass
class TelemetryServer:
    """In-memory, read-only telemetry server with bounded tools."""

    events: list[dict[str, Any]] = field(default_factory=_sample_events)
    baselines: dict[str, dict[str, Any]] = field(default_factory=_sample_baselines)
    iam: dict[str, dict[str, Any]] = field(default_factory=_sample_iam)

    # ---- loading ------------------------------------------------------------

    @classmethod
    def from_json_dir(cls, path: str | Path) -> "TelemetryServer":
        """Load events.json / baselines.json / iam.json from a directory.

        Missing files fall back to the built-in sample data.
        """
        p = Path(path)
        events = _load_json(p / "events.json", _sample_events())
        baselines = _load_json(p / "baselines.json", _sample_baselines())
        iam = _load_json(p / "iam.json", _sample_iam())
        return cls(events=events, baselines=baselines, iam=iam)

    # ---- tool descriptors ---------------------------------------------------

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP-style tool descriptors with JSON-Schema input specs."""
        return [
            {
                "name": "query_events",
                "description": (
                    "Return telemetry events matching the given filters, newest "
                    f"first. Result count is capped at {MAX_LIMIT} server-side."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "entity": {
                            "type": "string",
                            "description": "Principal ARN, access key id, or username to match.",
                        },
                        "event_name": {"type": "string"},
                        "source_ip": {"type": "string"},
                        "error_only": {"type": "boolean"},
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": MAX_LIMIT,
                            "default": DEFAULT_LIMIT,
                        },
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "get_baseline",
                "description": "Return the normal-activity baseline for a principal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"entity": {"type": "string"}},
                    "required": ["entity"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "lookup_iam",
                "description": "Return IAM metadata (type, policies, privilege) for a principal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"entity": {"type": "string"}},
                    "required": ["entity"],
                    "additionalProperties": False,
                },
            },
        ]

    # ---- dispatch -----------------------------------------------------------

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Dispatch a tool call. Returns a sanitized result dict.

        Raises ``ToolError`` for an unknown tool or malformed arguments.
        """
        args = arguments or {}
        if not isinstance(args, dict):
            raise ToolError(f"arguments must be an object, got {type(args).__name__}")
        handler = {
            "query_events": self._query_events,
            "get_baseline": self._get_baseline,
            "lookup_iam": self._lookup_iam,
        }.get(name)
        if handler is None:
            raise ToolError(f"unknown tool {name!r}")
        return sanitize(handler(args))

    # ---- handlers -----------------------------------------------------------

    def _query_events(self, args: dict[str, Any]) -> dict[str, Any]:
        entity = _as_str(args.get("entity"))
        event_name = _as_str(args.get("event_name"))
        source_ip = _as_str(args.get("source_ip"))
        error_only = bool(args.get("error_only", False))
        limit = _clamp_limit(args.get("limit", DEFAULT_LIMIT))

        def matches(ev: dict[str, Any]) -> bool:
            if entity:
                principal = str(ev.get("principal", ""))
                access_key = str(ev.get("accessKeyId", ""))
                # match on exact principal/key, or entity as a substring of the
                # principal ARN (so a bare username matches its full ARN)
                if entity not in (principal, access_key) and entity not in principal:
                    return False
            if event_name and str(ev.get("eventName", "")) != event_name:
                return False
            if source_ip and str(ev.get("sourceIP", "")) != source_ip:
                return False
            if error_only and not str(ev.get("errorCode", "")):
                return False
            return True

        hits = [ev for ev in self.events if matches(ev)]
        hits.sort(key=lambda e: str(e.get("eventTime", "")), reverse=True)
        truncated = len(hits) > limit
        return {
            "count": min(len(hits), limit),
            "total_matched": len(hits),
            "truncated": truncated,
            "limit": limit,
            "events": hits[:limit],
        }

    def _get_baseline(self, args: dict[str, Any]) -> dict[str, Any]:
        entity = _require_str(args, "entity")
        baseline = self.baselines.get(entity)
        return {
            "entity": entity,
            "found": baseline is not None,
            "baseline": baseline or {},
        }

    def _lookup_iam(self, args: dict[str, Any]) -> dict[str, Any]:
        entity = _require_str(args, "entity")
        meta = self.iam.get(entity)
        return {
            "entity": entity,
            "found": meta is not None,
            "iam": meta or {},
        }


# --------------------------------------------------------------------------- #
# In-process client (what the investigator uses)
# --------------------------------------------------------------------------- #


class InProcessMCPClient:
    """Async client that drives a ``TelemetryServer`` in the same process.

    Mirrors the shape of an MCP client (``list_tools`` / ``call_tool``) so the
    investigator code is identical whether it talks to this or a real transport.
    """

    def __init__(self, server: TelemetryServer | None = None) -> None:
        self._server = server or TelemetryServer()

    async def list_tools(self) -> list[dict[str, Any]]:
        return self._server.list_tools()

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._server.call_tool(name, arguments)


# --------------------------------------------------------------------------- #
# Optional real MCP stdio transport
# --------------------------------------------------------------------------- #


def serve_stdio(server: TelemetryServer | None = None) -> None:  # pragma: no cover
    """Serve ``server`` over MCP stdio, if the optional ``mcp`` package exists.

    This keeps the dependency optional: unit tests and local runs use
    ``InProcessMCPClient``; a deployment that wants a real MCP endpoint can run
    ``python -m harness.mcp.telemetry_server``.
    """
    try:
        import asyncio

        import mcp.server.stdio
        from mcp.server import Server
        from mcp.types import TextContent, Tool
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(
            "The 'mcp' package is required for stdio transport. "
            "Install it, or use InProcessMCPClient for in-process use."
        ) from exc

    srv = server or TelemetryServer()
    app: Any = Server("telemetry")

    @app.list_tools()
    async def _list() -> list[Any]:
        return [
            Tool(name=t["name"], description=t["description"], inputSchema=t["inputSchema"])
            for t in srv.list_tools()
        ]

    @app.call_tool()
    async def _call(name: str, arguments: dict[str, Any]) -> list[Any]:
        result = srv.call_tool(name, arguments)
        return [TextContent(type="text", text=json.dumps(result))]

    async def _main() -> None:
        async with mcp.server.stdio.stdio_server() as (read, write):
            await app.run(read, write, app.create_initialization_options())

    asyncio.run(_main())


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _as_str(v: Any) -> str:
    return "" if v is None else str(v)


def _require_str(args: dict[str, Any], key: str) -> str:
    v = args.get(key)
    if not v or not str(v).strip():
        raise ToolError(f"missing required argument {key!r}")
    return str(v)


def _clamp_limit(v: Any) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return DEFAULT_LIMIT
    return max(1, min(MAX_LIMIT, n))


if __name__ == "__main__":  # pragma: no cover
    serve_stdio()
