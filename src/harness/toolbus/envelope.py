"""Tool metadata (``ToolInfo``) and the standard result envelope.

Every tool the bus offers, whether from an MCP server, a tool skill or a
built-in, is described by one ``ToolInfo``. The policy gate decides only from
this metadata, never from the tool's name or description text.

Safety metadata comes from what the server declares:

- ``read_only``: the MCP annotation ``readOnlyHint`` is true.
- ``escalation``: ``_meta.harness.escalation`` if the server sets it; otherwise
  ``none`` only when the tool is read-only and ``openWorldHint`` is false.
  Anything else is ``outward`` (needs human approval). Unknown = outward.
- ``requires_target``: ``_meta.harness.requires_target`` (default false).

Every result returned by the bus is the standard envelope (see plan section 5):
``{ok, data, findings, source, truncated, error}``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

_ESCALATIONS = {"none", "outward"}
_ENVELOPE_KEYS = {"ok", "data", "findings", "source"}


@dataclass(frozen=True)
class ToolInfo:
    name: str
    description: str
    input_schema: dict[str, Any]
    server: str                              # mcp server name, or "builtin"
    read_only: bool = False
    escalation: str = "outward"              # none | outward
    requires_target: bool = False
    tags: tuple[str, ...] = ()
    kind: str = "mcp"                        # mcp | tool_skill | builtin
    version: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.escalation not in _ESCALATIONS:
            raise ValueError(f"tool {self.name!r}: escalation must be one of {_ESCALATIONS}")

    @property
    def needs_approval(self) -> bool:
        """Outward tools need a human. A non-read-only MCP tool is always outward
        (see ``tool_info_from_mcp``); a harness built-in that writes only local
        harness state (the case blackboard) declares escalation ``none``."""
        return self.escalation == "outward" or (not self.read_only and self.kind != "builtin")

    @property
    def source(self) -> str:
        return f"{self.server}:{self.name}"

    def to_model_spec(self) -> Any:
        """The tool as the model provider sees it (name, description, JSON Schema)."""
        from harness.models.provider import ToolSpec

        schema = self.input_schema if self.input_schema.get("type") == "object" else {
            "type": "object", "properties": {}}
        return ToolSpec(name=self.name, description=self.description[:1000], parameters=schema)

    def summary(self) -> dict[str, Any]:
        return {"name": self.name, "server": self.server, "kind": self.kind,
                "read_only": self.read_only, "escalation": self.escalation,
                "requires_target": self.requires_target, "tags": list(self.tags)}


def tool_info_from_mcp(tool: Any, server: str, server_tags: tuple[str, ...]) -> ToolInfo:
    """Build a ``ToolInfo`` from an ``mcp_types.Tool`` listed by a server."""
    ann = getattr(tool, "annotations", None)
    read_only = bool(ann is not None and ann.read_only_hint is True)
    closed_world = bool(ann is not None and ann.open_world_hint is False)

    meta = getattr(tool, "meta", None) or {}
    harness_meta = meta.get("harness") if isinstance(meta, dict) else None
    harness_meta = harness_meta if isinstance(harness_meta, dict) else {}

    escalation = str(harness_meta.get("escalation", "")).strip()
    if escalation not in _ESCALATIONS:
        escalation = "none" if (read_only and closed_world) else "outward"
    if not read_only:
        escalation = "outward"               # a tool that may write always needs approval

    schema = tool.input_schema if isinstance(tool.input_schema, dict) else {}
    return ToolInfo(
        name=str(tool.name),
        description=" ".join(str(tool.description or "").split())[:1000],
        input_schema=schema or {"type": "object", "properties": {}},
        server=server,
        read_only=read_only,
        escalation=escalation,
        requires_target=bool(harness_meta.get("requires_target", False)),
        tags=tuple(server_tags),
        kind=str(harness_meta.get("kind", "mcp")),
        version=str(harness_meta.get("version", "")),
    )


def error_result(message: str, source: str) -> dict[str, Any]:
    from harness.mcp_servers.common import error_envelope

    return error_envelope(message, source=source)


def normalize_result(raw: Any, source: str) -> dict[str, Any]:
    """Turn whatever a tool returned into a sanitized standard envelope.

    A server's envelope is kept (its ``source`` too, e.g. ``skill:x@1``);
    anything else is wrapped as ``data``.
    """
    from harness.mcp_servers.common import envelope, sanitize

    if isinstance(raw, dict) and _ENVELOPE_KEYS <= raw.keys():
        out = sanitize(raw)
        out["ok"] = bool(out.get("ok"))
        out["findings"] = out.get("findings") if isinstance(out.get("findings"), list) else []
        out["source"] = str(out.get("source") or source)
        out["truncated"] = bool(out.get("truncated", False))
        out.setdefault("error", None)
        return out
    return envelope(raw, source=source)


def result_from_call(result: Any, source: str) -> dict[str, Any]:
    """Convert an ``mcp_types.CallToolResult`` into an envelope."""
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict) and "result" in structured and len(structured) == 1:
        structured = structured["result"]            # SDK wraps non-object returns

    if getattr(result, "is_error", False):
        text = _first_text(result) or "tool reported an error"
        return error_result(text, source)
    if structured is not None:
        return normalize_result(structured, source)

    text = _first_text(result)
    if text is None:
        return error_result("tool returned no usable content", source)
    try:
        return normalize_result(json.loads(text), source)
    except (json.JSONDecodeError, ValueError):
        return normalize_result({"text": text}, source)


def _first_text(result: Any) -> str | None:
    for block in getattr(result, "content", None) or []:
        if getattr(block, "type", None) == "text":
            return str(getattr(block, "text", ""))
    return None
