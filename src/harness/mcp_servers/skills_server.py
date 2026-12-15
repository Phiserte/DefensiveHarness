"""Skills MCP server: serves tool skills from ``skills/tools/`` as MCP tools.

Each tool skill becomes one MCP tool named after the skill. On every call:
1. Arguments are validated against the skill's full JSON Schema.
2. ``requires_target`` skills must pass the scope fence (``config/lab_targets.toml``),
   checked here on the server, fail closed.
3. The runner gets a read-only ``SkillContext`` and its result is wrapped in
   the standard envelope with ``source = skill:<name>@<version>``.

Safety: only ``read_only: true`` + ``escalation: none`` skills are served.
Outward skills (which act on a live target) are skipped until the harness
policy gate with human approval exists; the server can't ask a human itself.
"""

from __future__ import annotations

import inspect
import logging
from pathlib import Path
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from harness.ingest.store import TelemetryStore
from harness.mcp_servers.common import envelope, error_envelope
from harness.skills.tool_skills import SkillContext, ToolSkill, discover_tool_skills, validate_args

log = logging.getLogger(__name__)

_SCOPE_FILE = Path(__file__).resolve().parents[3] / "config" / "lab_targets.toml"
_JSON_TYPES: dict[str, Any] = {
    "string": str, "integer": int, "number": float, "boolean": bool,
    "array": list, "object": dict,
}


def _signature(skill: ToolSkill) -> inspect.Signature:
    """Build a Python signature from the skill's JSON Schema.

    The MCP SDK derives a tool's input schema from the function signature; the
    exact JSON Schema (enums, ranges, patterns) is still enforced by
    ``validate_args`` on every call.
    """
    props: dict[str, Any] = skill.parameters.get("properties") or {}
    required = set(skill.parameters.get("required") or [])
    params: list[inspect.Parameter] = []
    for pname, spec in props.items():
        spec = spec if isinstance(spec, dict) else {}
        py = _JSON_TYPES.get(str(spec.get("type")), Any)
        ann: Any = Annotated[py, Field(description=str(spec.get("description", ""))[:300])]
        if pname in required:
            default = inspect.Parameter.empty
        else:
            ann = Annotated[py | None, Field(description=str(spec.get("description", ""))[:300])]
            default = spec.get("default")
        params.append(inspect.Parameter(pname, inspect.Parameter.KEYWORD_ONLY,
                                        default=default, annotation=ann))
    params.sort(key=lambda p: p.default is not inspect.Parameter.empty)
    return inspect.Signature(params, return_annotation=dict[str, Any])


def _make_tool(skill: ToolSkill, store: TelemetryStore):
    source = f"skill:{skill.name}@{skill.version}"

    async def call(**kwargs: Any) -> dict[str, Any]:
        args = {k: v for k, v in kwargs.items() if v is not None}
        problem = validate_args(skill, args)
        if problem:
            return error_envelope(problem, source=source)

        if skill.requires_target:
            from harness.policy.scope import ScopeService, ScopeViolation
            target = str(args.get("target_host", "")).strip()
            if not target:
                return error_envelope("target_host is required for this skill", source=source)
            try:
                ScopeService.from_toml(str(_SCOPE_FILE)).assert_in_scope(target)
            except ScopeViolation as exc:
                return error_envelope(f"target refused by scope fence: {exc}", source=source)

        ctx = SkillContext(store=store, skill_name=skill.name)
        try:
            result = skill.run(args, ctx)
            if inspect.iscoroutine(result):
                result = await result
        except Exception as exc:  # a skill bug must not take the server down
            log.exception("skill %s failed", skill.name)
            return error_envelope(f"skill error: {type(exc).__name__}", source=source)

        if not isinstance(result, dict):
            return error_envelope("skill returned a non-object result", source=source)
        return envelope(result.get("data"), source=source,
                        findings=result.get("findings") or [],
                        truncated=bool(result.get("truncated", False)))

    call.__name__ = skill.name
    call.__signature__ = _signature(skill)  # type: ignore[attr-defined]
    return call


def build(store: TelemetryStore, root: str | Path | None = None) -> MCPServer:
    server = MCPServer(
        name="skills",
        instructions="Tool skills: packaged read-only checks. Results use the standard envelope.",
        version="1",
    )
    for skill in discover_tool_skills(root).values():
        if not skill.read_only or skill.escalation != "none":
            log.warning("skills: not serving %s (read_only=%s, escalation=%s); outward skills "
                        "need the harness approval gate", skill.name, skill.read_only,
                        skill.escalation)
            continue
        server.add_tool(
            _make_tool(skill, store),
            name=skill.name,
            description=skill.description,
            annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False,
                                        idempotent_hint=True, open_world_hint=False),
            meta={"harness": {"kind": "tool_skill", "version": skill.version,
                              "escalation": skill.escalation,
                              "requires_target": skill.requires_target}},
            structured_output=True,
        )
    return server
