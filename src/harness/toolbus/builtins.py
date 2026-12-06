"""Built-in tools the harness provides itself (not over MCP).

``load_skill(name, reference?)``: reads a knowledge skill (playbook) or one of
its reference files. It is offered to an agent only when that agent's
definition lists skills, and only those skills can be loaded. The gate checks
the skill name before the call; the catalog checks it again here.

The case blackboard tools (``bb_write``, ``bb_read``, ``bb_query``,
``bb_resolve``) live in ``harness.blackboard.tools`` and are added when the
bus is given a board.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Awaitable, Callable

from harness.mcp_servers.common import error_envelope
from harness.skills.knowledge import KnowledgeCatalog, SkillError
from harness.toolbus.envelope import ToolInfo

if TYPE_CHECKING:
    from harness.blackboard.store import Blackboard
    from harness.policy.gate import RunContext

BuiltinHandler = Callable[[dict[str, Any], "RunContext"], Awaitable[dict[str, Any]]]

LOAD_SKILL = "load_skill"


def load_skill_info() -> ToolInfo:
    schema = KnowledgeCatalog.load_skill_tool_schema()
    return ToolInfo(
        name=LOAD_SKILL,
        description=schema["description"],
        input_schema=schema["parameters"],
        server="builtin",
        read_only=True,
        escalation="none",
        requires_target=False,
        tags=("builtin", "skills"),
        kind="builtin",
        version="1",
    )


def make_load_skill(catalog: KnowledgeCatalog) -> BuiltinHandler:
    async def handler(args: dict[str, Any], ctx: "RunContext") -> dict[str, Any]:
        source = "builtin:load_skill"
        allowed = list(ctx.policy.skills)
        name = str(args.get("name", "")).strip()
        reference = str(args.get("reference") or "").strip()
        try:
            if reference:
                data = catalog.load_reference(name, reference, allowed=allowed)
            else:
                data = catalog.load(name, allowed=allowed)
        except SkillError as exc:
            return error_envelope(str(exc), source=source)
        # Skill text is our own content, already size-capped by the catalog. It is
        # not passed through sanitize(), which would cut it at 512 characters.
        return {"ok": True, "data": data, "findings": [], "source": source,
                "truncated": False, "error": None}

    return handler


def builtin_tools(catalog: KnowledgeCatalog | None = None,
                  blackboard: "Blackboard | None" = None) -> dict[str, tuple[ToolInfo, BuiltinHandler]]:
    cat = catalog or KnowledgeCatalog()
    tools: dict[str, tuple[ToolInfo, BuiltinHandler]] = {
        LOAD_SKILL: (load_skill_info(), make_load_skill(cat))}
    if blackboard is not None:
        from harness.blackboard.tools import make_handlers, tool_infos
        handlers = make_handlers(blackboard)
        for name, info in tool_infos().items():
            tools[name] = (info, handlers[name])
    return tools
