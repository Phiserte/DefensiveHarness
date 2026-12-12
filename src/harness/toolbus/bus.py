"""ToolBus: the merged tool catalog and the one way agents call tools.

Catalog = every tool from every server in ``config/mcp_servers.yaml``
(telemetry, identity, analytics, skills, future ML servers) + built-ins
(``load_skill``, and the blackboard tools when a board is given). Adding a server or a tool skill needs no code change here.

    bus = ToolBus.from_config()
    errors = await bus.refresh()                  # {server: reason} for any server down
    tools = bus.tools_for(policy)                 # what one agent may see
    specs = bus.model_specs(policy)               # same, in model-provider format
    result = await bus.call("query_events", {...}, ctx)   # gate → dispatch → envelope

Rules:
- Tool names are plain (``query_events``). Two servers offering the same name
  is a configuration error: ``refresh()`` raises ``ToolBusError``.
- A server that is down is left out of the catalog and reported by
  ``refresh()``; the others still work.
- ``call()`` never raises for tool problems: denials, approval refusals,
  server errors and timeouts come back as error envelopes the agent can read.
- Every attempt and its gate decision is written to the run log.
- Read-only MCP results are cached per case (agents on the same case share them), so a
  second agent asking for what the first already fetched costs nothing. The gate runs
  first, so the cache never lends one agent a tool it may not call. Errors, built-ins
  (blackboard, skills, agent calls) and anything that needs approval are never cached.
- MCP results pass through the content guard (``config/guard.yaml``) before an
  agent sees them: flagged text is wrapped as untrusted and reported as an
  ``injection_attempt`` finding, never dropped.
"""

from __future__ import annotations

import asyncio
import copy
import json
import time
from pathlib import Path
from typing import Any

from harness.blackboard.store import Blackboard
from harness.guard import ContentGuard, GuardSettings, apply_guard_async, load_guard
from harness.guard.noop import NoopGuard
from harness.mcp_servers.common import load_servers_config
from harness.policy.gate import AgentToolPolicy, Decision, PolicyGate, RunContext
from harness.skills.knowledge import KnowledgeCatalog
from harness.toolbus.builtins import BuiltinHandler, builtin_tools
from harness.toolbus.envelope import ToolInfo, error_result, normalize_result
from harness.toolbus.mcp_http import McpHttpClient, McpServerError

# Short on purpose: a tool called with an empty ``as_of`` means "now", and a case lasts minutes.
DEFAULT_CACHE_TTL_S = 300.0


class ToolBusError(Exception):
    """Catalog configuration problem (e.g. duplicate tool names)."""


class ToolBus:
    def __init__(self, clients: dict[str, McpHttpClient], gate: PolicyGate | None = None,
                 knowledge: KnowledgeCatalog | None = None,
                 blackboard: Blackboard | None = None,
                 guard: ContentGuard | None = None,
                 guard_settings: GuardSettings | None = None,
                 cache_ttl_s: float = DEFAULT_CACHE_TTL_S) -> None:
        self._clients = clients
        self._cache_ttl_s = cache_ttl_s            # 0 turns the result cache off
        self._cache: dict[tuple[str, str, str], tuple[float, dict[str, Any]]] = {}
        self._cache_hits = 0
        self._cache_misses = 0
        self._gate = gate or PolicyGate()
        # Scans attacker-controllable text in MCP results before agents see it.
        # Default: the no-op guard (nothing changes). See config/guard.yaml.
        self._guard: ContentGuard = guard or NoopGuard()
        self._guard_settings = guard_settings or GuardSettings()
        self._builtins: dict[str, tuple[ToolInfo, BuiltinHandler]] = builtin_tools(
            knowledge, blackboard)
        self._catalog: dict[str, ToolInfo] = {name: info for name, (info, _) in self._builtins.items()}

    @classmethod
    def from_config(cls, servers_config: str | Path | None = None,
                    gate: PolicyGate | None = None,
                    knowledge: KnowledgeCatalog | None = None,
                    blackboard: Blackboard | None = None,
                    guard_config: str | Path | None = None) -> "ToolBus":
        cfg = load_servers_config(servers_config)
        clients = {name: McpHttpClient(entry) for name, entry in cfg.servers.items()}
        guard, guard_settings = load_guard(guard_config)      # raises GuardError if misconfigured
        return cls(clients, gate=gate, knowledge=knowledge, blackboard=blackboard,
                   guard=guard, guard_settings=guard_settings)

    @property
    def guard_name(self) -> str:
        return self._guard.name

    def cache_stats(self) -> dict[str, int]:
        return {"hits": self._cache_hits, "misses": self._cache_misses, "entries": len(self._cache)}

    def _cache_key(self, tool: ToolInfo, args: dict[str, Any],
                   ctx: RunContext) -> tuple[str, str, str] | None:
        """Key for a cacheable call, else None. Only read-only, non-outward MCP tools on a case."""
        if (self._cache_ttl_s <= 0 or not ctx.case_id or tool.kind == "builtin"
                or not tool.read_only or tool.needs_approval):
            return None
        try:
            return (ctx.case_id, tool.name, json.dumps(args, sort_keys=True, default=str))
        except (TypeError, ValueError):
            return None

    def add_builtins(self, tools: dict[str, tuple[ToolInfo, BuiltinHandler]]) -> None:
        """Register more built-ins (e.g. agents as tools). Names must stay unique."""
        for name, (info, handler) in tools.items():
            if name in self._catalog:
                raise ToolBusError(f"built-in tool name {name!r} is already taken")
            self._builtins[name] = (info, handler)
            self._catalog[name] = info

    # ---- catalog --------------------------------------------------------------

    async def refresh(self) -> dict[str, str]:
        """(Re)build the catalog from all servers. Returns {server: error} for failures."""
        names = list(self._clients)
        results = await asyncio.gather(*(self._clients[n].list_tools() for n in names),
                                       return_exceptions=True)
        catalog: dict[str, ToolInfo] = {name: info for name, (info, _) in self._builtins.items()}
        errors: dict[str, str] = {}
        for server, res in zip(names, results):
            if isinstance(res, BaseException):
                if not isinstance(res, Exception):    # cancellation etc.: propagate
                    raise res
                errors[server] = str(res)[:300] if isinstance(res, McpServerError) else (
                    f"server {server!r}: {type(res).__name__}: {str(res)[:200]}")
                continue
            for tool in res:
                if tool.name in catalog:
                    other = catalog[tool.name].server
                    raise ToolBusError(f"tool name {tool.name!r} is offered by both "
                                       f"{other!r} and {server!r}; names must be unique")
                catalog[tool.name] = tool
        self._catalog = catalog
        return errors

    def catalog(self) -> list[ToolInfo]:
        return sorted(self._catalog.values(), key=lambda t: (t.server, t.name))

    def get(self, name: str) -> ToolInfo | None:
        return self._catalog.get(name)

    def tools_for(self, policy: AgentToolPolicy) -> list[ToolInfo]:
        """Only the tools this agent may call (it never sees the others)."""
        return [t for t in self.catalog() if policy.permits(t)]

    def model_specs(self, policy: AgentToolPolicy) -> list[Any]:
        return [t.to_model_spec() for t in self.tools_for(policy)]

    # ---- calls ----------------------------------------------------------------

    def needs_approval(self, name: str, policy: AgentToolPolicy) -> bool:
        """True if this agent may call ``name`` but it acts outward (human approval)."""
        tool = self._catalog.get(name)
        return bool(tool and policy.permits(tool) and tool.needs_approval)

    async def call(self, name: str, args: dict[str, Any] | None, ctx: RunContext,
                   approver: Any = None) -> dict[str, Any]:
        """Gate → (approval) → dispatch. ``approver`` overrides ``ctx.approver`` for this call."""
        args = dict(args or {})
        tool = self._catalog.get(name)
        ctx.tool_calls += 1
        verdict = self._gate.check(tool, name, args, ctx)
        log = dict(agent=ctx.policy.agent, case_id=ctx.case_id, tool=name,
                   server=tool.server if tool else None, args=args, attempt=ctx.tool_calls,
                   decision=verdict.decision.value, rule=verdict.rule, reason=verdict.reason)

        source = tool.source if tool else f"unknown:{name}"
        if verdict.decision is Decision.DENY:
            ctx.runlog.write("tool_denied", **log)
            return error_result(f"denied by policy ({verdict.rule}): {verdict.reason}", source)

        if verdict.decision is Decision.NEEDS_APPROVAL:
            assert tool is not None
            target = str(args.get("target_host", "")) or "(no target)"
            try:
                granted = bool(await (approver or ctx.approver)(tool=name, target_host=target,
                                                  summary=f"{name} via {tool.server}"))
            except Exception as exc:          # an approver failure is a refusal
                granted = False
                log["approver_error"] = f"{type(exc).__name__}"
            log["approval_granted"] = granted
            if not granted:
                ctx.runlog.write("tool_denied", **log)
                return error_result("denied: human approval was not granted", source)

        assert tool is not None
        ctx.runlog.write("tool_call", **log)
        started = time.monotonic()
        key = self._cache_key(tool, args, ctx)
        entry = self._cache.get(key) if key else None
        cache_hit = bool(entry and time.monotonic() - entry[0] <= self._cache_ttl_s)
        if cache_hit:
            self._cache_hits += 1
            result = copy.deepcopy(entry[1])                   # callers must not alter the cache
        else:
            if key:
                self._cache_misses += 1
            result = await self._dispatch(tool, args, ctx)
            if key and result.get("ok"):                       # never cache a failure
                self._cache[key] = (time.monotonic(), copy.deepcopy(result))
        extra = {"result": result} if ctx.runlog.detail else {}
        ctx.runlog.write("tool_result", agent=ctx.policy.agent, tool=name, attempt=ctx.tool_calls,
                         cache_hit=cache_hit, ok=result.get("ok"), error=result.get("error"),
                         findings=len(result.get("findings") or []),
                         truncated=result.get("truncated"), source=result.get("source"),
                         duration_ms=int((time.monotonic() - started) * 1000), **extra)
        return result

    async def _dispatch(self, tool: ToolInfo, args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
        if tool.kind == "builtin":
            _, handler = self._builtins[tool.name]
            try:
                return await handler(args, ctx)
            except Exception as exc:
                return error_result(f"builtin error: {type(exc).__name__}", tool.source)

        client = self._clients.get(tool.server)
        if client is None:
            return error_result(f"server {tool.server!r} is not configured", tool.source)
        try:
            raw = await client.call_tool(tool.name, args)
        except McpServerError as exc:
            return error_result(str(exc), tool.source)
        # Server data can carry attacker-written text: run the guard on it.
        # Built-in results (skills, blackboard) come from the harness itself.
        return await apply_guard_async(normalize_result(raw, tool.source),
                                       self._guard, self._guard_settings)
