"""CLI entry point for the security harness.

Typical flow (see scripts/e2e.sh, which runs all of it):

  python cli/run.py mcp-tokens          # once: bearer tokens for the tool servers
  python cli/run.py ingest --hours 72   # CloudTrail + IAM snapshot -> data/telemetry.db
  python cli/run.py serve-tools         # start the MCP tool servers
  python cli/run.py run-agent soc-supervisor --alert alert.json
  python cli/run.py case latest         # read the case blackboard
  python cli/run.py show-run <run-id>   # read a run log step by step

Every tool call goes through the policy gate (scope fence, approval gate,
budgets); outward actions need human approval.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path


def _load_json(path_or_str: str) -> dict:
    p = Path(path_or_str)
    if p.exists():
        return json.loads(p.read_text())
    return json.loads(path_or_str)


async def _run_model_check(args: argparse.Namespace) -> None:
    """One small tool-calling round trip to confirm a model profile works."""
    from harness.models import ChatMessage, ProviderError, ToolSpec, load_models

    probe = ToolSpec(
        name="record_word",
        description="Record a single word supplied by the user.",
        parameters={
            "type": "object",
            "properties": {"word": {"type": "string", "description": "The word to record."}},
            "required": ["word"],
            "additionalProperties": False,
        },
    )
    messages = [
        ChatMessage.system("You are a connectivity check. Always use the provided tool."),
        ChatMessage.user("Record the word 'harness' using the record_word tool."),
    ]

    try:
        provider = load_models(args.config).provider_for(args.profile)
    except ProviderError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    print(f"[model-check] {provider!r}")
    try:
        first = await provider.chat(messages, tools=[probe], tool_choice="auto")
        print(f"[model-check] answered by : {first.model}")
        print(f"[model-check] finish      : {first.finish_reason} (attempts={first.attempts})")
        print(f"[model-check] tokens      : {first.usage.prompt_tokens} in / "
              f"{first.usage.completion_tokens} out")
        if not first.tool_calls:
            print(f"[model-check] NO tool call. Text: {(first.text or '')[:200]!r}")
            print("[model-check] This model may not handle tools well; try another profile.")
            sys.exit(1)

        call = first.tool_calls[0]
        print(f"[model-check] tool call   : {call.name}({call.arguments})")
        if call.arguments_error:
            print(f"[model-check] bad arguments: {call.arguments_error}")
            sys.exit(1)

        # second turn: send the tool result back and expect a final text answer
        follow = messages + [
            first.as_assistant_message(),
            ChatMessage.tool_result(call.id, json.dumps({"recorded": True}), name=call.name),
        ]
        second = await provider.chat(follow, tools=[probe], tool_choice="auto")
        print(f"[model-check] final reply : {(second.text or '')[:200]!r}")
        print("[model-check] OK: tool-calling round trip works.")
    except ProviderError as exc:
        print(f"ERROR ({type(exc).__name__}): {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        await provider.aclose()


def _run_ingest(args: argparse.Namespace) -> None:
    """AWS (read-only harness role) -> local telemetry store."""
    import os

    from harness.ingest import IngestConfig, IngestError, run_ingest
    from harness.mcp_servers.common import load_servers_config

    store_path = args.store or str(load_servers_config(args.servers_config).store_path)
    try:
        cfg = IngestConfig(
            harness_role_arn=args.role_arn or os.getenv("SOC_HARNESS_ROLE_ARN", ""),
            regions=args.regions.split(","),
            lookback_hours=args.hours,
            max_events_per_region=args.max_events,
            external_id=os.getenv("SOC_HARNESS_EXTERNAL_ID", ""),
            snapshot_iam=not args.no_iam,
        )
        print(f"[ingest] assuming read-only role {cfg.harness_role_arn}")
        summary = run_ingest(cfg, store_path)
    except IngestError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    print(f"[ingest] fetched {summary['events_fetched']} events "
          f"({summary['events_new']} new), {summary['principals']} principals "
          f"-> {summary['store']}")


async def _run_serve_tools(args: argparse.Namespace) -> None:
    from harness.mcp_servers.common import load_servers_config, serve_many

    cfg = load_servers_config(args.servers_config)
    names = [n.strip() for n in args.only.split(",")] if args.only else None
    try:
        await serve_many(cfg, names=names, log_level=args.log_level)
    except (ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)


def _run_mcp_tokens(args: argparse.Namespace) -> None:
    """Create one random bearer token per server in a private env file."""
    import os
    import secrets

    from harness.mcp_servers.common import load_servers_config

    cfg = load_servers_config(args.servers_config)
    out = Path(args.out).expanduser()
    if out.exists() and not args.force:
        print(f"ERROR: {out} exists; use --force to replace all tokens", file=sys.stderr)
        sys.exit(2)
    out.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(out.parent, 0o700)
    lines = ["# MCP server bearer tokens (generated). Load with: source this file", ""]
    for entry in cfg.servers.values():
        lines.append(f"export {entry.token_env}={secrets.token_urlsafe(32)}")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(out, 0o600)
    print(f"[mcp-tokens] wrote {len(cfg.servers)} token(s) to {out} (values not shown)")
    for entry in cfg.servers.values():
        print(f"  {entry.token_env}")


def _csv(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def _tool_policy(args: argparse.Namespace):
    from harness.policy.gate import AgentToolPolicy

    return AgentToolPolicy.from_definition(
        agent=args.agent,
        tools={"allow": _csv(args.allow), "allow_tags": _csv(args.allow_tags)},
        skills=_csv(args.skills),
        budgets={"max_tool_calls": getattr(args, "max_tool_calls", None)},
    )


async def _build_bus(args: argparse.Namespace):
    from harness.toolbus.bus import ToolBus, ToolBusError

    bus = ToolBus.from_config(args.servers_config)
    try:
        errors = await bus.refresh()
    except ToolBusError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    for server, reason in errors.items():
        print(f"[toolbus] WARNING: {server} unavailable: {reason}", file=sys.stderr)
    return bus


async def _run_tools(args: argparse.Namespace) -> None:
    bus = await _build_bus(args)
    filtered = bool(args.allow or args.allow_tags or args.skills)
    tools = bus.tools_for(_tool_policy(args)) if filtered else bus.catalog()
    label = f"visible to agent {args.agent!r}" if filtered else "full catalog"
    print(f"Tools ({label}): {len(tools)}")
    for t in tools:
        flags = "read-only" if t.read_only else "WRITES"
        flags += ", outward (approval)" if t.escalation == "outward" else ""
        flags += ", needs target" if t.requires_target else ""
        print(f"  - {t.name:<24} [{t.server}] ({flags}) {t.description[:80]}")
        if args.schemas:
            print("      " + json.dumps(t.input_schema))


async def _run_call_tool(args: argparse.Namespace) -> None:
    from harness.policy.approval import auto_deny, cli_approver
    from harness.policy.gate import RunContext
    from harness.tracing.runlog import RunLog

    bus = await _build_bus(args)
    ctx = RunContext(policy=_tool_policy(args),
                     approver=cli_approver if args.approve == "cli" else auto_deny)
    ctx.runlog = RunLog.for_run(ctx.run_id, detail=True)
    try:
        tool_args = _load_json(args.args) if args.args else {}
    except (json.JSONDecodeError, OSError) as exc:
        print(f"ERROR: --args is not valid JSON: {exc}", file=sys.stderr)
        sys.exit(2)
    result = await bus.call(args.name, tool_args, ctx)
    print(json.dumps(result, indent=2, default=str))
    print(f"[toolbus] run log: {ctx.runlog.path}", file=sys.stderr)
    if not result.get("ok"):
        sys.exit(1)


def _run_agents(args: argparse.Namespace) -> None:
    from harness.models.config import load_models
    from harness.models.provider import ProviderError
    from harness.runtime.definitions import check_references
    from harness.runtime.registry import AgentRegistry
    from harness.skills.knowledge import KnowledgeCatalog

    reg = AgentRegistry(args.agents_dir)
    try:
        models = load_models()
    except ProviderError as exc:
        models = None
        print(f"[agents] WARNING: models config: {exc}", file=sys.stderr)
    knowledge = KnowledgeCatalog()
    print(f"Agents in {reg.root}:")
    for name in reg.names() or ["(none)"]:
        if name == "(none)":
            print("  - (none)")
            continue
        d = reg.get(name)
        problems = check_references(d, models, knowledge, reg)
        status = "ok" if not problems else "BROKEN: " + "; ".join(problems)
        print(f"  - {d.name} v{d.version} [{d.runtime}, model={d.model}] {status}")
        print(f"      {d.description[:110]}")
        print(f"      tools: {', '.join(d.tools.allow) or '-'}"
              + (f"  tags: {', '.join(d.tools.allow_tags)}" if d.tools.allow_tags else ""))
        print(f"      skills: {', '.join(d.skills) or '-'}")
        b = d.budgets
        print(f"      board: {('read' if d.blackboard.read else '-') + ' write=' + ','.join(d.blackboard.write) if d.blackboard else '-'}"
              f"   budgets: {b.max_steps} turns, {b.max_tool_calls} tool calls, "
              f"{b.max_tokens} tokens, {b.max_seconds:.0f}s")
    for fname, err in reg.errors.items():
        print(f"  - {fname}: INVALID: {err}")


async def _run_run_agent(args: argparse.Namespace) -> None:
    from harness.runtime.runner import RunSetupError, run_agent

    try:
        alert = _load_json(args.alert)
    except (json.JSONDecodeError, OSError) as exc:
        print(f"ERROR: --alert is not valid JSON: {exc}", file=sys.stderr)
        sys.exit(2)
    if not isinstance(alert, dict):
        print("ERROR: --alert must be a JSON object", file=sys.stderr)
        sys.exit(2)
    try:
        result = await run_agent(args.name, alert, approve=args.approve,
                                 agents_dir=args.agents_dir,
                                 servers_config=args.servers_config,
                                 models_config=args.models_config,
                                 case_id=args.case,
                                 echo=not args.quiet)
    except RunSetupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    out = result.model_dump()
    print(json.dumps(out, indent=2, default=str))
    if args.output:
        Path(args.output).write_text(json.dumps(out, indent=2, default=str))
    print(f"[run-agent] stopped_reason={result.stopped_reason} verdict={result.verdict} "
          f"tool_calls={result.tool_calls} tokens={result.tokens} case={result.case_id} "
          f"log={result.runlog}", file=sys.stderr)
    if result.stopped_reason not in ("done", "budget"):
        sys.exit(1)


def _run_monitor(args: argparse.Namespace) -> None:
    from harness.monitor.loop import MonitorConfig
    from harness.monitor.service import ServiceOptions, run_service

    cfg = MonitorConfig(agent=args.agent, interval_s=args.interval, min_level=args.min_level,
                        dedupe_hours=args.dedupe_hours, max_per_hour=args.max_per_hour,
                        daily_token_cap=args.daily_token_cap, max_attempts=args.max_attempts,
                        retry_delay_s=args.retry_delay, investigate=not args.dry_run,
                        verbose=args.verbose)
    opts = ServiceOptions(config=cfg, servers_config=args.servers_config,
                          alerts_db=args.alerts_db, ingest=not args.no_ingest,
                          ingest_hours=args.ingest_hours, serve_tools=not args.no_serve_tools,
                          ignore_principals=args.ignore_principal, once=args.once)
    try:
        summary = asyncio.run(run_service(opts))
    except (ValueError, TimeoutError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    if summary is not None:
        print(json.dumps(summary, indent=2, default=str))


def _run_alerts(args: argparse.Namespace) -> None:
    import time as _time

    from harness.monitor.loop import STATE_PAUSED
    from harness.monitor.service import alert_store

    store = alert_store(args.alerts_db)
    if args.pause or args.resume:
        store.set_state(STATE_PAUSED, "1" if args.pause else "0")
        print("monitor paused" if args.pause else "monitor resumed")
        return
    rows = store.list(args.status or "", args.limit)
    if args.json:
        print(json.dumps([r.summary() for r in rows], indent=2))
        return
    print("queue:", "  ".join(f"{k}={v}" for k, v in store.counts().items()),
          "| paused" if store.get_state(STATE_PAUSED) == "1" else "")
    for r in rows:
        when = _time.strftime("%m-%d %H:%M", _time.localtime(r.created_at))
        print(f"{when}  {r.status:<13} {r.level:<8} {(r.verdict or '-'):<9} "
              f"{r.principal.rsplit('/', 1)[-1][:24]:<24} {r.rule_title[:60]}")


def _run_case(args: argparse.Namespace) -> None:
    import time as _time

    from harness.blackboard import Blackboard
    from harness.db import database_url
    from harness.runtime.runner import DEFAULT_BLACKBOARD

    board = Blackboard(args.blackboard or database_url() or DEFAULT_BLACKBOARD)
    if args.case_id in (None, "list"):
        for c in board.list_cases():
            when = _time.strftime("%Y-%m-%d %H:%M", _time.localtime(c["created_at"]))
            print(f"{c['case_id']}  {when}  entries={c['entries']:3}  {c['title']}")
        return
    case_id = board.list_cases(1)[0]["case_id"] if args.case_id == "latest" and \
        board.list_cases(1) else args.case_id
    info = board.get_case(case_id)
    if info is None:
        print(f"ERROR: unknown case {case_id!r}", file=sys.stderr)
        sys.exit(2)
    if args.json:
        entries = board.read(case_id, include_superseded=True)
        print(json.dumps({**info, "entries": [e.to_dict() for e in entries]}, indent=2,
                         default=str))
        return
    print(f"CASE {case_id}  ({info['title']})  {info['entries']} entries")
    for e in board.read(case_id, include_superseded=True):
        when = _time.strftime("%H:%M:%S", _time.localtime(e.ts))
        flags = []
        if e.superseded_by:
            flags.append(f"SUPERSEDED by bb:{e.superseded_by}")
        if e.supersedes:
            flags.append(f"corrects bb:{e.supersedes}")
        if e.kind == "question":
            flags.append(f"answered by bb:{e.resolved_by}" if e.resolved_by else "OPEN")
        conf = f" conf={e.confidence:.2f}" if e.confidence is not None else ""
        print(f"\nbb:{e.id:<4} {when}  {e.kind.upper():<10} by {e.author}{conf}"
              + (f"  [{'; '.join(flags)}]" if flags else ""))
        print("   " + e.content.replace("\n", "\n   "))
        if e.evidence_ids:
            print("   evidence: " + ", ".join(e.evidence_ids))


def _run_show_run(args: argparse.Namespace) -> None:
    from harness.tracing.show import list_runs, render, resolve_run

    if args.list:
        for r in list_runs(args.runs_dir):
            print(f"{r['run_id']}  {r['when']}  agent={r['agent']}  "
                  f"stopped={r['stopped']}  verdict={r['verdict']}")
        return
    try:
        path = resolve_run(args.run, args.runs_dir)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            render(path, fh, full_context=args.full_context)
        print(f"[show-run] wrote {args.out} (from {path})", file=sys.stderr)
    else:
        render(path, sys.stdout, full_context=args.full_context)


def _run_skills(_args: argparse.Namespace) -> None:
    from harness.skills.knowledge import KnowledgeCatalog
    from harness.skills.tool_skills import discover_tool_skills

    print("Knowledge skills (skills/knowledge/, read by agents via load_skill):")
    for item in KnowledgeCatalog().catalog() or [{"name": "(none)", "description": ""}]:
        print(f"  - {item['name']}: {item['description']}")

    print("\nTool skills (skills/tools/, served by the skills MCP server):")
    tools = discover_tool_skills()
    if not tools:
        print("  - (none)")
    for t in tools.values():
        served = "served" if t.read_only and t.escalation == "none" else "NOT served (outward)"
        print(f"  - {t.name} v{t.version} [{served}]: {t.description[:100]}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="security-harness",
        description="Authorized defensive security testing harness",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- skills subcommand ---
    sub.add_parser("skills", help="List discovered skills")

    # --- model-check subcommand ---
    mc = sub.add_parser("model-check", help="Test one model profile with a tool-calling round trip")
    mc.add_argument("--profile", default="reasoning-free", help="Profile name in models.yaml")
    mc.add_argument("--config", help="Path to models.yaml (default: config/models.yaml)")

    # --- ingest subcommand ---
    ing = sub.add_parser("ingest", help="Load CloudTrail + IAM snapshot into the local store")
    ing.add_argument("--role-arn", help="Read-only harness role (or env SOC_HARNESS_ROLE_ARN)")
    ing.add_argument("--regions", default="ap-south-1,us-east-1,eu-west-1")
    ing.add_argument("--hours", type=int, default=24, help="Lookback window")
    ing.add_argument("--max-events", type=int, default=500, help="Cap per region")
    ing.add_argument("--no-iam", action="store_true", help="Skip the IAM snapshot")
    ing.add_argument("--store", help="Store path (default: store_path in mcp_servers.yaml)")
    ing.add_argument("--servers-config", help="Path to mcp_servers.yaml")

    # --- serve-tools subcommand ---
    st = sub.add_parser("serve-tools", help="Run the local MCP tool servers over HTTP")
    st.add_argument("--only", help="Comma-separated server names (default: all local)")
    st.add_argument("--servers-config", help="Path to mcp_servers.yaml")
    st.add_argument("--log-level", default="info")

    # --- mcp-tokens subcommand ---
    tk = sub.add_parser("mcp-tokens", help="Generate bearer tokens for the MCP servers")
    tk.add_argument("--out", default="~/projects/redteamauto/.secrets/mcp/env.sh")
    tk.add_argument("--force", action="store_true", help="Replace an existing token file")
    tk.add_argument("--servers-config", help="Path to mcp_servers.yaml")

    # --- tools / call-tool subcommands (ToolBus + policy gate) ---
    def _policy_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--agent", default="cli", help="Agent name shown in logs/denials")
        p.add_argument("--allow", help="Comma-separated tool names the agent may call")
        p.add_argument("--allow-tags", help="Comma-separated server tags the agent may use")
        p.add_argument("--skills", help="Comma-separated knowledge skills (enables load_skill)")
        p.add_argument("--servers-config", help="Path to mcp_servers.yaml")

    tl = sub.add_parser("tools", help="List the merged tool catalog (or one agent's view)")
    _policy_args(tl)
    tl.add_argument("--schemas", action="store_true", help="Also print input schemas")

    ct = sub.add_parser("call-tool", help="Call one tool through the policy gate")
    ct.add_argument("name", help="Tool name (see `tools`)")
    ct.add_argument("--args", help="Tool arguments as JSON string or file path")
    ct.add_argument("--approve", choices=["deny", "cli"], default="deny",
                    help="Outward tools: auto-deny (default) or ask on the terminal")
    ct.add_argument("--max-tool-calls", type=int, help="Tool-call budget for this run")
    _policy_args(ct)

    # --- agents / run-agent subcommands (agent runtime) ---
    ag = sub.add_parser("agents", help="List agent definitions (agents/*.yaml) and problems")
    ag.add_argument("--agents-dir", help="Folder with agent YAML files (default: agents/)")

    ra = sub.add_parser("run-agent", help="Run one agent on one alert")
    ra.add_argument("name", help="Agent name (see `agents`)")
    ra.add_argument("--alert", required=True, help="Alert as JSON string or file path")
    ra.add_argument("--approve", choices=["deny", "cli"], default="deny",
                    help="Outward tools: auto-deny (default) or ask on the terminal")
    ra.add_argument("--quiet", action="store_true", help="Don't echo run events to stderr")
    ra.add_argument("--output", help="Also write the result JSON here")
    ra.add_argument("--agents-dir", help="Folder with agent YAML files (default: agents/)")
    ra.add_argument("--servers-config", help="Path to mcp_servers.yaml")
    ra.add_argument("--models-config", help="Path to models.yaml (default: config/models.yaml)")
    ra.add_argument("--case", help="Continue on an existing case blackboard (default: new case)")

    cs = sub.add_parser("case", help="Show a case blackboard: every entry, who wrote it, evidence")
    cs.add_argument("case_id", nargs="?", default="list",
                    help="Case id, 'latest', or 'list' (default)")
    cs.add_argument("--json", action="store_true", help="Print as JSON")
    cs.add_argument("--blackboard", help="Path to blackboard.db (default: data/blackboard.db)")

    sr = sub.add_parser("show-run", help="Print a run log readably: every step, context, "
                                         "reasoning, tool call, gate decision and result")
    sr.add_argument("run", nargs="?", default="latest",
                    help="Run id, id prefix, path to a .jsonl, or 'latest' (default)")
    sr.add_argument("--list", action="store_true", help="List recent runs instead")
    sr.add_argument("--full-context", action="store_true",
                    help="Print the whole context of every model request, not just new messages")
    sr.add_argument("--out", help="Write to this file instead of stdout")
    sr.add_argument("--runs-dir", help="Folder with run logs (default: data/runs/)")

    mo = sub.add_parser("monitor", help="Live monitor: ingest -> detect -> alert -> investigate, "
                                        "on a loop")
    mo.add_argument("--once", action="store_true", help="Run one cycle, print the summary, exit")
    mo.add_argument("--dry-run", action="store_true",
                    help="Detect and queue alerts but do not call any agent (no LLM cost)")
    mo.add_argument("--interval", type=float, default=300.0, help="Seconds between cycles")
    mo.add_argument("--agent", default="soc-supervisor", help="Agent that investigates alerts")
    mo.add_argument("--min-level", default="medium",
                    choices=["informational", "low", "medium", "high", "critical"],
                    help="Lowest Sigma rule level that raises an alert")
    mo.add_argument("--dedupe-hours", type=float, default=6.0,
                    help="Same rule + same principal inside this window = one alert")
    mo.add_argument("--max-per-hour", type=int, default=6, help="Investigations started per hour")
    mo.add_argument("--daily-token-cap", type=int, default=1_500_000,
                    help="Stop investigating after this many tokens in 24 h")
    mo.add_argument("--max-attempts", type=int, default=2, help="Tries per alert before 'failed'")
    mo.add_argument("--retry-delay", type=float, default=120.0,
                    help="Seconds a failed alert waits before its next try")
    mo.add_argument("--ignore-principal", action="append", default=[], metavar="TEXT",
                    help="Never alert on events whose principal contains TEXT (repeatable); "
                         "use for the monitor's own role")
    mo.add_argument("--verbose", action="store_true",
                    help="Stream every agent step (tool calls, tokens) to the log")
    mo.add_argument("--no-ingest", action="store_true",
                    help="Do not pull CloudTrail (use what is already in the store)")
    mo.add_argument("--ingest-hours", type=int, default=2, help="CloudTrail lookback per pull")
    mo.add_argument("--no-serve-tools", action="store_true",
                    help="Do not start the tool servers (they run elsewhere)")
    mo.add_argument("--alerts-db", help="Alert queue SQLite file (default: data/alerts.db)")
    mo.add_argument("--servers-config", help="Path to mcp_servers.yaml")

    al = sub.add_parser("alerts", help="Show the monitor's alert queue, or pause/resume it")
    al.add_argument("--status", choices=["new", "investigating", "done", "failed"])
    al.add_argument("--limit", type=int, default=30)
    al.add_argument("--json", action="store_true", help="Print as JSON")
    al.add_argument("--pause", action="store_true", help="Kill switch: stop the monitor's work")
    al.add_argument("--resume", action="store_true", help="Lift the kill switch")
    al.add_argument("--alerts-db", help="Alert queue SQLite file (default: data/alerts.db)")

    wa = sub.add_parser("watch", help="Live, formatted feed of the worker's activity (CloudWatch)")
    wa.add_argument("--group", default="/ecs/soc-lab-monitor", help="CloudWatch log group")
    wa.add_argument("--region", default=None, help="AWS region (default: AWS_DEFAULT_REGION)")
    wa.add_argument("--since", default="10m", help="How far back to start, e.g. 30s, 10m, 2h")
    wa.add_argument("--no-follow", action="store_true", help="Print what exists and exit")
    wa.add_argument("--raw", action="store_true", help="Show unformatted log lines")
    wa.add_argument("--no-color", action="store_true")
    wa.add_argument("--grep", help="Only show lines containing this text")

    args = parser.parse_args()

    if args.command == "model-check":
        asyncio.run(_run_model_check(args))
    elif args.command == "ingest":
        _run_ingest(args)
    elif args.command == "serve-tools":
        asyncio.run(_run_serve_tools(args))
    elif args.command == "mcp-tokens":
        _run_mcp_tokens(args)
    elif args.command == "skills":
        _run_skills(args)
    elif args.command == "tools":
        asyncio.run(_run_tools(args))
    elif args.command == "call-tool":
        asyncio.run(_run_call_tool(args))
    elif args.command == "agents":
        _run_agents(args)
    elif args.command == "run-agent":
        asyncio.run(_run_run_agent(args))
    elif args.command == "show-run":
        _run_show_run(args)
    elif args.command == "case":
        _run_case(args)
    elif args.command == "monitor":
        _run_monitor(args)
    elif args.command == "alerts":
        _run_alerts(args)
    elif args.command == "watch":
        from harness.watch import run_watch

        raise SystemExit(run_watch(args))


if __name__ == "__main__":
    main()
