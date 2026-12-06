"""CLI entry point for the security harness.

Usage:

  # Run a single defensive check against an in-scope target (prompts for approval)
  python cli/run.py check --target keycloak.lab.local --tool header_audit \
      --config '{"target_url": "https://keycloak.lab.local/"}'

  # List skills discovered under src/harness/skills/
  python cli/run.py skills

The human provides target + params. The scope fence and approval gate run
before any outward action.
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


async def _run_check(args: argparse.Namespace) -> None:
    from harness.policy.approval import cli_approver
    from harness.policy.scope import ScopeService, ScopeViolation
    from harness.skills.loader import run_skill_async

    params = _load_json(args.config) if args.config else {}
    scope = ScopeService.from_toml("config/lab_targets.toml")

    try:
        scope.assert_in_scope(args.target)
    except ScopeViolation as exc:
        print(f"ERROR: target refused by scope fence: {exc}", file=sys.stderr)
        sys.exit(2)

    granted = await cli_approver(
        tool=args.tool,
        target_host=args.target,
        summary=f"run {args.tool} against {args.target}",
    )
    if not granted:
        print("[harness] Approval denied — no check ran.")
        return

    state = {"target_host": args.target, "params": params}
    result = await run_skill_async(args.tool, state)
    print(f"\n[harness] Check finished — tool={args.tool}")
    print(json.dumps(result, indent=2, default=str))

    if args.output:
        Path(args.output).write_text(json.dumps(result, indent=2, default=str))
        print(f"[harness] Results written to {args.output}")


async def _run_soc_live(args: argparse.Namespace) -> None:
    import os

    from harness.mcp.aws_telemetry import AwsTelemetryConfig, AwsTelemetryError, load_live
    from harness.mcp.telemetry_server import InProcessMCPClient
    from harness.soc.live import run_live
    from harness.soc.llm import OllamaLLM
    from harness.soc.supervisor import build_supervisor

    role_arn = args.role_arn or os.getenv("SOC_HARNESS_ROLE_ARN", "")
    try:
        cfg = AwsTelemetryConfig(
            harness_role_arn=role_arn,
            regions=[r.strip() for r in args.regions.split(",") if r.strip()],
            lookback_hours=args.hours,
            max_events_per_region=args.max_events,
            external_id=os.getenv("SOC_HARNESS_EXTERNAL_ID", ""),
        )
        print(f"[soc-live] assuming read-only role {cfg.harness_role_arn}")
        server, alerts = load_live(cfg)
    except AwsTelemetryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    print(f"[soc-live] {len(server.events)} CloudTrail events, "
          f"{len(server.baselines)} baselines, {len(server.iam)} IAM principals, "
          f"{len(alerts)} alerts")
    if args.dump_dir:
        d = Path(args.dump_dir)
        d.mkdir(parents=True, exist_ok=True)
        (d / "events.json").write_text(json.dumps(server.events, indent=1, default=str))
        (d / "baselines.json").write_text(json.dumps(server.baselines, indent=1))
        (d / "iam.json").write_text(json.dumps(server.iam, indent=1, default=str))
        (d / "alerts.json").write_text(json.dumps(alerts, indent=1, default=str))
        print(f"[soc-live] raw telemetry written to {d}/")

    llm = None if args.llm == "none" else OllamaLLM()
    sup = build_supervisor(llm=llm, mcp_client=InProcessMCPClient(server))
    reports = await run_live(sup, alerts, server.events,
                             max_alerts=args.max_alerts, cost_budget=args.cost_budget)

    for r in reports:
        a = r["alert"]
        print(f"\n=== [{a['severity']}] {a['rule']}  {a['entity']}")
        for st in r["stages"]:
            line = f"  {st['stage']:<12} route={st['route']} ({st['route_source']})"
            if st.get("triage"):
                line += f"  triage={st['triage']['decision']} ({st['triage']['source']})"
            if st.get("evidence"):
                line += f"  evidence: {st['evidence']['summary']}"
            if st.get("actor"):
                line += f"  root_actor={st['actor']['root_actor']} depth={st['actor']['depth']}"
            print(line)
            for item in (st.get("evidence") or {}).get("items", []):
                print(f"      - [{item['kind']}] {item['detail']}")
            for an in (st.get("actor") or {}).get("anomalies", []):
                print(f"      - [chain] {an}")
        print(f"  outcome: {r['outcome']}")

    if args.output:
        Path(args.output).write_text(json.dumps(reports, indent=2, default=str))
        print(f"\n[soc-live] full report written to {args.output}")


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


def _run_case(args: argparse.Namespace) -> None:
    import time as _time

    from harness.blackboard import Blackboard
    from harness.runtime.runner import DEFAULT_BLACKBOARD

    board = Blackboard(args.blackboard or DEFAULT_BLACKBOARD)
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
    from harness.skills.loader import list_skills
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

    legacy = list_skills()
    print("\nLegacy check skills (src/harness/skills/, used by `check`):")
    for n in legacy or ["(none)"]:
        print(f"  - {n}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="security-harness",
        description="Authorized defensive security testing harness",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- check subcommand ---
    chk = sub.add_parser("check", help="Run one defensive check against an in-scope target")
    chk.add_argument("--target", required=True, help="Lab target host (must be in lab_targets.toml)")
    chk.add_argument("--tool", required=True, help="Skill name to run (see `skills`)")
    chk.add_argument("--config", help="Params as JSON string or file path")
    chk.add_argument("--output", help="Write JSON results to this file path")

    # --- skills subcommand ---
    sub.add_parser("skills", help="List discovered skills")

    # --- soc-live subcommand ---
    live = sub.add_parser("soc-live", help="Run the SOC agents on real CloudTrail from the lab")
    live.add_argument("--role-arn", help="Read-only harness role (or env SOC_HARNESS_ROLE_ARN)")
    live.add_argument("--regions", default="us-east-1,eu-west-1")
    live.add_argument("--hours", type=int, default=24, help="Lookback window")
    live.add_argument("--max-events", type=int, default=500, help="Cap per region")
    live.add_argument("--max-alerts", type=int, default=10)
    live.add_argument("--cost-budget", type=int, default=20000, help="LLM token budget per run")
    live.add_argument("--llm", choices=["ollama", "none"], default="ollama",
                      help="'none' = deterministic rules only")
    live.add_argument("--dump-dir", help="Also save the fetched telemetry here")
    live.add_argument("--output", help="Write the full JSON report here")

    # --- model-check subcommand ---
    mc = sub.add_parser("model-check", help="Test one model profile with a tool-calling round trip")
    mc.add_argument("--profile", default="reasoning-free", help="Profile name in models.yaml")
    mc.add_argument("--config", help="Path to models.yaml (default: config/models.yaml)")

    # --- ingest subcommand ---
    ing = sub.add_parser("ingest", help="Load CloudTrail + IAM snapshot into the local store")
    ing.add_argument("--role-arn", help="Read-only harness role (or env SOC_HARNESS_ROLE_ARN)")
    ing.add_argument("--regions", default="us-east-1,eu-west-1")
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

    args = parser.parse_args()

    if args.command == "check":
        asyncio.run(_run_check(args))
    elif args.command == "soc-live":
        asyncio.run(_run_soc_live(args))
    elif args.command == "model-check":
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


if __name__ == "__main__":
    main()
