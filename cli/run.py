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


def _run_skills(_args: argparse.Namespace) -> None:
    from harness.skills.loader import list_skills

    names = list_skills()
    if not names:
        print("No skills discovered.")
        return
    print("Available skills:")
    for n in names:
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

    args = parser.parse_args()

    if args.command == "check":
        asyncio.run(_run_check(args))
    elif args.command == "skills":
        _run_skills(args)


if __name__ == "__main__":
    main()
