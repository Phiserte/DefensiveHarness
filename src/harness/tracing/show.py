"""Render a run log (data/runs/<run_id>.jsonl) as readable text.

Each ``llm_request`` carries the full context. To keep the output readable,
only the messages that are NEW since the previous request are printed, unless
``full_context`` is set (then every request prints its whole context).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, TextIO

from harness.tracing.runlog import DEFAULT_RUNS_DIR

RULE = "─" * 100


def resolve_run(ref: str, runs_dir: str | Path | None = None) -> Path:
    """``ref`` is a path, a run id, or ``latest``."""
    base = Path(runs_dir) if runs_dir else DEFAULT_RUNS_DIR
    p = Path(ref)
    if p.suffix == ".jsonl" and p.exists():
        return p
    if ref == "latest":
        runs = sorted(base.glob("*.jsonl"), key=lambda f: f.stat().st_mtime)
        if not runs:
            raise FileNotFoundError(f"no run logs in {base}")
        return runs[-1]
    cand = base / f"{ref}.jsonl"
    if cand.exists():
        return cand
    matches = sorted(base.glob(f"{ref}*.jsonl"))
    if len(matches) == 1:
        return matches[0]
    if matches:
        raise FileNotFoundError(f"{ref!r} matches several runs: {[m.stem for m in matches][:10]}")
    raise FileNotFoundError(f"no run log for {ref!r} in {base}")


def read_events(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                yield {"event": "unreadable_line", "line": n, "error": str(exc)}


def list_runs(runs_dir: str | Path | None = None, limit: int = 20) -> list[dict[str, Any]]:
    base = Path(runs_dir) if runs_dir else DEFAULT_RUNS_DIR
    out = []
    for f in sorted(base.glob("*.jsonl"), key=lambda f: f.stat().st_mtime, reverse=True)[:limit]:
        start = end = None
        for ev in read_events(f):
            if ev.get("event") == "run_start" and start is None:
                start = ev
            if ev.get("event") == "run_end":
                end = ev
        out.append({"run_id": f.stem, "agent": (start or {}).get("agent"),
                    "when": _ts((start or {}).get("ts")),
                    "verdict": (end or {}).get("verdict"),
                    "stopped": (end or {}).get("stopped_reason", "(no run_end)")})
    return out


def render(path: Path, out: TextIO, *, full_context: bool = False) -> None:
    w = out.write
    seen_msgs = 0
    t0: float | None = None
    for ev in read_events(path):
        kind = ev.get("event", "?")
        ts = ev.get("ts")
        if t0 is None and isinstance(ts, (int, float)):
            t0 = ts
        rel = f"+{ts - t0:7.2f}s" if isinstance(ts, (int, float)) and t0 is not None else " " * 9

        if kind == "run_start":
            w(f"{RULE}\nRUN {ev.get('run_id')}  agent={ev.get('agent')} v{ev.get('agent_version')}"
              f"  model-profile={ev.get('model')}  at {_ts(ts)}\n{RULE}\n")
            w(_kv("visible tools", ev.get("visible_tools")))
            if ev.get("missing_tools"):
                w(_kv("MISSING tools", ev.get("missing_tools")))
            if ev.get("server_errors"):
                w(_kv("server errors", ev.get("server_errors")))
            w(_kv("skills", ev.get("skills")))
            w(_kv("budgets", ev.get("budgets")))
            if ev.get("parent_run_id"):
                w(_kv("called by", f"{ev.get('parent_agent')} (run {ev.get('parent_run_id')})"))
                w(_kv("task", ev.get("task") or "(none)"))
                if ev.get("budget_caps"):
                    w(_kv("capped by", ev.get("budget_caps")))
            if ev.get("case_id"):
                w(_kv("case", ev.get("case_id")))
                w(_block("BLACKBOARD DIGEST AT START",
                         ev.get("board_digest") or "(empty: first agent on this case)"))
            w(_block("ALERT", _json(ev.get("alert"))))
            w(_block("SYSTEM PROMPT", ev.get("system_prompt") or ""))

        elif kind == "node":
            used = ev.get("used") or {}
            w(f"\n{rel} ▶ node {ev.get('node'):<9} step={ev.get('step')} "
              f"used: steps={used.get('steps')} tool_calls={used.get('tool_calls')} "
              f"tokens={used.get('tokens')} retries={used.get('retries')} "
              f"elapsed={used.get('elapsed_s')}s  messages={ev.get('message_count')}\n")

        elif kind == "route":
            w(f"{rel}   ↳ route {ev.get('from')} → {ev.get('to')}: {ev.get('why')}\n")

        elif kind == "llm_request":
            msgs = ev.get("messages") or []
            w(f"{rel}   LLM REQUEST step={ev.get('step')} kind={ev.get('kind')} "
              f"messages={ev.get('message_count', len(msgs))} tools={ev.get('tools_count')} "
              f"tool_choice={ev.get('tool_choice')} tools_hash={ev.get('tools_hash')}\n")
            if ev.get("tools"):
                w(_block("TOOL DEFINITIONS SENT TO MODEL", _json(ev["tools"]), indent=4))
            if full_context:
                start = 0
            else:
                # The last message is the transient budget hint / finalize prompt: always new.
                start = min(seen_msgs, max(len(msgs) - 1, 0))
                if start:
                    w(f"    (context: {start} earlier message(s) not repeated; "
                      f"use --full-context to print all)\n")
            for i, m in enumerate(msgs[start:], start):
                w(_message(i, m))
            # Messages kept in history = all but the transient last user hint on turns.
            seen_msgs = len(msgs) - 1 if ev.get("kind") == "turn" else len(msgs)

        elif kind == "llm_response":
            tok = ev.get("tokens") or {}
            w(f"{rel}   LLM RESPONSE step={ev.get('step')} model={ev.get('model')} "
              f"finish={ev.get('finish_reason')} (raw={ev.get('raw_finish_reason')}) "
              f"attempts={ev.get('attempts')} tokens in/out/run={tok.get('prompt')}/"
              f"{tok.get('completion')}/{tok.get('run_total')} cost={ev.get('cost')} "
              f"id={ev.get('response_id')}\n")
            if ev.get("reasoning"):
                w(_block("REASONING", ev["reasoning"], indent=4))
            if ev.get("text"):
                w(_block("TEXT", ev["text"], indent=4))
            for c in ev.get("tool_calls") or []:
                w(f"    → tool call {c.get('name')} id={c.get('id')} args={_json(c.get('arguments'))}\n")
                if c.get("arguments_error"):
                    w(f"      ARGUMENTS ERROR: {c['arguments_error']}  raw={c.get('raw_arguments')}\n")
            # The reply joins the history the next request will carry.
            seen_msgs += 1

        elif kind in ("tool_call", "tool_denied"):
            mark = "GATE ALLOW" if kind == "tool_call" else "GATE DENY"
            w(f"{rel}   {mark} {ev.get('tool')} server={ev.get('server')} "
              f"decision={ev.get('decision')} rule={ev.get('rule')} reason={ev.get('reason')}"
              + (f" approval_granted={ev['approval_granted']}" if "approval_granted" in ev else "")
              + f"\n      args={_json(ev.get('args'))}\n")

        elif kind == "tool_result":
            w(f"{rel}   TOOL RESULT {ev.get('tool')} ok={ev.get('ok')} "
              f"findings={ev.get('findings')} truncated={ev.get('truncated')} "
              f"{ev.get('duration_ms')}ms source={ev.get('source')}"
              + (f" error={ev.get('error')}" if ev.get("error") else "") + "\n")
            if "result" in ev:
                w(_block("RESULT", _json(ev["result"]), indent=6))

        elif kind in ("approval_requested", "approval_answered"):
            w(f"{rel}   {kind.upper()} {_json({k: v for k, v in ev.items() if k not in ('ts', 'run_id', 'event')})}\n")

        elif kind == "validation":
            w(f"{rel}   VALIDATION ok={ev.get('ok')} verdict={ev.get('verdict')} "
              f"evidence_checked={ev.get('evidence_checked')}\n")
            for p in ev.get("problems") or []:
                w(f"      problem: {p}\n")

        elif kind == "budget_trip":
            w(f"{rel}   BUDGET TRIP {ev.get('budget')} tool_calls={ev.get('tool_calls')} "
              f"tokens={ev.get('tokens')}\n")

        elif kind == "subagent_start":
            w(f"{rel}   ⇢ SUB-AGENT {ev.get('subagent')} starts (call {ev.get('call')}) "
              f"limits: tokens={ev.get('max_tokens')} seconds={ev.get('max_seconds')}\n"
              f"      task: {ev.get('task') or '(none)'}\n")

        elif kind == "subagent_end":
            w(f"{rel}   ⇠ SUB-AGENT {ev.get('subagent')} finished: verdict={ev.get('verdict')} "
              f"stopped={ev.get('stopped_reason')} tokens={ev.get('tokens')} "
              f"tool_calls={ev.get('tool_calls')}"
              + (f" error={ev.get('error')}" if ev.get("error") else "")
              + (f"\n      its full log: show-run {ev['child_run_id']}" if ev.get("child_run_id") else "")
              + "\n")

        elif kind == "blackboard_decision":
            if ev.get("error"):
                w(f"{rel}   BLACKBOARD decision NOT recorded: {ev.get('error')}\n")
            else:
                w(f"{rel}   BLACKBOARD decision recorded as {ev.get('ref')} "
                  f"(verdict={ev.get('verdict')}, case={ev.get('case_id')})\n")

        elif kind == "run_error":
            w(f"{rel}   RUN ERROR stopped={ev.get('stopped_reason')} error={ev.get('error')}\n")

        elif kind == "run_end":
            body = {k: v for k, v in ev.items() if k not in ("ts", "run_id", "event")}
            w(f"\n{RULE}\nRUN END  stopped={ev.get('stopped_reason')} verdict={ev.get('verdict')}\n{RULE}\n")
            w(_json(body) + "\n")

        else:
            body = {k: v for k, v in ev.items() if k not in ("ts", "run_id", "event")}
            w(f"{rel}   {kind}: {_json(body)}\n")


# ---- formatting helpers ------------------------------------------------------


def _ts(ts: Any) -> str:
    if not isinstance(ts, (int, float)):
        return "?"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False, default=str)


def _kv(key: str, val: Any) -> str:
    text = ", ".join(map(str, val)) if isinstance(val, list) else (
        json.dumps(val, default=str) if isinstance(val, dict) else str(val))
    return f"{key + ':':<16}{text}\n"


def _block(title: str, text: str, indent: int = 0) -> str:
    pad = " " * indent
    body = "\n".join(pad + "│ " + line for line in str(text).splitlines() or [""])
    return f"{pad}┌ {title}\n{body}\n"


def _message(i: int, m: dict[str, Any]) -> str:
    role = m.get("role", "?")
    head = f"[{i}] {role}"
    if m.get("name"):
        head += f" ({m['name']})"
    if m.get("tool_call_id"):
        head += f" tool_call_id={m['tool_call_id']}"
    out = _block(head, m.get("content") or "", indent=4)
    for c in m.get("tool_calls") or []:
        out += f"    │ → {c.get('name')} id={c.get('id')} args={json.dumps(c.get('arguments'), default=str)}\n"
    return out
