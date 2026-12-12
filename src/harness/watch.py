"""``watch``: a live, formatted feed of what the monitor worker is doing.

Reads the worker's CloudWatch log (read-only) and renders it as an activity feed:
alerts arriving, investigations starting, each model call, each tool call with its
arguments and the gate's decision, and the final verdict. Sub-agents are indented
under the supervisor. The parsing/rendering is pure (``parse_line`` / ``render``) so
it is testable without AWS.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Iterator

_KEYS = ("node", "from", "to", "why", "step", "message_count", "tool", "decision", "reason",
         "ok", "error", "model", "finish_reason", "tokens", "tool_calls", "verdict",
         "stopped_reason", "problems", "budget", "granted", "duration_ms", "waited_s",
         "subagent", "child_run_id", "task", "args", "rule")
_LINE = re.compile(r"^\[(?P<label>run(?: [\w.-]+)?)\]\s+(?P<event>\w+)\s*(?P<rest>.*)$")
_KEY_AT = re.compile(r"(?:^|\s)(" + "|".join(_KEYS) + r")=")
_STYLE = {"alert": "bold yellow", "start": "bold cyan", "think": "dim", "tool": "blue",
          "ok": "green", "bad": "bold red", "verdict_bad": "bold red", "verdict_ok": "bold green",
          "sub": "magenta", "meta": "dim cyan"}
_NOISE = ("HTTP Request:", "INFO ", "DEBUG ")


@dataclass
class Item:
    kind: str                 # key into _STYLE
    icon: str
    head: str
    text: str = ""
    depth: int = 0
    detail: list[str] = field(default_factory=list)


def _fields(rest: str) -> dict[str, str]:
    marks = [(m.start(1), m.end()) for m in _KEY_AT.finditer(rest)]
    out: dict[str, str] = {}
    for i, (ks, ve) in enumerate(marks):
        end = (marks[i + 1][0] - 1) if i + 1 < len(marks) else len(rest)
        out[rest[ks:ve - 1]] = rest[ve:end].strip()
    return out


def _tokens(raw: str) -> tuple[int, int]:
    try:
        d = json.loads(raw)
        return int(d.get("prompt", 0)) + int(d.get("completion", 0)), int(d.get("cached", 0))
    except (ValueError, TypeError, AttributeError):
        return 0, 0


def parse_line(message: str) -> Item | None:
    """One log message -> a display Item, or None for lines that are just noise."""
    message = message.rstrip()
    if not message or message.startswith(_NOISE):
        return None
    if message.startswith("{"):
        try:
            d = json.loads(message)
        except ValueError:
            return None
        return _monitor_item(d)
    m = _LINE.match(message)
    if not m:
        return None
    label, event = m["label"], m["event"]
    f = _fields(m["rest"])
    depth = 1 if label != "run" else 0
    who = label.split(" ", 1)[1] if " " in label else "supervisor"
    if event == "run_start":
        return Item("start", "▶", f"{who} started", f.get("model", ""), depth)
    if event == "subagent_start":
        return Item("sub", "↳", f"delegating to {f.get('subagent', '?')}", f.get("task", "")[:120], depth)
    if event == "llm_response":
        total, cached = _tokens(f.get("tokens", ""))
        calls = f.get("tool_calls")
        txt = f"{total:,} tokens" + (f" ({cached:,} cached)" if cached else "")
        if calls:
            return Item("think", "●", f"{who} → {calls}", txt, depth)
        return Item("think", "●", f"{who} answered", txt, depth)
    if event == "tool_call":
        return Item("tool", "⚙", f"{f.get('tool', '?')}({_short_args(f.get('args', ''))})",
                    f.get("decision", ""), depth)
    if event == "tool_denied":
        return Item("bad", "✖", f"{f.get('tool', '?')}({_short_args(f.get('args', ''))})",
                    f"DENIED · {f.get('reason', f.get('rule', ''))}"[:140], depth)
    if event == "tool_result":
        ok = f.get("ok") == "True"
        txt = f"{f.get('duration_ms', '?')} ms" + ("" if ok else f" · {f.get('error', 'failed')[:100]}")
        return Item("ok" if ok else "bad", "  ↳", "ok" if ok else "failed", txt, depth)
    if event == "validation":
        return Item("meta", "✓" if f.get("ok") == "True" else "✗", "validation",
                    f"verdict={f.get('verdict', '?')}" + (f" · {f['problems'][:100]}" if f.get("problems") else ""),
                    depth)
    if event == "run_end":
        return Item("meta", "■", f"{who} finished",
                    f"{f.get('tokens', '?')} tokens · {f.get('tool_calls', '?')} tool calls · "
                    f"{f.get('stopped_reason', '')}", depth)
    return None


def _short_args(raw: str, limit: int = 90) -> str:
    try:
        d = json.loads(raw)
        text = ", ".join(f"{k}={json.dumps(v, default=str)}" for k, v in d.items())
    except (ValueError, AttributeError):
        text = raw
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _monitor_item(d: dict[str, Any]) -> Item | None:
    ev = d.get("event")
    if ev == "monitor_started":
        return Item("meta", "◉", "monitor started",
                    f"every {d.get('interval_s')}s · level ≥ {d.get('min_level')} · "
                    f"{d.get('max_per_hour')}/h · cap {d.get('daily_token_cap'):,} tokens/day")
    if ev == "ingest":
        return Item("meta", "⇣", "ingest", f"{d.get('fetched')} events fetched, {d.get('new')} new")
    if ev == "alert_queued":
        who = str(d.get("principal", "")).split(":", 5)[-1]
        return Item("alert", "◆", f"ALERT  {d.get('rule')} · {d.get('level')}",
                    f"{who} · {d.get('matches')} events")
    if ev == "investigating":
        return Item("start", "▶", "INVESTIGATE", f"{d.get('rule')} · {d.get('level')} · "
                                                  f"attempt {d.get('attempt')}")
    if ev == "investigated":
        bad = str(d.get("verdict")) not in ("dismiss", "benign", "false_positive")
        item = Item("verdict_bad" if bad else "verdict_ok", "✔" if not bad else "⚠",
                    f"VERDICT  {d.get('verdict')} · {d.get('confidence')}",
                    f"{d.get('tokens'):,} tokens" if isinstance(d.get("tokens"), int) else "")
        if d.get("summary"):
            item.detail.append(str(d["summary"])[:400])
        item.detail += [f"• {x.get('detail', '')[:160]}" for x in (d.get("findings") or [])[:3]]
        return item
    if ev in ("investigation_error", "investigation_incomplete", "cycle_error", "ingest_failed"):
        return Item("bad", "✖", ev.replace("_", " "), str(d.get("error") or d.get("reason") or "")[:200])
    if ev in ("limit_reached", "paused", "requeued_stale", "monitor_stopped"):
        return Item("bad", "■", ev.replace("_", " "), json.dumps({k: v for k, v in d.items()
                                                                  if k not in ("ts", "event")})[:160])
    if ev == "cycle":
        det = d.get("detected") or {}
        return Item("meta", "·", "cycle", f"scanned {det.get('scanned', 0)} · "
                                          f"{det.get('alerts_new', 0)} new alert(s) · "
                                          f"{d.get('investigated', 0)} investigated")
    return None


def render(item: Item, ts: float, color: bool = True) -> str:
    stamp = time.strftime("%H:%M:%S", time.localtime(ts))
    pad = "  " * item.depth
    line = f"{stamp}  {pad}{item.icon} {item.head}"
    if item.text:
        line += f"   {item.text}"
    detail = "".join(f"\n{' ' * 10}{pad}  {d}" for d in item.detail)
    if not color:
        return line + detail
    esc = {"bold yellow": "1;33", "bold cyan": "1;36", "dim": "2", "blue": "34", "green": "32",
           "bold red": "1;31", "bold green": "1;32", "magenta": "35", "dim cyan": "2;36"}
    code = esc[_STYLE[item.kind]]
    return f"\x1b[2m{stamp}\x1b[0m  {pad}\x1b[{code}m{item.icon} {item.head}\x1b[0m" + \
           (f"   \x1b[2m{item.text}\x1b[0m" if item.text else "") + \
           "".join(f"\n{' ' * 10}{pad}  \x1b[2m{d}\x1b[0m" for d in item.detail)


def _since_ms(spec: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd])", spec.strip())
    if not m:
        raise SystemExit(f"--since must look like 30s, 10m, 2h or 1d (got {spec!r})")
    secs = int(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]
    return int((time.time() - secs) * 1000)


def stream(client: Any, group: str, start_ms: int, follow: bool,
           poll_s: float = 2.0) -> Iterator[dict[str, Any]]:
    """Yield CloudWatch log events in time order; with follow, keep polling for new ones."""
    seen: set[str] = set()
    while True:
        token = None
        newest = start_ms
        while True:
            kw: dict[str, Any] = {"logGroupName": group, "startTime": start_ms, "interleaved": True}
            if token:
                kw["nextToken"] = token
            resp = client.filter_log_events(**kw)
            for e in resp.get("events", []):
                if e["eventId"] in seen:
                    continue
                seen.add(e["eventId"])
                newest = max(newest, e["timestamp"])
                yield e
            token = resp.get("nextToken")
            if not token:
                break
        start_ms = max(start_ms, newest - 1000)
        if len(seen) > 20000:
            seen.clear()
        if not follow:
            return
        time.sleep(poll_s)


def run_watch(args: Any, client: Any = None, out: Any = None) -> int:
    out = out or sys.stdout
    color = not args.no_color and not os.environ.get("NO_COLOR") and getattr(out, "isatty", lambda: False)()
    if client is None:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            client = boto3.client("logs", region_name=args.region or os.environ.get("AWS_DEFAULT_REGION"))
        except BotoCoreError as exc:
            print(f"cannot create the AWS client: {exc}", file=sys.stderr)
            return 2
    else:
        ClientError = BotoCoreError = ()  # type: ignore[assignment]
    start = _since_ms(args.since)
    if not args.raw:
        print(f"watching {args.group} (since {args.since}"
              f"{'' if args.no_follow else '; ctrl-c to stop'})", file=sys.stderr)
    try:
        for e in stream(client, args.group, start, follow=not args.no_follow):
            msg = e["message"]
            if args.grep and args.grep not in msg:
                continue
            if args.raw:
                print(msg.rstrip(), file=out, flush=True)
                continue
            item = parse_line(msg)
            if item:
                print(render(item, e["timestamp"] / 1000, color), file=out, flush=True)
    except KeyboardInterrupt:
        return 0
    except (BotoCoreError, ClientError) as exc:
        print(f"could not read the log group {args.group}: {exc}", file=sys.stderr)
        return 1
    return 0
