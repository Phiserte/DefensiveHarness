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
    data: dict[str, Any] = field(default_factory=dict)   # raw monitor fields (for the summary)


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
                    f"{who} · {d.get('matches')} events", data=d)
    if ev == "investigating":
        return Item("start", "▶", "INVESTIGATE", f"{d.get('rule')} · {d.get('level')} · "
                                                  f"attempt {d.get('attempt')}")
    if ev == "investigated":
        bad = str(d.get("verdict")) not in ("dismiss", "benign", "false_positive")
        item = Item("verdict_bad" if bad else "verdict_ok", "✔" if not bad else "⚠",
                    f"VERDICT  {d.get('verdict')} · {d.get('confidence')}",
                    f"{d.get('tokens'):,} tokens" if isinstance(d.get("tokens"), int) else "",
                    data=d)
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


def _text(item: Item, ts: float):
    from rich.text import Text

    pad = "  " * item.depth
    t = Text()
    t.append(time.strftime("%H:%M:%S", time.localtime(ts)) + "  ", style="dim")
    t.append(pad)
    t.append(f"{item.icon} {item.head}", style=_STYLE[item.kind])
    if item.text:
        t.append("   " + item.text, style="dim")
    return t


def _renderables(item: Item, ts: float) -> list[Any]:
    from rich.panel import Panel
    from rich.text import Text

    out: list[Any] = [_text(item, ts)]
    if item.detail and item.kind.startswith("verdict"):
        body = Text("\n".join(item.detail))
        border = "green" if item.kind == "verdict_ok" else "red"
        out.append(Panel(body, title=item.head, title_align="left", border_style=border,
                         padding=(0, 1)))
    elif item.detail:
        out.extend(Text(" " * 10 + d, style="dim") for d in item.detail)
    if item.kind == "alert":
        out.insert(0, Text(""))
    return out


def render(item: Item, ts: float, color: bool = True) -> str:
    """The item as a string (plain, or with Rich styling) - used by tests and --no-follow pipes."""
    import io

    from rich.console import Console

    buf = io.StringIO()
    con = Console(file=buf, force_terminal=color, no_color=not color, width=110, highlight=False)
    for r in _renderables(item, ts):
        con.print(r)
    return buf.getvalue().rstrip("\n")


@dataclass
class Stats:
    alerts: int = 0
    investigations: int = 0
    tokens: int = 0
    tool_calls: int = 0
    denied: int = 0
    verdicts: dict[str, int] = field(default_factory=dict)

    def add(self, item: Item) -> None:
        if item.kind == "alert":
            self.alerts += 1
        elif item.head == "INVESTIGATE":
            self.investigations += 1
        elif item.kind == "tool":
            self.tool_calls += 1
        elif item.icon == "✖" and "DENIED" in item.text:
            self.denied += 1
        elif item.kind.startswith("verdict"):
            v = str(item.data.get("verdict", "?"))
            self.verdicts[v] = self.verdicts.get(v, 0) + 1
            self.tokens += int(item.data.get("tokens") or 0)


def _summary(stats: Stats, con: Any) -> None:
    from rich.table import Table

    t = Table(title="session summary", title_justify="left", show_header=False, box=None, pad_edge=False)
    t.add_column(style="dim")
    t.add_column(justify="right")
    t.add_row("alerts queued", str(stats.alerts))
    t.add_row("investigations", str(stats.investigations))
    t.add_row("tool calls", str(stats.tool_calls))
    t.add_row("denied by policy", str(stats.denied))
    t.add_row("tokens (verdicts)", f"{stats.tokens:,}")
    t.add_row("verdicts", ", ".join(f"{k}×{v}" for k, v in sorted(stats.verdicts.items())) or "-")
    con.print()
    con.print(t)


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
    from rich.console import Console
    from rich.panel import Panel

    con = Console(file=out, force_terminal=color, no_color=not color, highlight=False)
    stats = Stats()
    if not args.raw:
        con.print(Panel(f"[bold]{args.group}[/]  ·  since {args.since}  ·  "
                        + ("snapshot" if args.no_follow else "live (ctrl-c to stop)"),
                        title="soc watch", title_align="left", border_style="cyan", padding=(0, 1)))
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
                stats.add(item)
                for r in _renderables(item, e["timestamp"] / 1000):
                    con.print(r)
    except KeyboardInterrupt:
        pass
    except (BotoCoreError, ClientError) as exc:
        print(f"could not read the log group {args.group}: {exc}", file=sys.stderr)
        return 1
    if not args.raw:
        _summary(stats, con)
    return 0
