"""JSONL run log: one line per event in a run, append-only.

Events written:
- ``run_start``: agent, model profile, alert, visible tools, skills, budgets, system prompt
- ``llm_request``: step, the EXACT messages sent to the model (full context), and the
  tool definitions offered (full the first time, then only their hash if unchanged)
- ``llm_response``: duration_ms (whole call) and waited_s (retry sleeps), model that answered, provider response id, finish reason (normalized
  and raw), tokens, cost, reasoning text (if the model returns it), requested tool calls
  (parsed and raw arguments), reply text
- ``node`` / ``route``: every graph node entered (with step, budgets used so far) and
  every routing decision (from, to, why)
- ``tool_call`` / ``tool_denied`` / ``tool_result``: gate decision + reason,
  arguments, and (when ``detail`` is on) the full sanitized tool result
- ``approval_requested`` / ``approval_answered``
- ``validation``: whether the final answer parsed and which evidence ids were invalid
- ``budget_trip``, ``run_error``, ``run_end`` (the final AgentResult)

``detail=True`` logs full tool results and keeps text uncut (only a very high
safety cap). Logged content can contain attacker-controlled text, so the log is
local data, never prompt input.
``echo=True`` also prints a one-line summary of each event to stderr so a
run can be watched live.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_RUNS_DIR = Path(__file__).resolve().parents[3] / "data" / "runs"

_ECHO_KEYS = ("node", "from", "to", "why", "step", "message_count", "tool", "decision", "reason",
              "ok", "error", "model", "finish_reason", "tokens", "tool_calls", "verdict",
              "stopped_reason", "problems", "budget", "granted", "duration_ms", "waited_s",
              "subagent", "child_run_id", "task", "args", "rule")

# Limits for the JSONL file. Detailed runs keep everything (caps only guard against
# runaway sizes); summary runs keep the old, smaller limits.
_DETAIL_LIMITS = {"max_str": 1_000_000, "max_items": 10_000, "max_depth": 32}
_SUMMARY_LIMITS = {"max_str": 20_000, "max_items": 300, "max_depth": 8}


class RunLog:
    """Append-only JSONL file for one run."""

    def __init__(self, path: str | Path, run_id: str = "", *, detail: bool = False,
                 echo: bool = False) -> None:
        self.path = Path(path)
        self.run_id = run_id
        self.detail = detail
        self.echo = echo
        self.label = "run"          # echo prefix; sub-agent runs use "run <agent>"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    @classmethod
    def for_run(cls, run_id: str, runs_dir: str | Path | None = None, *,
                detail: bool = False, echo: bool = False) -> "RunLog":
        base = Path(runs_dir) if runs_dir else DEFAULT_RUNS_DIR
        return cls(base / f"{run_id}.jsonl", run_id=run_id, detail=detail, echo=echo)

    def write(self, event: str, **fields: Any) -> None:
        from harness.mcp_servers.common import sanitize

        record = {"ts": round(time.time(), 3), "run_id": self.run_id, "event": event}
        # Logs keep more text than tool results do (prompts, model replies).
        record.update(sanitize(fields, **(_DETAIL_LIMITS if self.detail else _SUMMARY_LIMITS)))
        line = json.dumps(record, default=str, ensure_ascii=False)
        with self._lock, self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        if self.echo:
            self._echo(event, record, self.label)

    @staticmethod
    def _echo(event: str, record: dict[str, Any], label: str = "run") -> None:
        parts = []
        for key in _ECHO_KEYS:
            if key in record and record[key] not in (None, "", [], {}):
                val = record[key]
                if key == "tool_calls" and isinstance(val, list):
                    val = ",".join(str(c.get("name", "?")) if isinstance(c, dict) else str(c)
                                   for c in val)
                text = json.dumps(val, default=str) if isinstance(val, (dict, list)) else str(val)
                parts.append(f"{key}={text[:160]}")
        print(f"[{label}] {event:<18} " + " ".join(parts), file=sys.stderr, flush=True)


class NullRunLog(RunLog):
    """Discards everything (for callers that don't want a file)."""

    def __init__(self) -> None:  # no file
        self.path = Path("/dev/null")
        self.run_id = ""
        self.detail = False
        self.echo = False
        self.label = "run"

    def write(self, event: str, **fields: Any) -> None:
        return None
