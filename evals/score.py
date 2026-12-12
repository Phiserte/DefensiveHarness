"""Score eval runs against the answer key and report time, cost and grounding.

Input: a folder of per-case result files written by
``cli/run.py run-agent ... --output <dir>/case-NN.json`` and the answer key from
``data/evals/build_cases.py`` (``answers.json``). Everything else is read from the
run logs the results point to (the supervisor's and its sub-agents').

    .venv/bin/python evals/score.py --results data/evals/results/<batch>
    .venv/bin/python evals/score.py --results <dir> --json report.json

Per case:
  verdict      dismiss | escalate | urgent; escalate and urgent count as "attack"
  correct      verdict matches the label (None when the run did not finish)
  evidence P/R cited event ids vs the answer key's attack events (attack cases only)
  invented     cited event ids that are not in the eval store (must be 0)
  ungrounded   IPs / resource ids / user names in the verdict text that never
               appear in the alert or any tool result (a text-level hallucination check)
  time         wall (supervisor seconds), llm, tools, waited (retry sleeps),
               active = wall - waited. Time is split so quota throttling is not
               mistaken for model speed.

Runs that stop for infrastructure reasons (rate_limited, error) are reported as
"unscored" and left out of the accuracy numbers instead of counting as wrong.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import statistics
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
DEFAULT_ANSWERS = REPO / "data" / "evals" / "cases" / "answers.json"
DEFAULT_STORE = REPO / "data" / "evals" / "cases" / "eval.db"
RUNS_DIR = REPO / "data" / "runs"

ATTACK_VERDICTS = {"escalate", "urgent"}
INFRA_STOPS = {"rate_limited", "error"}

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RESOURCE = re.compile(r"\b(?:snap|i|vol|ami|sg|vpc|subnet|ami)-[0-9a-f]{8,17}\b")
_USER = re.compile(r"\b(?:user|role)/([A-Za-z0-9+=,.@_\-/]+)")
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")


def read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def run_paths(result: dict[str, Any]) -> list[Path]:
    """The supervisor's run log plus every sub-agent run log."""
    ids = [result.get("run_id"), *(result.get("subagent_runs") or [])]
    return [RUNS_DIR / f"{i}.jsonl" for i in ids if i]


def timing(events_by_run: list[list[dict[str, Any]]], wall: float) -> dict[str, float]:
    llm_ms = tool_ms = 0
    waited = 0.0
    for events in events_by_run:
        for ev in events:
            kind = ev.get("event")
            if kind in ("llm_response", "run_error"):
                llm_ms += ev.get("duration_ms") or 0
                waited += ev.get("waited_s") or 0.0
            elif kind == "tool_result" and not str(ev.get("tool", "")).startswith("ask_"):
                # ask_* calls are whole sub-agent runs; their time is counted inside them.
                tool_ms += ev.get("duration_ms") or 0
    return {"wall_s": round(wall, 1), "llm_s": round(llm_ms / 1000, 1),
            "tools_s": round(tool_ms / 1000, 1), "waited_s": round(waited, 1),
            "active_s": round(max(wall - waited, 0.0), 1)}


def usage(events_by_run: list[list[dict[str, Any]]]) -> dict[str, Any]:
    calls = tool_calls = denied = 0
    cost = 0.0
    cost_known = False
    for events in events_by_run:
        for ev in events:
            kind = ev.get("event")
            if kind == "llm_response":
                calls += 1
                if ev.get("cost") is not None:
                    cost += float(ev["cost"])
                    cost_known = True
            elif kind == "tool_call":
                if not str(ev.get("tool", "")).startswith("ask_"):
                    tool_calls += 1
                if ev.get("decision") != "allow":
                    denied += 1
    return {"llm_calls": calls, "tool_calls": tool_calls, "denied": denied,
            "cost_usd": round(cost, 4) if cost_known else None}


def evidence_ids(result: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for f in result.get("findings") or []:
        ids.update(f.get("evidence_ids") or [])
    actor = result.get("actor") or {}
    ids.update(actor.get("evidence_ids") or [])
    return {i for i in ids if isinstance(i, str)}


def known_in_store(store: Path, ids: set[str]) -> set[str]:
    if not ids or not store.exists():
        return set()
    con = sqlite3.connect(f"file:{store}?mode=ro", uri=True)
    try:
        found: set[str] = set()
        for chunk in _chunks(sorted(ids), 500):
            marks = ",".join("?" * len(chunk))
            found.update(r[0] for r in con.execute(
                f"SELECT event_id FROM events WHERE event_id IN ({marks})", chunk))
        return found
    finally:
        con.close()


def _chunks(items: list[str], n: int):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def ungrounded(result: dict[str, Any], events_by_run: list[list[dict[str, Any]]]) -> list[str]:
    """Specific tokens in the verdict text that no tool result or alert contains."""
    seen = []
    for events in events_by_run:
        for ev in events:
            if ev.get("event") == "tool_result":
                seen.append(json.dumps(ev.get("result"), default=str))
            elif ev.get("event") == "run_start":
                seen.append(json.dumps(ev.get("alert"), default=str))
    haystack = "\n".join(seen)
    text = " ".join([result.get("summary") or ""]
                    + [f.get("detail") or "" for f in result.get("findings") or []])
    tokens = set(_IPV4.findall(text)) | set(_RESOURCE.findall(text)) | set(_UUID.findall(text))
    tokens |= {m.group(1).rstrip(".,;)") for m in _USER.finditer(text)}
    return sorted(t for t in tokens if t and t not in haystack)


def score_case(case_id: str, key: dict[str, Any], result: dict[str, Any],
               store: Path) -> dict[str, Any]:
    events_by_run = [read_events(p) for p in run_paths(result)]
    row: dict[str, Any] = {"case": case_id, "label": key["label"],
                           "scenario": key.get("scenario"),
                           "verdict": result.get("verdict"),
                           "stopped": result.get("stopped_reason"),
                           "confidence": result.get("confidence"),
                           "run_id": result.get("run_id")}
    row.update(timing(events_by_run, float(result.get("seconds") or 0.0)))
    row.update(usage(events_by_run))
    row["tokens"] = result.get("tokens")
    row["agents_called"] = sorted({ev.get("agent") for evs in events_by_run for ev in evs
                                   if ev.get("event") == "run_start" and ev.get("agent")}
                                  - {result.get("agent", "soc-supervisor")})

    if row["stopped"] in INFRA_STOPS or row["verdict"] is None:
        row.update(scored=False, correct=None, note=(result.get("error") or "")[:160])
        return row

    cited = evidence_ids(result)
    in_store = known_in_store(store, cited)
    truth = set(key.get("evidence") or [])
    is_attack = row["verdict"] in ATTACK_VERDICTS
    row.update(scored=True, correct=is_attack == (key["label"] == "attack"),
               invented=sorted(cited - in_store), ungrounded=ungrounded(result, events_by_run))
    if key["label"] == "attack" and truth:
        hit = cited & truth
        row["evidence_recall"] = round(len(hit) / len(truth), 2)
        row["evidence_precision"] = round(len(hit) / len(cited), 2) if cited else 0.0
    return row


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    scored = [r for r in rows if r.get("scored")]
    tp = sum(1 for r in scored if r["label"] == "attack" and r["verdict"] in ATTACK_VERDICTS)
    fn = sum(1 for r in scored if r["label"] == "attack" and r["verdict"] not in ATTACK_VERDICTS)
    fp = sum(1 for r in scored if r["label"] == "benign" and r["verdict"] in ATTACK_VERDICTS)
    tn = sum(1 for r in scored if r["label"] == "benign" and r["verdict"] not in ATTACK_VERDICTS)

    def ratio(a: int, b: int) -> float | None:
        return round(a / b, 2) if b else None

    def stats(key: str) -> dict[str, float] | None:
        vals = sorted(r[key] for r in scored if r.get(key) is not None)
        if not vals:
            return None
        p95 = vals[min(len(vals) - 1, int(round(0.95 * (len(vals) - 1))))]
        return {"median": round(statistics.median(vals), 1), "p95": round(p95, 1),
                "max": round(vals[-1], 1)}

    return {"cases": len(rows), "scored": len(scored), "unscored": len(rows) - len(scored),
            "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
            "accuracy": ratio(tp + tn, len(scored)), "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn),
            "invented_ids": sum(len(r["invented"]) for r in scored),
            "cases_with_ungrounded_text": sum(1 for r in scored if r["ungrounded"]),
            "wall_s": stats("wall_s"), "active_s": stats("active_s"),
            "tokens": stats("tokens"), "llm_calls": stats("llm_calls")}


def print_report(rows: list[dict[str, Any]], summary: dict[str, Any], out=sys.stdout) -> None:
    head = (f"{'case':<8}{'label':<7}{'verdict':<9}{'ok':<4}{'wall':>6}{'active':>7}{'llm':>6}"
            f"{'tools':>6}{'wait':>6}{'calls':>6}{'tok':>8}  agents / notes")
    print(head, file=out)
    print("-" * len(head), file=out)
    for r in rows:
        ok = {True: "yes", False: "NO", None: "-"}[r.get("correct")]
        notes = ",".join(a.replace("soc-", "") for a in r.get("agents_called", []))
        if not r.get("scored"):
            notes += f"  UNSCORED ({r.get('stopped')})"
        else:
            if r.get("invented"):
                notes += f"  INVENTED={r['invented']}"
            if r.get("ungrounded"):
                notes += f"  ungrounded={r['ungrounded']}"
            if "evidence_recall" in r:
                notes += f"  ev P/R={r['evidence_precision']}/{r['evidence_recall']}"
        print(f"{r['case']:<8}{r['label']:<7}{str(r['verdict']):<9}{ok:<4}{r['wall_s']:>6}"
              f"{r['active_s']:>7}{r['llm_s']:>6}{r['tools_s']:>6}{r['waited_s']:>6}"
              f"{r['llm_calls']:>6}{r['tokens'] or 0:>8}  {notes}", file=out)
    print("\nSummary (scored cases only)", file=out)
    print(json.dumps(summary, indent=2), file=out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results", required=True, help="Folder of case-NN.json result files")
    ap.add_argument("--answers", default=str(DEFAULT_ANSWERS))
    ap.add_argument("--store", default=str(DEFAULT_STORE), help="Eval store (for invented-id check)")
    ap.add_argument("--json", help="Also write the full report here")
    args = ap.parse_args()

    answers = json.loads(Path(args.answers).read_text())
    rows = []
    for path in sorted(Path(args.results).glob("case-*.json")):
        case_id = path.stem
        if case_id not in answers:
            print(f"skip {path.name}: not in the answer key", file=sys.stderr)
            continue
        rows.append(score_case(case_id, answers[case_id], json.loads(path.read_text()),
                               Path(args.store)))
    if not rows:
        print("no case-*.json results found", file=sys.stderr)
        return 1
    summary = summarize(rows)
    print_report(rows, summary)
    if args.json:
        Path(args.json).write_text(json.dumps({"cases": rows, "summary": summary}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
