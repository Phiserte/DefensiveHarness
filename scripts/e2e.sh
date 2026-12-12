#!/usr/bin/env bash
# End-to-end test: tokens -> model check -> ingest -> tool servers -> one agent run.
#
#   scripts/e2e.sh                 # full run (needs OpenRouter key + model id)
#   SKIP_LLM=1 scripts/e2e.sh      # everything except the LLM steps
#   ALERT=path.json scripts/e2e.sh # use your own alert instead of the auto-picked one
#   HOURS=72 AGENT=soc-investigator scripts/e2e.sh
#   MAX_EVENTS=2000 scripts/e2e.sh # ingest more events per region (default 500, max 2000):
#                                  # CloudTrail's own noise is ~470/day, so 500 can miss baselines
set -euo pipefail

HARNESS="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$HARNESS/.." && pwd)"
SECRETS="$ROOT/.secrets"
PY="$HARNESS/.venv/bin/python"
CLI="$HARNESS/cli/run.py"
AGENT="${AGENT:-soc-investigator}"
HOURS="${HOURS:-72}"
MAX_EVENTS="${MAX_EVENTS:-500}"
SKIP_LLM="${SKIP_LLM:-0}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$HARNESS/data/e2e/$STAMP"
mkdir -p "$OUT"
cd "$HARNESS"

step() { printf '\n=== [%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die()  { printf '\nE2E FAILED: %s\n(artifacts in %s)\n' "$*" "$OUT" >&2; exit 1; }

# ---------- 0. preflight ----------
step "preflight"
if [[ "$SKIP_LLM" != 1 ]]; then
  [[ -f "$SECRETS/openrouter/env.sh" ]] || die "missing $SECRETS/openrouter/env.sh (export OPENROUTER_API_KEY=...)"
  # shellcheck disable=SC1091
  source "$SECRETS/openrouter/env.sh"
  [[ -n "${OPENROUTER_API_KEY:-}" ]] || die "OPENROUTER_API_KEY empty after sourcing env.sh"
  [[ "$OPENROUTER_API_KEY" != PASTE_* ]] || die "paste your key into $SECRETS/openrouter/env.sh first"
  grep -q 'REPLACE_WITH_MODEL_ID' config/models.yaml && die "set a real model id in config/models.yaml"
fi
# shellcheck disable=SC1091
source "$SECRETS/aws/env.sh" >/dev/null
export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-ap-south-1}"
if [[ -z "${SOC_HARNESS_ROLE_ARN:-}" ]]; then
  # Derive the lab's read-only role from the current credentials (no account id in the repo).
  ACCOUNT_ID="$("$PY" -c 'import boto3; print(boto3.client("sts").get_caller_identity()["Account"])')" \
    || die "cannot read AWS account id (check $SECRETS/aws/env.sh) or set SOC_HARNESS_ROLE_ARN"
  SOC_HARNESS_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/soc-lab-harness-readonly"
fi
export SOC_HARNESS_ROLE_ARN
echo "agent=$AGENT hours=$HOURS max_events=$MAX_EVENTS skip_llm=$SKIP_LLM out=$OUT"

# ---------- 1. MCP tokens ----------
step "mcp tokens"
[[ -f "$SECRETS/mcp/env.sh" ]] || "$PY" "$CLI" mcp-tokens
# shellcheck disable=SC1091
source "$SECRETS/mcp/env.sh"

# ---------- 2. model check ----------
if [[ "$SKIP_LLM" != 1 ]]; then
  step "model check"
  "$PY" "$CLI" model-check 2>&1 | tee "$OUT/model-check.log" || die "model-check failed"
fi

# ---------- 3. ingest ----------
step "ingest (last ${HOURS}h, up to ${MAX_EVENTS} events per region)"
"$PY" "$CLI" ingest --hours "$HOURS" --max-events "$MAX_EVENTS" 2>&1 | tee "$OUT/ingest.log" || die "ingest failed"

# ---------- 4. tool servers ----------
step "start tool servers"
"$PY" "$CLI" serve-tools --log-level info >"$OUT/serve-tools.log" 2>&1 &
SERVERS_PID=$!
trap 'kill $SERVERS_PID 2>/dev/null || true; wait $SERVERS_PID 2>/dev/null || true' EXIT
for port in 8701 8702 8703 8704; do
  for _ in $(seq 1 30); do
    kill -0 $SERVERS_PID 2>/dev/null || die "serve-tools exited (see serve-tools.log)"
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
    sleep 1
  done
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || die "port $port never opened"
  echo "port $port up"
done

# ---------- 5. tool catalog + one direct call (no LLM) ----------
step "tool catalog"
"$PY" "$CLI" tools 2>&1 | tee "$OUT/tools.log" || die "tools listing failed"
"$PY" "$CLI" agents 2>&1 | tee "$OUT/agents.log" || die "agents listing failed"
step "direct tool call: event_stats"
"$PY" "$CLI" call-tool event_stats --allow event_stats --args '{}' 2>&1 | tee "$OUT/call-event_stats.log" \
  || die "call-tool event_stats failed"

# ---------- 6. alert ----------
step "alert"
if [[ -n "${ALERT:-}" ]]; then
  cp "$ALERT" "$OUT/alert.json"
else
  # Pick the most interesting event in the store: denied calls / sensitive APIs first.
  "$PY" - "$OUT/alert.json" <<'PYEOF' || die "could not build an alert (is the store empty?)"
import json, sqlite3, sys, yaml
cfg = yaml.safe_load(open("config/mcp_servers.yaml"))
db = sqlite3.connect(cfg["store_path"])
row = db.execute("""
  SELECT event_id, event_time, event_name, event_source, principal, aws_region, error_code, source_ip
  FROM events
  ORDER BY (error_code IS NOT NULL) DESC,
           (event_name IN ('GetParameter','GetParameters','GetSecretValue','AssumeRole',
                           'CreateAccessKey','PutUserPolicy','AttachUserPolicy','CreateUser')) DESC,
           event_time DESC
  LIMIT 1""").fetchone()
if not row:
    sys.exit("store has no events")
k = ["event_id","event_time","event_name","event_source","principal","aws_region","error_code","source_ip"]
alert = {"alert_id": "e2e-auto", "source": "e2e.sh auto-pick", **dict(zip(k, row)),
         "reason": "denied or sensitive API call selected for end-to-end test"}
json.dump(alert, open(sys.argv[1], "w"), indent=2)
PYEOF
fi
cat "$OUT/alert.json"

# ---------- 7. agent run ----------
if [[ "$SKIP_LLM" == 1 ]]; then
  step "SKIP_LLM=1: stopping before run-agent"
else
  step "run-agent $AGENT"
  "$PY" "$CLI" run-agent "$AGENT" --alert "$OUT/alert.json" --output "$OUT/result.json" \
    2> >(tee "$OUT/run-agent.stderr.log" >&2) | tee "$OUT/run-agent.stdout.log" || RUN_FAILED=1
  # Keep the full run log next to the other artifacts, plus a readable version.
  RUNLOG="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("runlog",""))' \
            "$OUT/result.json" 2>/dev/null || true)"
  if [[ -z "$RUNLOG" || ! -f "$RUNLOG" ]]; then
    RUNLOG="$(ls -t "$HARNESS"/data/runs/*.jsonl 2>/dev/null | head -1 || true)"
  fi
  if [[ -n "$RUNLOG" && -f "$RUNLOG" ]]; then
    cp "$RUNLOG" "$OUT/run.jsonl"
    "$PY" "$CLI" show-run "$OUT/run.jsonl" --out "$OUT/run.txt" || true
    echo "readable run: $OUT/run.txt"
  fi
  # Sub-agent runs (e.g. a supervisor's triage + investigator) have their own logs.
  "$PY" - "$OUT/result.json" "$HARNESS/data/runs" <<'PYEOF' 2>/dev/null | while read -r sub_id sub_agent; do
import json, sys
from pathlib import Path
runs = Path(sys.argv[2])
for rid in json.load(open(sys.argv[1])).get("subagent_runs") or []:
    log = runs / f"{rid}.jsonl"
    if log.is_file():
        agent = json.loads(log.open().readline()).get("agent", "agent")
        print(rid, agent)
PYEOF
    cp "$HARNESS/data/runs/$sub_id.jsonl" "$OUT/run-$sub_agent-$sub_id.jsonl"
    "$PY" "$CLI" show-run "$OUT/run-$sub_agent-$sub_id.jsonl" \
      --out "$OUT/run-$sub_agent-$sub_id.txt" || true
    echo "readable sub-agent run: $OUT/run-$sub_agent-$sub_id.txt"
  done
  if [[ -f "$OUT/result.json" ]]; then
    CASE_ID="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("case_id") or "")' \
               "$OUT/result.json" 2>/dev/null || true)"
    if [[ -n "$CASE_ID" ]]; then
      "$PY" "$CLI" case "$CASE_ID" > "$OUT/case.txt" 2>&1 || true
      echo "case blackboard: $OUT/case.txt"
    fi
  fi
  [[ "${RUN_FAILED:-0}" == 1 ]] && die "run-agent failed (see run.txt / run-agent.stderr.log)"
fi

step "E2E OK"
echo "artifacts: $OUT"
ls -1 "$OUT"
