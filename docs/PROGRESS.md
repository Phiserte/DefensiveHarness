# Progress — Agent Harness

Last updated: **2026-12-05**. Full design: [`HARNESS_PLAN.md`](HARNESS_PLAN.md).

## At a glance

| Area | State |
|---|---|
| Harness phases 1–4 | **Built**; first real e2e run OK 2026-12-05 (verdict dismiss, correct) |
| Harness phase 5 | **Built** 2026-12-05 (blackboard), 27 tests; not yet run with a real model |
| Harness phases 6–9 | Not started |
| Git | Nothing committed since `aa79331` (Phase 0) |
| AWS cloud lab | Live; test-incident staging half done; **temp access key still active** |
| **Next step** | Re-run `scripts/e2e.sh` to see the board used live; then phase 6 (triage + supervisor) |

## What the harness is

A harness that hosts many agents (not one hardcoded agent):

- **Agents are YAML** (`agents/*.yaml`): prompt, model profile, allowed tools, skills, budgets.
- **Each agent is a ReAct loop** (native tool calling) run by one generic LangGraph graph.
  The LLM decides which tools to call, in what order, and when to stop. LangGraph only
  enforces the rules: policy gate, budgets, human approval, checked output, checkpoints.
- **Tools are MCP servers over HTTP** (bearer token, loopback only). New tools, tool
  skills or ML models plug in by config, with no code change.
- **Skills**: knowledge playbooks (read with `load_skill`) and tool skills (code, served over MCP).
- **Multi-agent later**: supervisor calling agents as tools + a shared case blackboard (phases 5–6).

## Built so far

### Phase 1 — Model provider (2026-12-03)
- `src/harness/models/` (`provider.py`, `openrouter.py`, `config.py`), `config/models.yaml`
- OpenRouter `:free` models, retries/backoff on 429, fallbacks, CLI `model-check`
- ⚠ Model id in `models.yaml` is still a placeholder; no OpenRouter key yet

### Phase 2 — MCP tool servers + ingest (2026-12-03)
- `src/harness/ingest/`: SQLite event store, CloudTrail ingest via the read-only role, IAM snapshot
- `src/harness/analysis/baseline.py`
- `src/harness/mcp_servers/`: telemetry `:8701`, identity `:8702`, analytics `:8703`, skills `:8704`
- `config/mcp_servers.yaml`; CLI `ingest`, `serve-tools`, `mcp-tokens`

### Skills (2026-12-03)
- Knowledge (`skills/knowledge/`): `triage-rubric`, `investigate-role-chain`,
  `investigate-secret-access`, `investigate-privilege-escalation`,
  `cloudtrail-field-guide` (+ `references/sensitive-apis.md`), `incident-report-format`
- Tool (`skills/tools/`): `trust_policy_audit`
- Templates for both kinds; CLI `skills`

### Phase 3 — ToolBus + policy gate (2026-12-04)
- `src/harness/toolbus/`: `bus.py` (merged catalog, `call()`), `mcp_http.py` (HTTP client),
  `envelope.py` (`ToolInfo`, standard result), `builtins.py` (`load_skill`)
- `src/harness/policy/gate.py`: allowlist → argument schema → scope fence → budgets →
  approval for outward tools; fail closed
- `src/harness/tracing/runlog.py`: JSONL run log
- CLI `tools`, `call-tool`
- Defaults: tools with no safety metadata = outward (need approval); duplicate tool
  names fail at load; denied attempts count toward the tool-call budget

### Phase 4 — Agent runtime (2026-12-04)
- `src/harness/runtime/`: `definitions.py`, `registry.py`, `graph.py`, `result.py`,
  `budgets.py`, `prompt.py`, `runner.py`
- `agents/soc-investigator.yaml` (9 tools, 6 skills, 15 steps / 12 tool calls / 40k tokens / 180 s)
- Loop: agent → tools (gate; `interrupt()` for approval) → agent … → validate
  (JSON verdict + evidence ids checked against the store, 2 retries) → end;
  finalize on budget trip (one last answer, tools off)
- Checkpoints: `data/checkpoints.db`
- Detailed log per run: `data/runs/<run_id>.jsonl` (prompts, model replies, tool args
  and full results, gate decisions, tokens, timing) + live echo to the terminal
- CLI `agents`, `run-agent`

### Fixes after the first e2e run (2026-12-05)
- `query_events` entity search also matches the role an AssumeRole* call targeted
  (new `target_role` column, auto-migrated; compact events show `targetRole`).
  Baselines/stats are unchanged (they count only what the entity itself did).
- Token budget looks ahead: another turn is allowed only if that turn plus a forced
  final answer fit; the model sees tokens left each turn.

### Phase 5 — Blackboard (2026-12-05)
- `src/harness/blackboard/`: `store.py` (SQLite `data/blackboard.db`), `digest.py`, `tools.py`
- One case per alert; entries `fact|finding|hypothesis|question|actor|decision|note`,
  each with author, run id, evidence ids, confidence, provenance
- Append-only (SQLite triggers refuse UPDATE/DELETE); corrections via `supersedes`
- Evidence ids must exist in the event store; can't check → refused (fail closed)
- Tools `bb_write` (batch ≤10), `bb_read`, `bb_query`, `bb_resolve`: built-ins, through
  the gate; agent YAML `blackboard: {read, write: [kinds]}` controls access
- Runs get a `case_id`; the board digest is shown with the alert inside `<blackboard>`;
  the accepted verdict is recorded as a `decision` entry
- CLI `run-agent --case <id>` (continue a case), `case [list|latest|<id>]`

### End-to-end runs and fixes (2026-12-06)
- Full multi-agent e2e works against the lab incident (supervisor → triage →
  investigator) on Gemini 3.5 Flash Lite (free tier).
- Challenges and fixes are written up in [`PROJECT.md`](../PROJECT.md): alert-anchored
  baselines, open-question exit check, `answer_questions` right, `blocking`
  questions, per-entry blackboard writes, Gemini provider support.

## Not done yet

- Phase 7 evals · 8 injection defence · 9 retire old code
- Citeable ids for IAM evidence; deeper investigations (see PROJECT.md open issues)
- Known failing test (old code, fixed in phase 9):
  `tests/test_supervisor.py::TestBudgets::test_cost_budget_forces_rules_routing`

## AWS cloud lab (`cloud-lab/`)

- Live since 2026-12-03 (27 resources, us-east-1). Budget skipped on purpose.
- Trail logging verified; harness read-only role verified (read OK, writes denied).
- Incident staging:
  1. ✅ temp access key for `soc-lab-baseline`
  2. ✅ baseline activity (2026-12-03 15:12 and 15:15 UTC)
  3. ⏳ staged incident: RoleA → RoleB → read `/soc-lab/lab-secret`, EC2 calls in eu-west-1,
     denied CreateAccessKey / PutUserPolicy
  4. ⏳ **delete the temp `soc-lab-baseline` key and `soc-baseline` profile**
- Teardown when finished: `terraform destroy` in `cloud-lab/`

## Next steps (agreed order)

1. Quick import check of the phase 3–4 code
2. OpenRouter key in `.secrets/openrouter/env.sh` + real `:free` tool-calling model id in `config/models.yaml`
3. Stage the lab incident (lab phase 3), then delete the temp key (lab phase 4)
4. `mcp-tokens` → `source .secrets/mcp/env.sh` → `ingest` → `serve-tools`
5. `tools`, `call-tool`, then
   `run-agent soc-investigator --alert '{"rule":"ssm-secret-read","entity":"soc-lab-RoleB"}'`
6. Read the run log, fix issues
7. Then: more agents (triage, supervisor) and evals

## Legacy code to retire (phase 9)

`soc/supervisor.py`, `soc/triage.py`, `soc/investigator.py`, `soc/live.py`, `soc/llm.py`,
`mcp/telemetry_server.py`, `mcp/aws_telemetry.py`, `agents/llm_advisor.py`,
`tools/registry.yaml`, `mcp/registry.py`, `graph/builder.py`, `skills/loader.py`.
`soc/rolechain.py` stays (used by the analytics server).
