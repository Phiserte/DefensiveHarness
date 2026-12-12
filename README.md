# DefensiveHarness

A defensive, read-only harness in which LLM agents triage and investigate AWS
CloudTrail alerts like a SOC team: a supervisor delegates to triage and
investigator agents, they share an append-only, evidence-checked case
blackboard, and every tool call passes a fail-closed policy gate (allowlist,
schema, scope fence, budgets, human approval for anything outward).

**Read [`PROJECT.md`](PROJECT.md)** for the architecture, the challenges met
in end-to-end testing and how each was solved, and the open issues.

## Layout
| Path | What |
|---|---|
| `agents/*.yaml` | Agent definitions: prompt, model profile, tools, skills, blackboard rights, exit checks, budgets |
| `src/harness/runtime/` | Generic LangGraph agent loop, runner, budgets, agents-as-tools |
| `src/harness/policy/` | Policy gate, scope fence (`scope.py`), approval gate (`approval.py`) |
| `src/harness/toolbus/` | Merged tool catalog; the one way agents call tools |
| `src/harness/mcp_servers/` | Read-only MCP tool servers: telemetry, identity, analytics, skills |
| `src/harness/blackboard/` | Case blackboard (append-only SQLite, evidence-checked) |
| `src/harness/analysis/` | Rules: behaviour baselines, role-chain tracing |
| `src/harness/ingest/` | CloudTrail + IAM snapshot → `data/telemetry.db` (via a read-only role) |
| `src/harness/models/` | OpenAI-compatible model provider (OpenRouter or Gemini) |
| `skills/` | Knowledge skills (playbooks) and tool skills |
| `config/` | `models.yaml`, `mcp_servers.yaml`, `lab_targets.toml` (scope fence allowlist) |

## Run
```bash
pip install -e '.[dev]'
pytest -q

# Full end-to-end test against the AWS lab (needs keys in ../.secrets/):
MAX_EVENTS=2000 ALERT=../cloud-lab/incident_alert.json AGENT=soc-supervisor scripts/e2e.sh

# Or step by step:
python cli/run.py mcp-tokens && source ../.secrets/mcp/env.sh
python cli/run.py ingest --hours 72
python cli/run.py serve-tools &
python cli/run.py run-agent soc-supervisor --alert alert.json
python cli/run.py case latest
```

All code here is for authorized defensive work only: posture auditing,
control validation and detection engineering. See `CLAUDE.md`.
