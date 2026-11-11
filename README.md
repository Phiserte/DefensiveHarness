# Security Harness

A defensive security assessment harness built on LangGraph. It runs read-only
posture audits and control-validation checks (security headers, TLS, account
lockout, detection coverage) against in-scope targets, behind a fail-closed
scope fence and a human approval gate.

## Layout
- `src/harness/graph/` — generic plan/execute/evaluate agent graph
- `src/harness/policy/` — scope fence, approval gate, manifest policy
- `src/harness/skills/` — pluggable checks (see `_template/` for the contract)
- `src/harness/agents/` — LLM advisor (recommends the next read-only check)
- `src/harness/mcp/` — MCP registry loader for defensive data sources
- `config/lab_targets.toml` — exact-match allowlist (empty = everything refused)

## Run
```
python cli/run.py skills                      # list available checks
python cli/run.py check --target <host> --tool header_audit --config '{...}'
```
