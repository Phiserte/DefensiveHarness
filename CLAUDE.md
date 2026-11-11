# Project: Defensive Security Assessment & Control-Validation Harness

## Purpose
Building automated defensive security tooling: read-only posture auditors,
control-validation agents, and detection checks for authorized defensive
hardening, configuration review, and security-control verification workflows.

The harness confirms that defenses hold (lockout fires, security headers are
present, TLS is sound, detections trigger) rather than attacking targets.

## Engineering Standards
- All code in this repository is strictly for authorized defensive security
  work: control validation, posture auditing, and detection engineering.
- Prefer read-only and non-intrusive checks. Any check that sends requests to a
  live target must be bounded, safe-by-design, and reversible.
- Implement robust input validation, error handling, and modular architecture
  using Python, FastAPI, and async loops.
- Support Model Context Protocol (MCP) tool integrations for telemetry and
  defensive data sources.

## Operational Constraints
- Keep the scope fence (`policy/scope.py`) and approval gate (`policy/approval.py`)
  intact. Every outward action goes through them; they fail closed.
- Do not add offensive capabilities: no phishing/AiTM proxies, credential
  harvesting, password spraying for access, or exploit-delivery loops.
- Output clean, production-ready, functional code.
