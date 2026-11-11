# Template Skill

A minimal reference skill for the security-harness loader.

## Purpose
Demonstrates the skill contract: a `manifest.yaml` declaring an entrypoint and a runner function that reads and returns an AgentState-shaped dict.

## Input
Standard AgentState mapping (`src/harness/state/schema.py`): `messages`, `iteration_count`, `last_result`, `waf_detected`, `status`.

## Output
Returns the same keys:
- `messages`: list with a writing/finalizing cycle mentioning the template skill.
- `iteration_count`: `iteration_count + 1`.
- `last_result`: summary string.
- `waf_detected`: unchanged from input.
- `status`: `done`.
