"""Budget checks for one agent run: steps, tool calls, tokens, seconds.

Counters live in the graph state (so they survive checkpoints/resume); the
limits come from the agent definition. ``exceeded`` returns which limit
tripped, or None.

Tokens are checked ahead, not just after the fact: every model call re-sends
the whole conversation, so one call can cost thousands of tokens. Before
another normal turn we require room for that turn AND the forced final answer
that would follow it, so the run lands near the limit instead of a whole call
past it. The estimate is approximate (chars/4 for unseen text).
"""

from __future__ import annotations

import json
import time
from typing import Any

from harness.runtime.definitions import BudgetSpec


def exceeded(state: dict[str, Any], b: BudgetSpec) -> str | None:
    if state.get("steps", 0) >= b.max_steps:
        return f"max_steps ({b.max_steps})"
    if state.get("tool_calls", 0) >= b.max_tool_calls and b.max_tool_calls > 0:
        return f"max_tool_calls ({b.max_tool_calls})"
    used = state.get("tokens", 0)
    if used >= b.max_tokens:
        return f"max_tokens ({b.max_tokens})"
    need = reserve_tokens(state)
    if need and used + need > b.max_tokens:
        return (f"max_tokens ({b.max_tokens}): {b.max_tokens - used} left, next turn plus "
                f"final answer need ~{need}")
    if elapsed(state) >= b.max_seconds:
        return f"max_seconds ({b.max_seconds:.0f})"
    return None


COMPLETION_ALLOWANCE = 1000   # tokens reserved for the model's reply (a final JSON answer ~1k)
# Room kept = next turn + a forced final answer. The forced answer is about the
# size of a turn but usually a bit smaller (first live run: estimated 6.7k for
# a turn, the forced answer cost 4.2k), so 1.7 turns rather than 2.
RESERVE_FACTOR = 1.7


def reserve_tokens(state: dict[str, Any]) -> int:
    """Tokens a run must keep for its next turn plus a forced final answer."""
    return int(RESERVE_FACTOR * estimate_next_call(state))


def estimate_next_call(state: dict[str, Any]) -> int:
    """Rough token cost of the next model call: the last prompt, plus the last
    reply and any messages added since (tool results), plus room for a reply.
    0 before the first call."""
    prompt = state.get("last_prompt_tokens", 0)
    if not prompt:
        return 0
    completion = state.get("last_completion_tokens", 0)
    messages = state.get("messages") or []
    new_chars = 0
    for m in reversed(messages):          # everything after the last assistant message
        if m.get("role") == "assistant":
            break
        new_chars += len(json.dumps(m, default=str))
    return prompt + completion + new_chars // 4 + max(completion, COMPLETION_ALLOWANCE)


def elapsed(state: dict[str, Any]) -> float:
    started = state.get("started_at")
    return max(0.0, time.time() - float(started)) if started else 0.0


def remaining_text(state: dict[str, Any], b: BudgetSpec) -> str:
    """Short budget status the model sees each turn, so it can plan."""
    return (f"Budget left: {max(0, b.max_steps - state.get('steps', 0))} turns, "
            f"{max(0, b.max_tool_calls - state.get('tool_calls', 0))} tool calls, "
            f"{max(0, int(b.max_seconds - elapsed(state)))}s, "
            f"{max(0, b.max_tokens - state.get('tokens', 0))} tokens "
            f"(each turn re-sends the whole conversation).")
