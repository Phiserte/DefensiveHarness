"""Template skill runner.

Wraps a skill run starting from an ``AgentState``-shaped input and returns
structured evaluation data for the next step of the pipeline.
"""

from typing import Any


def run_skill(state: dict[str, Any]) -> dict[str, Any]:
    """Execute the skill against the input state and produce evaluation data.

    Args:
        state: Input state shaped like ``AgentState``.

    Returns:
        A dict with per-run evaluation fields for downstream consumers.
    """
    return {
        "skill": "template",
        "messages": state.get("messages", []),
        "iteration_count": state.get("iteration_count", 0),
        "waf_detected": state.get("waf_detected", False),
        "status": state.get("status", ""),
    }
