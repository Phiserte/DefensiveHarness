"""Human approval gate — the checkpoint before every outward escalation.

Every agent in the fleet imports this. One approval contract, shared by all.

An "outward escalation" is any action that acts against an external target,
such as sending requests to a live endpoint during a control-validation check.
Before the dispatcher fires such an action it calls the approver. If the
operator says no, the agent stops and returns status="denied" — no tool runs.

Three implementations:
  cli_approver   — interactive stdin prompt, used in development / manual runs.
  auto_deny      — always denies; safe default for unattended / CI contexts.
  auto_approve   — always approves; use ONLY in controlled unit test harnesses,
                   never in production. Explicitly named so it's visible in code.

The Approver Protocol defines the shared interface so any callable that matches
it (including mocks) works with the dispatcher.
"""

from __future__ import annotations

import asyncio
import time
from typing import Protocol, runtime_checkable


@runtime_checkable
class Approver(Protocol):
    """Callable protocol: given tool name, target, and summary → bool."""

    async def __call__(
        self,
        tool: str,
        target_host: str,
        summary: str,
    ) -> bool:
        ...


# --------------------------------------------------------------------------- #
# Implementations
# --------------------------------------------------------------------------- #


async def cli_approver(tool: str, target_host: str, summary: str) -> bool:
    """Interactive stdin approval prompt.

    Prints the action details and waits for the operator to type y/n.
    Runs the blocking input() call in a thread so it doesn't block the
    event loop.

    One approval authorizes ONE action against ONE named target.
    """
    prompt = (
        f"\n{'─' * 60}\n"
        f"  APPROVAL REQUIRED\n"
        f"{'─' * 60}\n"
        f"  Tool   : {tool}\n"
        f"  Target : {target_host}\n"
        f"  Action : {summary}\n"
        f"{'─' * 60}\n"
        f"  Authorize? [y/N] "
    )

    loop = asyncio.get_event_loop()
    answer: str = await loop.run_in_executor(None, input, prompt)
    granted = answer.strip().lower() in ("y", "yes")

    print(f"  → {'GRANTED' if granted else 'DENIED'}\n")
    return granted


async def auto_deny(tool: str, target_host: str, summary: str) -> bool:
    """Always denies. Safe default for unattended / automated contexts.

    If nothing was explicitly wired as the approver, this runs. The agent
    returns status="denied" and no tool executes. This is intentional:
    an unattended run should never take outward action without a configured
    approver.
    """
    print(
        f"[auto_deny] Outward action blocked (no approver configured): "
        f"tool={tool!r} target={target_host!r}"
    )
    return False


async def auto_approve(tool: str, target_host: str, summary: str) -> bool:
    """Always approves. FOR CONTROLLED TEST HARNESSES ONLY.

    Never use in production. Explicitly named so its presence is visible
    and searchable in code — no silent auto-approval.
    """
    print(
        f"[auto_approve] TEST ONLY — approving: tool={tool!r} target={target_host!r}"
    )
    return True


# --------------------------------------------------------------------------- #
# Record helper
# --------------------------------------------------------------------------- #


def make_approval_record(
    phase: str,
    target: str,
    granted: bool,
) -> dict:
    """Build an ApprovalRecord dict to append to state['approvals']."""
    return {
        "phase": phase,
        "target": target,
        "granted": granted,
        "ts": time.time(),
    }
