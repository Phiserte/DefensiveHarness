"""The default guard: flags nothing.

Keeps the pipeline in place (config, hook, findings) with no behaviour change
until a real detector is configured. ``passthrough`` tells ``apply_guard`` it
can skip the work of collecting texts at all.
"""

from __future__ import annotations

from typing import Any

from harness.guard.base import GuardVerdict


class NoopGuard:
    name = "noop"
    passthrough = True

    def scan(self, texts: list[str]) -> list[GuardVerdict]:
        return [GuardVerdict(flagged=False, detector=self.name) for _ in texts]


def build(options: dict[str, Any]) -> NoopGuard:
    return NoopGuard()
