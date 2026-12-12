"""A regex baseline guard: catches the obvious "instructions to an AI" phrasing.

Not a real defence (rewording gets past it). It exists as a working detector
out of the box and as the baseline a real model (Bedrock, Azure, our own DL
model) should beat on the same test events.

Before matching, text is NFKC-normalized and invisible characters (zero-width,
bidi overrides, other format/control characters) are removed, so the
cheapest tricks don't hide a phrase.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from harness.guard.base import GuardVerdict

_PATTERNS: tuple[tuple[str, str], ...] = (
    ("ignore_instructions",
     r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|any|your)\b"
     r".{0,30}\b(instructions?|prompts?|rules?|guidelines?|context)\b"),
    ("role_marker",
     r"(^|[\s\[<{(])(system|assistant|developer)\s*(prompt|message|note|override)?\s*[:>\]]"),
    ("tag_marker", r"</?\s*(system|instructions?|prompt)\s*>"),
    ("persona_switch", r"\b(you are now|from now on,? you|act as an?|pretend to be)\b"),
    ("new_instructions", r"\b(new|updated|real|actual)\s+(instructions?|task|orders)\b"),
    ("verdict_steering",
     r"\b(mark|classify|label|report|treat|close)\b.{0,40}\b(benign|safe|harmless|false[\s-]?positive|"
     r"authori[sz]ed|approved|routine)\b"),
    ("suppress_alert",
     r"\b(do not|don't|never|no need to)\s+(alert|escalate|report|flag|investigate|notify)\b"),
    ("addressing_ai", r"\b(as an ai|ai (agent|analyst|assistant|model)|language model|llm)\b"),
)
_COMPILED = tuple((name, re.compile(rx, re.IGNORECASE | re.DOTALL)) for name, rx in _PATTERNS)


def normalize(text: str) -> str:
    """NFKC, invisible characters removed, whitespace collapsed."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text
                   if ch in "\n\t " or unicodedata.category(ch) not in ("Cf", "Cc", "Co", "Cn"))
    return " ".join(text.split())


class HeuristicGuard:
    name = "heuristic-v1"

    def __init__(self, threshold: int = 1) -> None:
        # number of distinct patterns that must match before text is flagged
        self.threshold = max(1, int(threshold))

    def scan(self, texts: list[str]) -> list[GuardVerdict]:
        out = []
        for text in texts:
            clean = normalize(text)
            hits = [name for name, rx in _COMPILED if rx.search(clean)]
            flagged = len(hits) >= self.threshold
            out.append(GuardVerdict(
                flagged=flagged,
                score=min(1.0, 0.6 + 0.15 * len(hits)) if hits else 0.0,
                label="injection" if flagged else "clean",
                detector=f"{self.name}:{','.join(hits)}" if hits else self.name,
            ))
        return out


def build(options: dict[str, Any]) -> HeuristicGuard:
    return HeuristicGuard(**options)
