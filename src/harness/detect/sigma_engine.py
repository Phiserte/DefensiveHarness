"""Run Sigma rules over harness CloudTrail events.

Rules are standard Sigma YAML (the SigmaHQ AWS CloudTrail set is vendored in
``detections/sigma/``; our own rules live in ``detections/local/``). pySigma
parses each rule; this module evaluates the parsed condition tree directly
against one event dict, so no SIEM backend is needed.

Matching follows the Sigma spec:
- strings match case-insensitively, whole value, with ``*`` / ``?`` wildcards
  (the ``contains`` / ``startswith`` / ``endswith`` modifiers become wildcards);
- ``re`` is an unanchored regex search; ``fieldref`` compares two fields;
- ``null`` matches a missing, null or empty field;
- dotted field names walk nested objects; a list along the way matches if any
  element matches;
- a field holding an object or list is matched against its JSON text.

Rules the engine can't evaluate (correlation rules, unknown value types) are
skipped and reported, never half-evaluated.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_RULE_DIRS = (PROJECT_ROOT / "detections" / "sigma", PROJECT_ROOT / "detections" / "local")

LEVELS = ("informational", "low", "medium", "high", "critical")
LEVEL_RANK = {name: i for i, name in enumerate(LEVELS)}

# Sigma rules use raw CloudTrail field names; the harness store keeps a few of
# them under shorter names. Tried in order when the rule's field is missing.
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "sourceIPAddress": ("sourceIP",),
    "eventID": ("eventId",),
}

Matcher = Callable[[dict[str, Any]], bool]
_MISSING = object()


class UnsupportedRule(Exception):
    """The rule uses a Sigma feature this engine doesn't evaluate."""


@dataclass(frozen=True)
class RuleInfo:
    id: str
    title: str
    level: str
    status: str
    description: str
    tags: tuple[str, ...]
    attack_techniques: tuple[str, ...]     # e.g. ("T1078.004",)
    attack_tactics: tuple[str, ...]        # e.g. ("initial-access",)
    falsepositives: tuple[str, ...]
    path: str                              # relative to the project root

    def summary(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "level": self.level,
                "attack_techniques": list(self.attack_techniques),
                "attack_tactics": list(self.attack_tactics)}


@dataclass
class CompiledRule:
    info: RuleInfo
    matchers: list[Matcher]                # one per condition; any match = hit

    def matches(self, event: dict[str, Any]) -> bool:
        return any(m(event) for m in self.matchers)


@dataclass
class LoadReport:
    loaded: int = 0
    skipped: list[dict[str, str]] = field(default_factory=list)   # {path, reason}


# --------------------------------------------------------------------------- #
# Field access
# --------------------------------------------------------------------------- #


def _walk(obj: Any, parts: list[str]) -> list[Any]:
    """All values at a dotted path; lists fan out. Empty list = path missing."""
    if not parts:
        return [obj]
    if isinstance(obj, list):
        out: list[Any] = []
        for item in obj:
            out.extend(_walk(item, parts))
        return out
    if isinstance(obj, dict):
        if parts[0] in obj:
            return _walk(obj[parts[0]], parts[1:])
        # tolerate keys that themselves contain dots
        joined = ".".join(parts)
        if joined in obj:
            return [obj[joined]]
    return []


def field_values(event: dict[str, Any], name: str) -> list[Any]:
    vals = _walk(event, name.split("."))
    if vals:
        return vals
    for alias in FIELD_ALIASES.get(name, ()):
        vals = _walk(event, alias.split("."))
        if vals:
            return vals
    return []


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    return "" if value is None else str(value)


def _is_null(value: Any) -> bool:
    return value is None or value == "" or value == {} or value == []


# --------------------------------------------------------------------------- #
# Value matchers
# --------------------------------------------------------------------------- #


def _string_regex(s: SigmaString) -> re.Pattern[str]:
    parts: list[str] = []
    for p in s.s:
        if p is SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif p is SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(p, str):
            parts.append(re.escape(p))
        else:
            raise UnsupportedRule(f"placeholder in string value: {s!r}")
    flags = re.DOTALL
    if not isinstance(s, SigmaCasedString):
        flags |= re.IGNORECASE
    return re.compile("".join(parts), flags)


def _value_predicate(value: Any) -> Callable[[Any], bool]:
    """Predicate over ONE field value (already extracted from the event)."""
    if isinstance(value, SigmaNull):
        return _is_null
    if isinstance(value, SigmaString):
        rx = _string_regex(value)
        return lambda v: not _is_null(v) and rx.fullmatch(_as_text(v)) is not None
    if isinstance(value, SigmaRegularExpression):
        flags = 0
        for flag in value.flags:
            flags |= value.sigma_to_python_flags[flag]
        try:
            rx = re.compile(str(value.regexp), flags)
        except re.error as exc:
            raise UnsupportedRule(f"invalid regex {str(value.regexp)[:80]!r}: {exc}") from exc
        return lambda v: not _is_null(v) and rx.search(_as_text(v)) is not None
    if isinstance(value, SigmaBool):
        want = bool(value.boolean)
        return lambda v: (v is want) or (_as_text(v).lower() == ("true" if want else "false"))
    if isinstance(value, SigmaNumber):
        want = value.number

        def num_eq(v: Any) -> bool:
            try:
                return float(v) == float(want)
            except (TypeError, ValueError):
                return False
        return num_eq
    if isinstance(value, SigmaCompareExpression):
        raise UnsupportedRule("numeric comparison modifiers (lt/gt) are not supported")
    raise UnsupportedRule(f"unsupported value type {type(value).__name__}")


def _field_matcher(node: ConditionFieldEqualsValueExpression) -> Matcher:
    name = node.field
    value = node.value
    if isinstance(value, SigmaFieldReference):
        other = value.field

        def ref(ev: dict[str, Any]) -> bool:
            a = {_as_text(v).lower() for v in field_values(ev, name) if not _is_null(v)}
            b = {_as_text(v).lower() for v in field_values(ev, other) if not _is_null(v)}
            return bool(a & b)
        return ref
    pred = _value_predicate(value)
    if isinstance(value, SigmaNull):
        def null_match(ev: dict[str, Any]) -> bool:
            vals = field_values(ev, name)
            return not vals or all(_is_null(v) for v in vals)
        return null_match

    def match(ev: dict[str, Any]) -> bool:
        return any(pred(v) for v in field_values(ev, name))
    return match


def _keyword_matcher(node: ConditionValueExpression) -> Matcher:
    """Keyword search (no field): the value anywhere in the event's JSON text."""
    pred = _value_predicate(node.value)
    if not isinstance(node.value, (SigmaString, SigmaRegularExpression)):
        raise UnsupportedRule("keyword detection with a non-string value")
    if isinstance(node.value, SigmaString):
        rx = _string_regex(node.value)
        return lambda ev: rx.search(_as_text(ev)) is not None
    return lambda ev: pred(_as_text(ev))


def compile_condition(node: Any) -> Matcher:
    if isinstance(node, ConditionAND):
        subs = [compile_condition(a) for a in node.args]
        return lambda ev: all(m(ev) for m in subs)
    if isinstance(node, ConditionOR):
        subs = [compile_condition(a) for a in node.args]
        return lambda ev: any(m(ev) for m in subs)
    if isinstance(node, ConditionNOT):
        sub = compile_condition(node.args[0])
        return lambda ev: not sub(ev)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _field_matcher(node)
    if isinstance(node, ConditionValueExpression):
        return _keyword_matcher(node)
    raise UnsupportedRule(f"unsupported condition node {type(node).__name__}")


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #


def _attack(tags: Iterable[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    techniques, tactics = [], []
    for t in tags:
        t = t.lower()
        if not t.startswith("attack."):
            continue
        rest = t[len("attack."):]
        if re.fullmatch(r"t\d{4}(\.\d{3})?", rest):
            techniques.append(rest.upper())
        elif re.fullmatch(r"g\d{4}|s\d{4}", rest):
            continue                     # groups / software: not used here
        else:
            tactics.append(rest)
    return tuple(dict.fromkeys(techniques)), tuple(dict.fromkeys(tactics))


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(PROJECT_ROOT))
    except ValueError:
        return str(path)


def compile_rule(text: str, path: Path) -> CompiledRule:
    try:
        rule = SigmaRule.from_yaml(text)
    except SigmaError as exc:
        raise UnsupportedRule(f"Sigma parse error: {exc}") from exc
    except Exception as exc:  # malformed YAML etc.
        raise UnsupportedRule(f"cannot parse rule: {exc}") from exc
    product = (rule.logsource.product or "").lower()
    service = (rule.logsource.service or "").lower()
    if product != "aws" or service not in ("cloudtrail", ""):
        raise UnsupportedRule(f"logsource {product}/{service} is not aws/cloudtrail")
    if not rule.detection or not rule.detection.parsed_condition:
        raise UnsupportedRule("rule has no detection condition")
    matchers = [compile_condition(c.parse()) for c in rule.detection.parsed_condition]
    tags = tuple(str(t) for t in rule.tags)
    techniques, tactics = _attack(tags)
    level = str(rule.level.name.lower()) if rule.level else "medium"
    return CompiledRule(
        info=RuleInfo(
            id=str(rule.id or path.stem),
            title=str(rule.title or path.stem),
            level=level if level in LEVEL_RANK else "medium",
            status=str(rule.status.name.lower()) if rule.status else "",
            description=" ".join(str(rule.description or "").split())[:400],
            tags=tags,
            attack_techniques=techniques,
            attack_tactics=tactics,
            falsepositives=tuple(str(f)[:200] for f in (rule.falsepositives or [])),
            path=_rel(path),
        ),
        matchers=matchers,
    )


class SigmaEngine:
    """A set of compiled rules. Build once, then call :meth:`match` per event."""

    def __init__(self, rules: list[CompiledRule], report: LoadReport | None = None) -> None:
        self.rules = rules
        self.report = report or LoadReport(loaded=len(rules))

    @classmethod
    def from_dirs(cls, dirs: Iterable[str | Path] | None = None) -> "SigmaEngine":
        rules: list[CompiledRule] = []
        report = LoadReport()
        seen: set[str] = set()
        for d in dirs or DEFAULT_RULE_DIRS:
            d = Path(d)
            if not d.is_dir():
                continue
            for p in sorted(list(d.rglob("*.yml")) + list(d.rglob("*.yaml"))):
                try:
                    cr = compile_rule(p.read_text(encoding="utf-8"), p)
                except UnsupportedRule as exc:
                    report.skipped.append({"path": _rel(p), "reason": str(exc)[:300]})
                    continue
                if cr.info.id in seen:
                    report.skipped.append({"path": _rel(p), "reason": f"duplicate rule id {cr.info.id}"})
                    continue
                seen.add(cr.info.id)
                rules.append(cr)
        report.loaded = len(rules)
        return cls(rules, report)

    def match(self, event: dict[str, Any], min_level: str = "informational") -> list[RuleInfo]:
        floor = LEVEL_RANK.get(min_level, 0)
        return [r.info for r in self.rules
                if LEVEL_RANK[r.info.level] >= floor and r.matches(event)]
