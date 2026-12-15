"""Tool skills: code an agent can call, served over MCP by ``skills_server``.

Layout (one folder per skill under ``skills/tools/``)::

    skills/tools/trust_policy_audit/
        manifest.yaml     # machine contract: entrypoint, parameters, policy
        SKILL.md          # front matter description = what the agent sees
        runner.py         # def run(args: dict, ctx: SkillContext) -> dict

``manifest.yaml``::

    name: trust_policy_audit           # must equal the folder name
    kind: tool
    version: 1
    entrypoint: runner.py:run
    read_only: true                    # false => refused until the approval gate exists
    escalation: none                   # none | outward
    requires_target: false             # true => args.target_host must pass the scope fence
    parameters: { JSON Schema object } # validated on every call

Runner contract::

    def run(args: dict, ctx: SkillContext) -> dict:
        return {"data": {...}, "findings": [ctx.finding(...)], "truncated": False}

``ctx`` gives read-only access to the telemetry store and the finding helper.
The server wraps the return value in the standard result envelope.

This is separate from the older ``skills/loader.py`` (AgentState runners used
by the ``check`` command), which is left unchanged.
"""

from __future__ import annotations

import importlib.util
import inspect
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from harness.skills.knowledge import SkillError, parse_skill_md

DEFAULT_TOOLS_ROOT = Path(__file__).resolve().parents[3] / "skills" / "tools"
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_ESCALATIONS = {"none", "outward"}


@dataclass
class SkillContext:
    """What a tool-skill runner may use. Read-only by construction."""

    store: Any                                  # harness.ingest.store.TelemetryStore (read-only)
    skill_name: str = ""
    finding: Callable[..., dict[str, Any]] = field(default=None)  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.finding is None:
            from harness.mcp_servers.common import finding as _finding
            self.finding = _finding


@dataclass(frozen=True)
class ToolSkill:
    name: str
    description: str
    version: str
    path: Path
    parameters: dict[str, Any]
    read_only: bool
    escalation: str
    requires_target: bool
    run: Callable[[dict[str, Any], SkillContext], Any]
    is_async: bool


def discover_tool_skills(root: str | Path | None = None) -> dict[str, ToolSkill]:
    """Load every ``skills/tools/<name>/manifest.yaml`` (folders starting '_' skipped)."""
    base = Path(root) if root else DEFAULT_TOOLS_ROOT
    out: dict[str, ToolSkill] = {}
    if not base.is_dir():
        return out
    for manifest in sorted(base.glob("*/manifest.yaml")):
        folder = manifest.parent
        if folder.name.startswith("_"):
            continue
        skill = _load(folder, manifest)
        if skill.name in out:
            raise SkillError(f"duplicate tool skill name {skill.name!r}")
        out[skill.name] = skill
    return out


def _load(folder: Path, manifest: Path) -> ToolSkill:
    where = str(manifest)
    raw = yaml.safe_load(manifest.read_text("utf-8"))
    if not isinstance(raw, dict):
        raise SkillError(f"{where}: must be a YAML mapping")
    if raw.get("kind") != "tool":
        raise SkillError(f"{where}: kind must be 'tool'")

    name = str(raw.get("name", "")).strip()
    if not _NAME_RE.match(name) or name != folder.name:
        raise SkillError(f"{where}: name must be snake_case and equal the folder name")

    params = raw.get("parameters") or {"type": "object", "properties": {}}
    if not isinstance(params, dict) or params.get("type") != "object":
        raise SkillError(f"{where}: parameters must be a JSON Schema object")
    _check_schema(params, where)

    escalation = str(raw.get("escalation", "outward"))
    if escalation not in _ESCALATIONS:
        raise SkillError(f"{where}: escalation must be one of {sorted(_ESCALATIONS)}")

    description = str(raw.get("description", "")).strip()
    skill_md = folder / "SKILL.md"
    if skill_md.is_file():
        meta, _ = parse_skill_md(skill_md.read_text("utf-8"), str(skill_md))
        description = " ".join(str(meta.get("description", description)).split())
    if not description:
        raise SkillError(f"{where}: a description is required (SKILL.md or manifest)")

    fn, is_async = _import_entrypoint(folder, str(raw.get("entrypoint", "")), where)
    return ToolSkill(
        name=name, description=description[:1000], version=str(raw.get("version", "1")),
        path=folder, parameters=params,
        read_only=bool(raw.get("read_only", False)),        # default: NOT read-only (safe)
        escalation=escalation,
        requires_target=bool(raw.get("requires_target", True)),
        run=fn, is_async=is_async,
    )


def _check_schema(schema: dict[str, Any], where: str) -> None:
    try:
        from jsonschema import Draft202012Validator
        Draft202012Validator.check_schema(schema)
    except ImportError:  # pragma: no cover - jsonschema ships with mcp
        return
    except Exception as exc:
        raise SkillError(f"{where}: invalid parameters schema: {exc}") from None


def _import_entrypoint(folder: Path, entrypoint: str, where: str) -> tuple[Callable[..., Any], bool]:
    filename, _, attr = entrypoint.partition(":")
    if not filename or not attr:
        raise SkillError(f"{where}: entrypoint must look like 'runner.py:run'")
    module_path = (folder / filename).resolve()
    if folder.resolve() not in module_path.parents or not module_path.is_file():
        raise SkillError(f"{where}: entrypoint file must exist inside the skill folder")
    spec = importlib.util.spec_from_file_location(
        f"harness_tool_skills.{folder.name}.{module_path.stem}", module_path)
    if spec is None or spec.loader is None:
        raise SkillError(f"{where}: cannot import {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)                 # type: ignore[union-attr]
    fn = getattr(module, attr, None)
    if not callable(fn):
        raise SkillError(f"{where}: {entrypoint!r} is not callable")
    return fn, inspect.iscoroutinefunction(fn)


def validate_args(skill: ToolSkill, args: dict[str, Any]) -> str | None:
    """Full JSON-Schema validation of call arguments. Returns an error or None."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:  # pragma: no cover
        return None
    errors = sorted(Draft202012Validator(skill.parameters).iter_errors(args), key=str)
    if not errors:
        return None
    first = errors[0]
    loc = "/".join(str(p) for p in first.absolute_path) or "(arguments)"
    return f"invalid argument {loc}: {first.message}"[:300]
