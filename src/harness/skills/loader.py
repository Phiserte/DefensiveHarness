"""Skill loader.

Discovers skills under ``src/harness/skills/`` by reading each directory's
``manifest.yaml``, dynamically imports the declared ``entrypoint`` (e.g.
``runner.py:run``), and exposes a run helper that executes a skill
with an AgentState-shaped input.

v2 additions:
- ``Skill.is_async`` — True when the entrypoint is a coroutine function.
  The dispatcher uses this to decide whether to ``await`` the result.
- ``run_skill_async`` — awaitable wrapper that handles both sync and async
  entrypoints uniformly. The dispatcher always calls this.
- ``_template`` directory is excluded from discovery so it never appears
  as a real skill.
"""

from __future__ import annotations

import importlib.util
import inspect
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List

import yaml

_SKILLS_ROOT = Path(__file__).parent
_EXCLUDED = frozenset({"_template"})


@dataclass
class Skill:
    """A loaded skill: manifest metadata plus its imported run callable."""

    name: str
    description: str
    path: Path
    entrypoint: str
    is_async: bool                                    # True when runner is async
    _run_fn: Callable[..., Any] = field(repr=False)

    def run(self, state: Dict[str, Any]) -> Any:
        """Execute the skill synchronously (use run_async for async runners)."""
        return self._run_fn(state)

    async def run_async(self, state: Dict[str, Any]) -> Any:
        """Execute the skill, awaiting the result if the runner is a coroutine."""
        result = self._run_fn(state)
        if inspect.iscoroutine(result):
            return await result
        return result


def _import_entrypoint(path: Path, entrypoint: str) -> tuple[Callable[..., Any], bool]:
    """Import a callable like ``runner.py:run`` from directory ``path``.

    Returns (callable, is_async).
    """
    filename, _, attr = entrypoint.partition(":")
    if not filename or not attr:
        raise ValueError(
            f"Invalid entrypoint {entrypoint!r} in {path}; expected 'file.py:function'"
        )
    module_path = path / filename
    if not module_path.is_file():
        raise FileNotFoundError(f"Entrypoint file not found: {module_path}")
    spec = importlib.util.spec_from_file_location(
        f"harness.skills._loaded.{path.name}.{module_path.stem}", module_path
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)                   # type: ignore[union-attr]
    fn = getattr(module, attr)
    if not callable(fn):
        raise TypeError(f"{entrypoint!r} in {path} is not callable")
    return fn, inspect.iscoroutinefunction(fn)


def discover_skills(root: Path = _SKILLS_ROOT) -> Dict[str, Skill]:
    """Find and load all skills with a ``manifest.yaml`` under ``root``.

    Skips directories listed in ``_EXCLUDED`` (e.g. ``_template``).
    """
    skills: Dict[str, Skill] = {}
    for manifest_path in sorted(root.glob("*/manifest.yaml")):
        if manifest_path.parent.name in _EXCLUDED:
            continue
        raw = yaml.safe_load(manifest_path.read_text())
        if not isinstance(raw, dict):
            raise ValueError(f"{manifest_path} does not contain a YAML mapping")
        skill_dir = manifest_path.parent
        name = raw["name"]
        run_fn, is_async = _import_entrypoint(skill_dir, raw["entrypoint"])
        skills[name] = Skill(
            name=name,
            description=raw.get("description", ""),
            path=skill_dir,
            entrypoint=raw.get("entrypoint", ""),
            is_async=is_async,
            _run_fn=run_fn,
        )
    return skills


def run_skill(
    name: str, state: Dict[str, Any], skills: Dict[str, Skill] | None = None
) -> Any:
    """Run one skill by name synchronously."""
    if skills is None:
        skills = discover_skills()
    if name not in skills:
        raise KeyError(f"Unknown skill {name!r}; available: {sorted(skills)}")
    return skills[name].run(state)


async def run_skill_async(
    name: str, state: Dict[str, Any], skills: Dict[str, Skill] | None = None
) -> Any:
    """Run one skill by name, awaiting the result if the runner is async.

    The dispatcher always calls this so it never has to check is_async itself.
    """
    if skills is None:
        skills = discover_skills()
    if name not in skills:
        raise KeyError(f"Unknown skill {name!r}; available: {sorted(skills)}")
    return await skills[name].run_async(state)


def list_skills(skills: Dict[str, Skill] | None = None) -> List[str]:
    """List available skill names."""
    if skills is None:
        skills = discover_skills()
    return sorted(skills)
