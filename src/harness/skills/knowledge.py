"""Knowledge skills: markdown playbooks an agent reads on demand.

Layout (one folder per skill under ``skills/knowledge/``)::

    skills/knowledge/investigate-role-chain/
        SKILL.md                  # YAML front matter + playbook body
        references/fields.md      # optional extra files, loaded only if asked

``SKILL.md`` front matter::

    ---
    name: investigate-role-chain          # must equal the folder name
    description: One line: when to use this skill (shown to the agent up front)
    version: 1
    tools: [trace_roles, lookup_principal] # tools the playbook expects (advisory)
    ---

Progressive disclosure:
1. ``catalog(allowed)``  -> name + description only (goes in the agent's prompt).
2. ``load(name)``        -> full playbook body + list of reference files.
3. ``load_reference()``  -> one reference file, only from inside that skill's folder.

A skill guides the agent; it never grants tools. Tool access is decided by the
agent's allowlist and the policy gate, whatever a playbook says.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_KNOWLEDGE_ROOT = Path(__file__).resolve().parents[3] / "skills" / "knowledge"

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
_MAX_DESCRIPTION = 300
_MAX_BODY_BYTES = 24_000
_MAX_REFERENCE_BYTES = 48_000
_REFERENCE_SUFFIXES = {".md", ".txt"}


class SkillError(ValueError):
    """Invalid skill file, unknown skill, or a refused reference path."""


@dataclass(frozen=True)
class KnowledgeSkill:
    name: str
    description: str
    version: str
    path: Path                         # the skill's folder
    tools: tuple[str, ...] = ()
    references: tuple[str, ...] = field(default_factory=tuple)   # relative paths


def parse_skill_md(text: str, where: str) -> tuple[dict[str, Any], str]:
    """Split ``SKILL.md`` into (front matter dict, body)."""
    if not text.startswith("---"):
        raise SkillError(f"{where}: SKILL.md must start with '---' front matter")
    parts = text.split("\n---", 1)
    if len(parts) != 2:
        raise SkillError(f"{where}: front matter is not closed with '---'")
    meta = yaml.safe_load(parts[0].lstrip("-").strip()) or {}
    if not isinstance(meta, dict):
        raise SkillError(f"{where}: front matter must be a YAML mapping")
    body = parts[1].lstrip("-").lstrip("\n")
    return meta, body


class KnowledgeCatalog:
    """Discovers and serves knowledge skills from one root folder."""

    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root else DEFAULT_KNOWLEDGE_ROOT
        self._skills: dict[str, KnowledgeSkill] = {}
        self.reload()

    # ---- discovery ----------------------------------------------------------

    def reload(self) -> None:
        skills: dict[str, KnowledgeSkill] = {}
        if self.root.is_dir():
            for skill_md in sorted(self.root.glob("*/SKILL.md")):
                folder = skill_md.parent
                if folder.name.startswith("_"):
                    continue                      # templates / drafts
                skill = self._read(folder, skill_md)
                if skill.name in skills:
                    raise SkillError(f"duplicate knowledge skill name {skill.name!r}")
                skills[skill.name] = skill
        self._skills = skills

    def _read(self, folder: Path, skill_md: Path) -> KnowledgeSkill:
        where = str(skill_md)
        raw = skill_md.read_bytes()
        if len(raw) > _MAX_BODY_BYTES:
            raise SkillError(f"{where}: larger than {_MAX_BODY_BYTES} bytes")
        meta, _body = parse_skill_md(raw.decode("utf-8"), where)

        name = str(meta.get("name", "")).strip()
        if not _NAME_RE.match(name):
            raise SkillError(f"{where}: name must be lowercase letters, digits and '-'")
        if name != folder.name:
            raise SkillError(f"{where}: name {name!r} must equal folder name {folder.name!r}")
        description = " ".join(str(meta.get("description", "")).split())
        if not description or len(description) > _MAX_DESCRIPTION:
            raise SkillError(f"{where}: description is required, max {_MAX_DESCRIPTION} chars")
        tools = meta.get("tools") or []
        if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
            raise SkillError(f"{where}: tools must be a list of tool names")

        refs = tuple(sorted(
            str(p.relative_to(folder)) for p in folder.rglob("*")
            if p.is_file() and p.name != "SKILL.md" and p.suffix in _REFERENCE_SUFFIXES
        ))
        return KnowledgeSkill(name=name, description=description,
                              version=str(meta.get("version", "1")), path=folder,
                              tools=tuple(tools), references=refs)

    # ---- progressive disclosure ---------------------------------------------

    def names(self) -> list[str]:
        return sorted(self._skills)

    def get(self, name: str) -> KnowledgeSkill:
        try:
            return self._skills[name]
        except KeyError:
            raise SkillError(f"unknown knowledge skill {name!r}") from None

    def catalog(self, allowed: list[str] | None = None) -> list[dict[str, str]]:
        """Step 1: name + description for the skills an agent may use.

        ``allowed=None`` means all. Unknown names in ``allowed`` raise, so an
        agent definition that references a missing skill fails at startup.
        """
        names = self.names() if allowed is None else list(dict.fromkeys(allowed))
        return [{"name": n, "description": self.get(n).description} for n in names]

    def catalog_text(self, allowed: list[str] | None = None) -> str:
        """The catalog as a short prompt section."""
        items = self.catalog(allowed)
        if not items:
            return ""
        lines = ["Available skills (call load_skill with the name to read one):"]
        lines += [f"- {i['name']}: {i['description']}" for i in items]
        return "\n".join(lines)

    def load(self, name: str, allowed: list[str] | None = None) -> dict[str, Any]:
        """Step 2: the full playbook."""
        self._check_allowed(name, allowed)
        skill = self.get(name)
        _meta, body = parse_skill_md((skill.path / "SKILL.md").read_text("utf-8"), str(skill.path))
        return {"name": skill.name, "version": skill.version, "tools": list(skill.tools),
                "references": list(skill.references), "content": body}

    def load_reference(self, name: str, relpath: str,
                       allowed: list[str] | None = None) -> dict[str, Any]:
        """Step 3: one extra file, strictly from inside the skill's own folder."""
        self._check_allowed(name, allowed)
        skill = self.get(name)
        base = skill.path.resolve()
        target = (base / relpath).resolve()
        if base not in target.parents or target.suffix not in _REFERENCE_SUFFIXES:
            raise SkillError(f"reference {relpath!r} is outside skill {name!r} or not .md/.txt")
        if not target.is_file():
            raise SkillError(f"skill {name!r} has no reference {relpath!r}")
        data = target.read_bytes()[:_MAX_REFERENCE_BYTES]
        return {"name": name, "reference": relpath, "content": data.decode("utf-8", "replace")}

    @staticmethod
    def _check_allowed(name: str, allowed: list[str] | None) -> None:
        if allowed is not None and name not in allowed:
            raise SkillError(f"skill {name!r} is not available to this agent")

    # ---- tool descriptor for the runtime (phase 3/4) --------------------------

    @staticmethod
    def load_skill_tool_schema() -> dict[str, Any]:
        """JSON Schema of the built-in ``load_skill`` tool the runtime exposes."""
        return {
            "name": "load_skill",
            "description": ("Read the full text of a skill (playbook) listed in your available "
                            "skills. Optionally pass `reference` to read one of its extra files."),
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Skill name from the list."},
                    "reference": {"type": "string",
                                  "description": "Optional relative path of a reference file."},
                },
                "required": ["name"],
                "additionalProperties": False,
            },
        }
