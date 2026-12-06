"""AgentRegistry: every ``agents/*.yaml`` loaded once.

Adding an agent = adding a YAML file. Invalid files are collected in
``errors`` (shown by ``cli/run.py agents``) instead of stopping the others.

Graph builders: ``runtime: loop`` uses ``build_agent_graph``. ``runtime:
custom`` imports ``graph: module:function``; that function has the same
signature ``(defn, deps) -> StateGraph`` and its tool calls must still go
through ``deps.bus.call`` (the gate).
"""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any, Callable

from harness.runtime.definitions import AgentDefinition, DefinitionError, load_definition
from harness.runtime.graph import build_agent_graph

DEFAULT_AGENTS_DIR = Path(__file__).resolve().parents[3] / "agents"

GraphBuilder = Callable[[AgentDefinition, Any], Any]


class AgentRegistry:
    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root else DEFAULT_AGENTS_DIR
        self.definitions: dict[str, AgentDefinition] = {}
        self.errors: dict[str, str] = {}
        self.reload()

    def reload(self) -> None:
        defs: dict[str, AgentDefinition] = {}
        errors: dict[str, str] = {}
        if self.root.is_dir():
            for path in sorted(self.root.glob("*.yaml")):
                try:
                    defn = load_definition(path)
                except DefinitionError as exc:
                    errors[path.name] = str(exc)
                    continue
                defs[defn.name] = defn
        self.definitions, self.errors = defs, errors

    def names(self) -> list[str]:
        return sorted(self.definitions)

    def get(self, name: str) -> AgentDefinition:
        if name in self.definitions:
            return self.definitions[name]
        hint = f" (invalid: {self.errors[name + '.yaml']})" if name + ".yaml" in self.errors else ""
        raise KeyError(f"unknown agent {name!r}{hint}; available: {self.names()}")

    @staticmethod
    def graph_builder(defn: AgentDefinition) -> GraphBuilder:
        if defn.runtime == "loop":
            return build_agent_graph
        module_name, _, attr = str(defn.graph).partition(":")
        fn = getattr(importlib.import_module(module_name), attr, None)
        if not callable(fn):
            raise DefinitionError(f"agent {defn.name!r}: graph {defn.graph!r} is not callable")
        return fn
