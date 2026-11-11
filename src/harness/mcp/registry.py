"""MCP tool/client registry loader for the security harness.

Keeps a small, typed registry of MCP server definitions and their resolved
tool descriptors. Loading is deterministic and file-based so it can be used
from graph nodes or tests without a running transport.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def load_registry(path: Path | str) -> dict[str, Any]:
    """Load an MCP registry definition file into a structured dict.

    Accepts a JSON mapping of server name -> connection config. Returns
    a dict with ``servers`` (the parsed mapping) for downstream consumers.
    """
    import json

    server_path = Path(path)
    with server_path.open("r", encoding="utf-8") as handle:
        servers = json.load(handle)

    if not isinstance(servers, dict):
        raise ValueError(f"registry {server_path} must contain a JSON object")

    return {"path": str(server_path), "servers": servers}
