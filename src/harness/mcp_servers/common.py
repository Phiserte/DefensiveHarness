"""Shared plumbing for every harness MCP server (telemetry, identity, analytics, ML...).

What a server gets from here:

- ``envelope()`` / ``finding()``: the standard result shape every tool returns,
  so rules-based and ML-based tools look the same to agents.
- ``sanitize()``: bounds strings, list sizes and nesting on everything a tool
  returns. Telemetry is attacker-controlled; nothing huge or odd leaves a server.
- Limit and time helpers (``clamp_limit``, ``iso_hours_ago``, ``parse_iso``).
- ``BearerTokenMiddleware``: every HTTP request needs ``Authorization: Bearer <token>``.
- ``load_servers_config`` / ``serve_many``: start servers from
  ``config/mcp_servers.yaml`` on loopback only, over MCP Streamable HTTP.
"""

from __future__ import annotations

import hmac
import importlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

import yaml

MAX_LIMIT = 100          # max rows any tool returns per call
DEFAULT_LIMIT = 50
MIN_TOKEN_LEN = 32
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}

DEFAULT_SERVERS_PATH = Path(__file__).resolve().parents[3] / "config" / "mcp_servers.yaml"


# --------------------------------------------------------------------------- #
# Result envelope
# --------------------------------------------------------------------------- #


def finding(detail: str, evidence_ids: list[str] | None = None, confidence: float = 0.5,
            kind: str = "observation", **data: Any) -> dict[str, Any]:
    """One finding. ``evidence_ids`` must be real event ids from the store."""
    return {
        "kind": kind,
        "detail": detail,
        "evidence_ids": list(dict.fromkeys(evidence_ids or []))[:50],
        "confidence": max(0.0, min(1.0, float(confidence))),
        "data": data,
    }


def envelope(data: Any = None, *, source: str, findings: list[dict[str, Any]] | None = None,
             truncated: bool = False, ok: bool = True, error: str | None = None) -> dict[str, Any]:
    """The standard tool result. Always sanitized."""
    return sanitize({
        "ok": ok,
        "data": data if data is not None else {},
        "findings": findings or [],
        "source": source,
        "truncated": truncated,
        "error": error,
    })


def error_envelope(message: str, *, source: str) -> dict[str, Any]:
    """Bad arguments or not found: an answer the agent can read and adapt to."""
    return envelope(ok=False, error=message[:300], source=source)


def sanitize(obj: Any, max_str: int = 512, max_items: int = 200, _depth: int = 0,
             max_depth: int = 8) -> Any:
    """Bounded, JSON-safe copy of ``obj`` (strings, list/dict sizes, depth)."""
    if _depth > max_depth:
        return "…(truncated: too deep)"
    if isinstance(obj, str):
        return obj if len(obj) <= max_str else obj[:max_str] + "…(truncated)"
    if isinstance(obj, bool) or obj is None or isinstance(obj, (int, float)):
        return obj
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(obj.items()):
            if i >= max_items:
                out["…"] = f"(truncated: {len(obj) - max_items} more keys)"
   
   
                break
            out[str(k)[:128]] = sanitize(v, max_str, max_items, _depth + 1, max_depth)
        return out
    if isinstance(obj, (list, tuple, set)):
        items = list(obj)
        res = [sanitize(v, max_str, max_items, _depth + 1, max_depth) for v in items[:max_items]]
        if len(items) > max_items:
            res.append(f"…(truncated: {len(items) - max_items} more items)")
        return res
    return repr(obj)[:max_str]


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def clamp_limit(value: Any, default: int = DEFAULT_LIMIT, maximum: int = MAX_LIMIT) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(n, maximum))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str) -> datetime:
    """Parse ISO-8601 (``Z`` allowed). Raises ValueError on bad input."""
    dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso_hours_ago(hours: float, now: datetime | None = None) -> str:
    return to_iso((now or utcnow()) - timedelta(hours=float(hours)))


def bounded_hours(value: Any, default: float, maximum: float = 24 * 90) -> float:
    try:
        h = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(h, maximum))


# --------------------------------------------------------------------------- #
# HTTP auth
# --------------------------------------------------------------------------- #


class BearerTokenMiddleware:
    """ASGI middleware: reject HTTP requests without the right bearer token.

    Non-HTTP scopes (lifespan) pass through so the MCP session manager starts.
    The comparison is constant-time. The token is never logged.
    """

    def __init__(self, app: Any, token: str) -> None:
        if not token or len(token) < MIN_TOKEN_LEN:
            raise ValueError(f"server token must be at least {MIN_TOKEN_LEN} characters")
        self._app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[Any]],
                       send: Callable[..., Awaitable[Any]]) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return
        provided = b""
        for name, value in scope.get("headers") or []:
            if name.lower() == b"authorization":
                provided = value
                break
        if not hmac.compare_digest(provided, self._expected):
            body = json.dumps({"error": "unauthorized"}).encode()
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"www-authenticate", b"Bearer")]})
            await send({"type": "http.response.body", "body": body})
            return
        await self._app(scope, receive, send)


# --------------------------------------------------------------------------- #
# Config + serving
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ServerEntry:
    name: str
    url: str
    token_env: str
    tags: tuple[str, ...] = ()
    timeout_s: float = 20.0
    factory: str = ""               # "module:function" if this harness serves it locally

    @property
    def host(self) -> str:
        return urlparse(self.url).hostname or ""

    @property
    def port(self) -> int:
        return urlparse(self.url).port or 80

    @property
    def path(self) -> str:
        return urlparse(self.url).path or "/mcp"


@dataclass(frozen=True)
class ServersConfig:
    store_path: Path
    servers: dict[str, ServerEntry] = field(default_factory=dict)


def load_servers_config(path: str | Path | None = None) -> ServersConfig:
    p = Path(path) if path else DEFAULT_SERVERS_PATH
    raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("servers"), dict):
        raise ValueError(f"{p}: expected a mapping with 'servers'")
    store = Path(str(raw.get("store_path", "data/telemetry.db")))
    if not store.is_absolute():
        store = p.parent.parent / store          # relative to the project root
    servers: dict[str, ServerEntry] = {}
    for name, spec in raw["servers"].items():
        if not isinstance(spec, dict) or not spec.get("url") or not spec.get("token_env"):
            raise ValueError(f"{p}: server {name!r} needs 'url' and 'token_env'")
        url = str(spec["url"])
        if urlparse(url).scheme not in ("http", "https"):
            raise ValueError(f"{p}: server {name!r} url must be http(s)")
        servers[str(name)] = ServerEntry(
            name=str(name), url=url, token_env=str(spec["token_env"]),
            tags=tuple(str(t) for t in spec.get("tags") or []),
            timeout_s=float(spec.get("timeout_s", 20)),
            factory=str(spec.get("factory") or ""),
        )
    return ServersConfig(store_path=store, servers=servers)


def _build_app(entry: ServerEntry, store_path: Path) -> Any:
    """Import the server factory, build its MCP app, wrap it with token auth."""
    from harness.db import database_url
    from harness.ingest.store import TelemetryStore

    if entry.host not in _LOOPBACK:
        raise ValueError(
            f"server {entry.name!r}: refusing to bind {entry.host!r}; only loopback is "
            "supported until TLS is configured"
        )
    token = os.getenv(entry.token_env, "").strip()
    if not token:
        raise ValueError(f"server {entry.name!r}: env var {entry.token_env} is not set "
                         "(run `cli/run.py mcp-tokens` and source the env file)")
    module_name, _, func = entry.factory.partition(":")
    build = getattr(importlib.import_module(module_name), func)
    mcp_server = build(TelemetryStore(database_url() or store_path, read_only=True))
    app = mcp_server.streamable_http_app(
        streamable_http_path=entry.path,
        stateless_http=True,     # each tool call is independent; no session state kept
        json_response=True,      # plain JSON responses, no SSE streams
        host=entry.host,         # enables the SDK's DNS-rebinding protection on loopback
    )
    return BearerTokenMiddleware(app, token)


async def serve_many(cfg: ServersConfig, names: list[str] | None = None,
                     log_level: str = "info") -> None:
    """Run the locally served MCP servers (those with a ``factory``) concurrently."""
    import asyncio

    import uvicorn

    chosen = [e for e in cfg.servers.values()
              if e.factory and (not names or e.name in names)]
    if not chosen:
        raise ValueError("no locally served MCP servers selected")
    servers = []
    for entry in chosen:
        app = _build_app(entry, cfg.store_path)
        servers.append(uvicorn.Server(uvicorn.Config(
            app, host=entry.host, port=entry.port, log_level=log_level,
            access_log=False, server_header=False,
        )))
        print(f"[serve-tools] {entry.name:<10} -> {entry.url}")
    await asyncio.gather(*(s.serve() for s in servers))
