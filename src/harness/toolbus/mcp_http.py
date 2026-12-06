"""MCP Streamable HTTP client used by the ToolBus.

One ``McpHttpClient`` per server in ``config/mcp_servers.yaml``. It sends the
server's bearer token (read from ``token_env`` at call time, never logged),
applies the server's ``timeout_s`` to every request, and opens a fresh
connection per operation (the harness servers are stateless HTTP).

Errors are raised as ``McpServerError`` so the bus can turn them into an error
envelope the agent can read, instead of crashing the run.
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import anyio

from harness.mcp_servers.common import ServerEntry
from harness.toolbus.envelope import ToolInfo, result_from_call, tool_info_from_mcp

_MAX_LIST_PAGES = 20


class McpServerError(Exception):
    """A server could not be reached, refused auth, timed out or failed."""


class McpHttpClient:
    def __init__(self, entry: ServerEntry) -> None:
        self.entry = entry

    @property
    def name(self) -> str:
        return self.entry.name

    def _token(self) -> str:
        token = os.getenv(self.entry.token_env, "").strip()
        if not token:
            raise McpServerError(
                f"server {self.name!r}: env var {self.entry.token_env} is not set "
                "(run `cli/run.py mcp-tokens` and source the env file)")
        return token

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[Any]:
        import httpx2
        from mcp import Client
        from mcp.client.streamable_http import streamable_http_client
        from mcp.shared._httpx_utils import create_mcp_http_client

        timeout = float(self.entry.timeout_s)
        http = create_mcp_http_client(
            headers={"Authorization": f"Bearer {self._token()}"},
            timeout=httpx2.Timeout(timeout),
        )
        async with http:
            transport = streamable_http_client(self.entry.url, http_client=http,
                                               terminate_on_close=False)
            async with Client(transport, read_timeout_seconds=timeout, cache=None) as client:
                yield client

    async def list_tools(self) -> list[ToolInfo]:
        """All tools this server offers, with harness safety metadata."""
        tools: list[ToolInfo] = []
        try:
            with anyio.fail_after(self.entry.timeout_s * 2):
                async with self._session() as client:
                    cursor: str | None = None
                    for _ in range(_MAX_LIST_PAGES):
                        page = await client.list_tools(cursor=cursor)
                        tools.extend(tool_info_from_mcp(t, self.name, self.entry.tags)
                                     for t in page.tools)
                        cursor = page.next_cursor
                        if not cursor:
                            break
        except McpServerError:
            raise
        except TimeoutError:
            raise McpServerError(f"server {self.name!r}: list_tools timed out") from None
        except Exception as exc:
            raise McpServerError(f"server {self.name!r}: list_tools failed: "
                                 f"{type(exc).__name__}: {str(exc)[:200]}") from None
        return tools

    async def call_tool(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        """Call one tool; returns the standard envelope."""
        source = f"{self.name}:{tool}"
        try:
            with anyio.fail_after(self.entry.timeout_s + 5):
                async with self._session() as client:
                    result = await client.call_tool(tool, args)
        except McpServerError:
            raise
        except TimeoutError:
            raise McpServerError(f"server {self.name!r}: call to {tool!r} timed out") from None
        except Exception as exc:
            raise McpServerError(f"server {self.name!r}: call to {tool!r} failed: "
                                 f"{type(exc).__name__}: {str(exc)[:200]}") from None
        return result_from_call(result, source)
