"""Harness MCP tool servers (Streamable HTTP, loopback, bearer token).

Each module exposes ``build(store) -> MCPServer``; ``common.serve_many`` runs
the ones listed in ``config/mcp_servers.yaml``.
"""
