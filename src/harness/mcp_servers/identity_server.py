"""Identity MCP server: who is this principal? (from the IAM snapshot)

Tools:
  lookup_principal  user / role / assumed-role session -> type, policies, MFA,
                    keys, privileged, trust policy (roles)
  list_principals   list users and/or roles in the snapshot

Data is as fresh as the last ingest (``snapshot_at`` is returned on every
call). Holds no AWS credentials.
"""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from harness.ingest.store import TelemetryStore
from harness.mcp_servers.common import clamp_limit, envelope, error_envelope, finding

SOURCE = "identity:iam-snapshot"
_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False,
                             idempotent_hint=True, open_world_hint=False)


def resolve_name(entity: str) -> tuple[str, str, str]:
    """Map an identifier to (lookup_key, kind_hint, session_name).

    - arn:aws:iam::ACCT:user/NAME            -> (arn, IAMUser, "")
    - arn:aws:iam::ACCT:role/PATH/NAME       -> (arn, IAMRole, "")
    - arn:aws:sts::ACCT:assumed-role/NAME/S  -> (NAME, IAMRole, S)
    - plain name                             -> (name, "", "")
    """
    e = entity.strip()
    if ":assumed-role/" in e:
        rest = e.split(":assumed-role/", 1)[1]
        role, _, session = rest.partition("/")
        return role, "IAMRole", session
    if ":user/" in e:
        return e, "IAMUser", ""
    if ":role/" in e:
        return e, "IAMRole", ""
    return e, "", ""


def _assess(meta: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if meta.get("privileged"):
        out.append(finding("Principal has a privileged managed policy attached.",
                           confidence=0.9, kind="iam",
                           policies=meta.get("attached_policies", [])))
    if meta.get("type") == "IAMUser":
        if meta.get("mfa_enabled") is False:
            out.append(finding("IAM user has no MFA device.", confidence=0.9, kind="iam"))
        active = [k for k in meta.get("access_keys", []) if k.get("status") == "Active"]
        if len(active) > 1:
            out.append(finding("IAM user has more than one active access key.",
                               confidence=0.8, kind="iam", active_keys=len(active)))
    if meta.get("inline_policies"):
        out.append(finding("Principal has inline policies.", confidence=0.6, kind="iam",
                           inline_policies=meta.get("inline_policies")))
    return out


def build(store: TelemetryStore) -> MCPServer:
    server = MCPServer(
        name="identity",
        instructions="Read-only IAM metadata from the last ingest snapshot.",
        version="1",
    )

    @server.tool(annotations=_READ_ONLY)
    def lookup_principal(entity: str) -> dict[str, Any]:
        """Describe an IAM user or role. Accepts a user/role ARN, an assumed-role
        session ARN (resolved to its role), or a plain user/role name."""
        if not entity or not entity.strip():
            return error_envelope("entity is required", source=SOURCE)
        key, kind_hint, session = resolve_name(entity)
        meta = store.get_principal(key)
        snap = store.snapshot_info()
        if meta is None:
            return envelope(
                {"entity": entity, "found": False, "lookup_key": key, "kind_hint": kind_hint,
                 "snapshot_at": snap["snapshot_at"]},
                source=SOURCE,
                findings=[finding("Principal not in the IAM snapshot (deleted, external, "
                                  "service principal, or snapshot out of date).",
                                  confidence=0.5, kind="coverage")],
            )
        return envelope(
            {"entity": entity, "found": True, "session_name": session or None,
             "principal": meta, "snapshot_at": snap["snapshot_at"]},
            source=SOURCE, findings=_assess(meta),
        )

    @server.tool(annotations=_READ_ONLY)
    def list_principals(kind: str = "", limit: int = 100) -> dict[str, Any]:
        """List principals in the IAM snapshot. kind: "IAMUser", "IAMRole", or "" for both."""
        if kind not in ("", "IAMUser", "IAMRole"):
            return error_envelope('kind must be "IAMUser", "IAMRole" or ""', source=SOURCE)
        n = clamp_limit(limit)
        rows = store.list_principals(kind=kind, limit=n + 1)
        brief = [{"arn": p.get("arn"), "name": p.get("name"), "type": p.get("type"),
                  "privileged": p.get("privileged"), "service_linked": p.get("service_linked")}
                 for p in rows[:n]]
        return envelope({"count": len(brief), "principals": brief,
                         "snapshot_at": store.snapshot_info()["snapshot_at"]},
                        source=SOURCE, truncated=len(rows) > n)

    return server
