"""trust_policy_audit: who can assume each IAM role (from the IAM snapshot)."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

_SEVERITY = ["info", "low", "medium", "high", "critical"]
_CONFIDENCE = {"info": 0.9, "low": 0.8, "medium": 0.85, "high": 0.9, "critical": 0.95}


def _as_list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _policy_doc(raw: Any) -> dict[str, Any]:
    """Trust policy as a dict (IAM may hand back URL-encoded JSON text)."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(unquote(raw))
        except ValueError:
            return {}
    return {}


def _has_external_id(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    for _op, kv in condition.items():
        if isinstance(kv, dict) and any(k.lower() == "sts:externalid" for k in kv):
            return True
    return False


def _account_of(arn: str) -> str:
    parts = str(arn).split(":")
    return parts[4] if len(parts) >= 5 and parts[4].isdigit() else ""


def _classify(kind: str, principal: str, own_account: str,
              condition: Any) -> tuple[str, str]:
    """(severity, reason) for one trusted principal."""
    if kind == "Service":
        return "info", f"AWS service {principal} may assume this role"
    if kind == "Federated":
        return "low", f"Federated identity provider {principal} may assume this role"
    if principal == "*":
        if condition:
            return "high", "Any AWS principal may assume this role (limited only by conditions)"
        return "critical", "Any AWS principal may assume this role (no conditions)"
    acct = principal if principal.isdigit() else _account_of(principal)
    if acct and own_account and acct != own_account:
        if _has_external_id(condition):
            return "medium", f"Trusted by another AWS account {acct} (ExternalId required)"
        return "high", f"Trusted by another AWS account {acct} without an ExternalId condition"
    if principal.endswith(":root") or principal.isdigit():
        return "medium", ("Trusted by this account's root: any principal in the account "
                          "with an IAM allow can assume it")
    return "info", f"Trusted by specific principal {principal}"


def run(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
    role_filter = str(args.get("role") or "").strip()
    include_service = bool(args.get("include_service_roles", False))
    min_sev = str(args.get("min_severity") or "low")
    min_rank = _SEVERITY.index(min_sev) if min_sev in _SEVERITY else 1

    roles = ctx.store.list_principals(kind="IAMRole", limit=2000)
    if role_filter:
        roles = [r for r in roles
                 if role_filter in (r.get("arn"), r.get("name"))
                 or str(r.get("arn", "")).endswith("/" + role_filter)]

    findings: list[dict[str, Any]] = []
    summary: list[dict[str, Any]] = []
    for role in roles:
        if role.get("service_linked") and not include_service:
            continue
        arn = str(role.get("arn", ""))
        own = _account_of(arn)
        doc = _policy_doc(role.get("trust_policy"))
        trusted: list[dict[str, Any]] = []

        for stmt in _as_list(doc.get("Statement")):
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            actions = [str(a) for a in _as_list(stmt.get("Action"))]
            if not any(a.lower().startswith("sts:assumerole") or a in ("*", "sts:*")
                       for a in actions):
                continue
            condition = stmt.get("Condition")
            principal = stmt.get("Principal")
            pairs: list[tuple[str, str]] = []
            if principal == "*":
                pairs.append(("AWS", "*"))
            elif isinstance(principal, dict):
                for kind, values in principal.items():
                    pairs += [(str(kind), str(v)) for v in _as_list(values)]

            for kind, value in pairs:
                severity, reason = _classify(kind, value, own, condition)
                trusted.append({"type": kind, "principal": value, "severity": severity,
                                "has_condition": bool(condition)})
                if _SEVERITY.index(severity) >= min_rank:
                    findings.append(ctx.finding(
                        f"{role.get('name')}: {reason}.",
                        confidence=_CONFIDENCE[severity], kind="trust_policy",
                        severity=severity, role=arn, principal=value, principal_type=kind,
                    ))
        summary.append({"role": arn, "name": role.get("name"), "trusted": trusted})

    findings.sort(key=lambda f: _SEVERITY.index(f["data"]["severity"]), reverse=True)
    return {
        "data": {"roles_audited": len(summary), "roles": summary[:100],
                 "snapshot_at": ctx.store.snapshot_info().get("snapshot_at")},
        "findings": findings[:100],
        "truncated": len(summary) > 100 or len(findings) > 100,
    }
