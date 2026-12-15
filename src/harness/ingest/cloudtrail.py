"""Ingest job: real AWS telemetry -> the local telemetry store.

This is the ONLY code that talks to AWS for telemetry. It:

1. Assumes the lab's **read-only harness role** and refuses to run with
   anything else (never the operator's admin key directly).
2. Pulls a **bounded** window of CloudTrail management events per region
   (``max_events_per_region`` cap, LookupEvents throttled to stay under 2 TPS).
3. Normalizes events and strips session tokens / secret keys.
4. Takes an **IAM snapshot** (users and roles with their policies, MFA and
   keys), so the tool servers never need AWS credentials.
5. Writes everything to the SQLite store and records the run.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from harness.ingest.store import TelemetryStore

_HARD_MAX_EVENTS_PER_REGION = 2000
_HARD_MAX_PRINCIPALS = 1000
_PRIVILEGED_POLICIES = {"AdministratorAccess", "IAMFullAccess", "PowerUserAccess"}
_SECRET_KEYS = {"sessionToken", "secretAccessKey", "SessionToken", "SecretAccessKey"}


class IngestError(RuntimeError):
    """Raised when ingest cannot safely obtain telemetry."""


@dataclass
class IngestConfig:
    harness_role_arn: str
    # Mumbai is home; IAM/STS global events are recorded in us-east-1, so read both.
    regions: list[str] = field(default_factory=lambda: ["ap-south-1", "us-east-1"])
    lookback_hours: int = 24
    max_events_per_region: int = 500
    external_id: str = ""
    session_name: str = "soc-harness-ingest"
    snapshot_iam: bool = True

    def __post_init__(self) -> None:
        if ":role/" not in self.harness_role_arn:
            raise IngestError(
                "harness_role_arn must be the lab's read-only role ARN "
                "(terraform output harness_role_arn)"
            )
        self.regions = [r.strip() for r in self.regions if r and r.strip()]
        if not self.regions:
            raise IngestError("at least one region is required")
        self.lookback_hours = max(1, min(int(self.lookback_hours), 24 * 90))
        self.max_events_per_region = max(
            1, min(int(self.max_events_per_region), _HARD_MAX_EVENTS_PER_REGION)
        )


# --------------------------------------------------------------------------- #
# Session
# --------------------------------------------------------------------------- #


def assume_harness_session(cfg: IngestConfig, base_session: Any | None = None) -> Any:
    """Return a boto3 Session running as the read-only harness role."""
    import boto3

    base = base_session or boto3.Session()
    params: dict[str, Any] = {
        "RoleArn": cfg.harness_role_arn,
        "RoleSessionName": cfg.session_name,
        "DurationSeconds": 3600,
    }
    if cfg.external_id:
        params["ExternalId"] = cfg.external_id
    try:
        creds = base.client("sts").assume_role(**params)["Credentials"]
    except Exception as exc:
        raise IngestError(f"could not assume harness role: {type(exc).__name__}: {exc}") from exc
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


# --------------------------------------------------------------------------- #
# CloudTrail
# --------------------------------------------------------------------------- #


def fetch_cloudtrail(session: Any, cfg: IngestConfig) -> list[dict[str, Any]]:
    """Bounded LookupEvents across the configured regions, normalized."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=cfg.lookback_hours)
    out: list[dict[str, Any]] = []
    seen: set[str] = set()

    for region in cfg.regions:
        ct = session.client("cloudtrail", region_name=region)
        token: str | None = None
        fetched = 0
        while fetched < cfg.max_events_per_region:
            kwargs: dict[str, Any] = {
                "StartTime": start,
                "EndTime": end,
                "MaxResults": min(50, cfg.max_events_per_region - fetched),
            }
            if token:
                kwargs["NextToken"] = token
            resp = ct.lookup_events(**kwargs)
            for item in resp.get("Events", []):
                fetched += 1
                ev = normalize_cloudtrail(item)
                if ev and ev["eventId"] not in seen:
                    seen.add(ev["eventId"])
                    out.append(ev)
            token = resp.get("NextToken")
            if not token:
                break
            time.sleep(0.5)  # stay under the LookupEvents 2 TPS throttle

    out.sort(key=lambda e: e["eventTime"])
    return out


def normalize_cloudtrail(item: dict[str, Any]) -> dict[str, Any] | None:
    """Turn one LookupEvents item into the harness event shape.

    Flat fields are what the tools filter on; ``userIdentity``,
    ``requestParameters`` and ``responseElements`` are kept for role tracing.
    """
    try:
        raw = json.loads(item.get("CloudTrailEvent") or "{}")
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None

    ui = raw.get("userIdentity") or {}
    principal = str(ui.get("arn") or ui.get("principalId") or ui.get("type") or "")
    event_id = str(raw.get("eventID") or item.get("EventId") or "")
    if not event_id:
        return None

    return {
        "eventId": event_id,
        "eventID": event_id,
        "eventTime": _iso(str(raw.get("eventTime") or "")),
        "eventName": str(raw.get("eventName") or item.get("EventName") or ""),
        "eventSource": str(raw.get("eventSource") or ""),
        "principal": principal,
        "principalType": str(ui.get("type") or ""),
        "accessKeyId": str(ui.get("accessKeyId") or ""),
        "sourceIP": str(raw.get("sourceIPAddress") or ""),
        "userAgent": str(raw.get("userAgent") or "")[:200],
        "awsRegion": str(raw.get("awsRegion") or ""),
        "errorCode": str(raw.get("errorCode") or ""),
        "errorMessage": str(raw.get("errorMessage") or "")[:300],
        "readOnly": bool(raw.get("readOnly", False)),
        # eventType / additionalEventData are used by Sigma rules (e.g. root usage
        # excludes AwsServiceEvent; console login checks MFAUsed).
        "eventType": str(raw.get("eventType") or ""),
        "userIdentity": strip_secrets(ui),
        "requestParameters": strip_secrets(raw.get("requestParameters") or {}),
        "responseElements": strip_secrets(raw.get("responseElements") or {}),
        "additionalEventData": strip_secrets(raw.get("additionalEventData") or {}),
    }


def strip_secrets(obj: Any) -> Any:
    """Drop session tokens / secret keys anywhere in a CloudTrail section."""
    if isinstance(obj, dict):
        return {k: strip_secrets(v) for k, v in obj.items() if k not in _SECRET_KEYS}
    if isinstance(obj, list):
        return [strip_secrets(v) for v in obj]
    return obj


def _iso(ts: str) -> str:
    """Normalize to 'YYYY-MM-DDTHH:MM:SSZ' so string comparison == time order."""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return ts
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# IAM snapshot
# --------------------------------------------------------------------------- #


def snapshot_iam(session: Any) -> list[dict[str, Any]]:
    """Metadata for every IAM user and role (bounded)."""
    iam = session.client("iam")
    out: list[dict[str, Any]] = []

    for page in iam.get_paginator("list_users").paginate():
        for u in page.get("Users", []):
            if len(out) >= _HARD_MAX_PRINCIPALS:
                return out
            out.append(_user_meta(iam, u))

    for page in iam.get_paginator("list_roles").paginate():
        for r in page.get("Roles", []):
            if len(out) >= _HARD_MAX_PRINCIPALS:
                return out
            out.append(_role_meta(iam, r))
    return out


def _user_meta(iam: Any, u: dict[str, Any]) -> dict[str, Any]:
    name = u["UserName"]
    meta: dict[str, Any] = {
        "arn": u["Arn"], "name": name, "type": "IAMUser",
        "created": str(u.get("CreateDate", "")),
        "password_last_used": str(u.get("PasswordLastUsed", "") or ""),
    }
    try:
        attached = [p["PolicyName"] for p in
                    iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]]
        keys = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
        meta.update(
            attached_policies=attached,
            inline_policies=iam.list_user_policies(UserName=name)["PolicyNames"],
            mfa_enabled=bool(iam.list_mfa_devices(UserName=name)["MFADevices"]),
            access_keys=[
                {"id_suffix": str(k.get("AccessKeyId", ""))[-4:], "status": k.get("Status"),
                 "created": str(k.get("CreateDate", ""))}
                for k in keys
            ],
            privileged=bool(_PRIVILEGED_POLICIES & set(attached)),
        )
    except Exception as exc:
        meta["lookup_error"] = f"{type(exc).__name__}: {exc}"[:300]
    return meta


def _role_meta(iam: Any, r: dict[str, Any]) -> dict[str, Any]:
    name = r["RoleName"]
    meta: dict[str, Any] = {
        "arn": r["Arn"], "name": name, "type": "IAMRole",
        "path": r.get("Path", "/"),
        "created": str(r.get("CreateDate", "")),
        "description": str(r.get("Description", "") or "")[:300],
        "trust_policy": r.get("AssumeRolePolicyDocument") or {},
        "service_linked": str(r.get("Path", "")).startswith("/aws-service-role/"),
    }
    try:
        attached = [p["PolicyName"] for p in
                    iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]]
        meta.update(attached_policies=attached,
                    privileged=bool(_PRIVILEGED_POLICIES & set(attached)))
    except Exception as exc:
        meta["lookup_error"] = f"{type(exc).__name__}: {exc}"[:300]
    return meta


# --------------------------------------------------------------------------- #
# The job
# --------------------------------------------------------------------------- #


def run_ingest(
    cfg: IngestConfig, store_path: str | Path, base_session: Any | None = None
) -> dict[str, Any]:
    """Run one ingest. Returns a summary dict."""
    from harness.db import database_url

    store = TelemetryStore(database_url() or store_path, read_only=False)
    run_id = store.start_run(cfg.regions, cfg.lookback_hours)
    fetched = new = principals = 0
    try:
        session = assume_harness_session(cfg, base_session)
        events = fetch_cloudtrail(session, cfg)
        fetched = len(events)
        new = store.upsert_events(events)
        if cfg.snapshot_iam:
            principals = store.replace_principals(snapshot_iam(session))
    except Exception as exc:
        store.finish_run(run_id, fetched=fetched, new=new, principals=principals,
                         status="error", note=f"{type(exc).__name__}: {exc}")
        if isinstance(exc, IngestError):
            raise
        raise IngestError(f"ingest failed: {type(exc).__name__}: {exc}") from exc
    store.finish_run(run_id, fetched=fetched, new=new, principals=principals)
    return {"run_id": run_id, "events_fetched": fetched, "events_new": new,
            "principals": principals, "store": str(store.path)}
