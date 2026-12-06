"""Live AWS telemetry loader — fills a ``TelemetryServer`` from real CloudTrail.

The SOC agents never talk to AWS directly. This module:

1. Assumes the lab's **read-only harness role** (``soc-lab-harness-readonly``).
   That role can only read CloudTrail / IAM metadata / logs; it cannot write.
   It is the cloud equivalent of the host scope fence, and this loader refuses
   to run without it (no falling back to the caller's own admin credentials).
2. Pulls a **bounded** window of CloudTrail management events per region
   (``max_events_per_region`` cap, ``lookback_hours`` window, LookupEvents is
   also server-throttled at ~2 TPS).
3. Normalizes events to the flat shape the investigator reads, while keeping
   the CloudTrail sections the role-chain tracer needs (``userIdentity``,
   ``requestParameters``, ``responseElements``). Session tokens are stripped.
4. Builds per-principal **baselines** from the older part of the window and
   **IAM metadata** for every principal seen.
5. Derives **alerts** from the same detections the lab's CloudWatch metric
   filters use (see ``cloud-lab/detections.tf``).

The result is an ordinary ``TelemetryServer``, so the investigator code path is
identical for sample data and real AWS.
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from harness.mcp.telemetry_server import TelemetryServer

# Mirrors cloud-lab/detections.tf: eventName -> (rule, severity)
DETECTIONS: dict[str, tuple[str, str]] = {
    "CreateAccessKey": ("iam-access-key-created", "medium"),
    "AssumeRole": ("sts-assume-role", "low"),
    "GetParameter": ("ssm-secret-read", "medium"),
    "PutUserPolicy": ("iam-inline-policy-written", "high"),
}

_PRIVILEGED_POLICIES = {"AdministratorAccess", "IAMFullAccess", "PowerUserAccess"}
_HARD_MAX_EVENTS_PER_REGION = 2000


class AwsTelemetryError(RuntimeError):
    """Raised when the live loader cannot safely obtain telemetry."""


@dataclass
class AwsTelemetryConfig:
    harness_role_arn: str
    regions: list[str] = field(default_factory=lambda: ["us-east-1"])
    lookback_hours: int = 24
    baseline_split_hours: int = 2      # events older than this feed the baseline
    max_events_per_region: int = 500
    external_id: str = ""
    session_name: str = "soc-harness"

    def __post_init__(self) -> None:
        if ":role/" not in self.harness_role_arn:
            raise AwsTelemetryError(
                "harness_role_arn must be the lab's read-only role ARN "
                "(terraform output harness_role_arn)."
            )
        if not self.regions:
            raise AwsTelemetryError("at least one region is required")
        self.lookback_hours = max(1, min(int(self.lookback_hours), 24 * 90))
        self.max_events_per_region = max(
            1, min(int(self.max_events_per_region), _HARD_MAX_EVENTS_PER_REGION)
        )


# --------------------------------------------------------------------------- #
# Session: always through the read-only harness role
# --------------------------------------------------------------------------- #


def assume_harness_session(cfg: AwsTelemetryConfig, base_session: Any | None = None) -> Any:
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
        raise AwsTelemetryError(f"could not assume harness role: {exc}") from exc
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


# --------------------------------------------------------------------------- #
# CloudTrail
# --------------------------------------------------------------------------- #


def fetch_cloudtrail(session: Any, cfg: AwsTelemetryConfig) -> list[dict[str, Any]]:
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
    """Turn one LookupEvents item into the harness event shape."""
    try:
        raw = json.loads(item.get("CloudTrailEvent") or "{}")
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None

    ui = raw.get("userIdentity") or {}
    principal = str(ui.get("arn") or ui.get("principalId") or ui.get("type") or "")
    resp = _strip_secrets(raw.get("responseElements"))

    return {
        "eventId": str(raw.get("eventID") or item.get("EventId") or ""),
        "eventID": str(raw.get("eventID") or item.get("EventId") or ""),
        "eventTime": str(raw.get("eventTime") or ""),
        "eventName": str(raw.get("eventName") or item.get("EventName") or ""),
        "eventSource": str(raw.get("eventSource") or ""),
        "principal": principal,
        "principalType": str(ui.get("type") or ""),
        "accessKeyId": str(ui.get("accessKeyId") or ""),
        "sourceIP": str(raw.get("sourceIPAddress") or ""),
        "userAgent": str(raw.get("userAgent") or "")[:200],
        "awsRegion": str(raw.get("awsRegion") or ""),
        "errorCode": str(raw.get("errorCode") or ""),
        "readOnly": bool(raw.get("readOnly", False)),
        # kept for the role-chain tracer
        "userIdentity": _strip_secrets(ui),
        "requestParameters": raw.get("requestParameters") or {},
        "responseElements": resp or {},
    }


def _strip_secrets(obj: Any) -> Any:
    """Drop session tokens / secret keys anywhere in a CloudTrail section."""
    if isinstance(obj, dict):
        return {
            k: _strip_secrets(v)
            for k, v in obj.items()
            if k not in ("sessionToken", "secretAccessKey", "SessionToken", "SecretAccessKey")
        }
    if isinstance(obj, list):
        return [_strip_secrets(v) for v in obj]
    return obj


# --------------------------------------------------------------------------- #
# Baselines
# --------------------------------------------------------------------------- #


def build_baselines(
    events: list[dict[str, Any]], split_hours: int
) -> dict[str, dict[str, Any]]:
    """Per-principal normal-activity profile from events older than the split.

    A principal with no history before the split gets no baseline (the
    investigator then reports activity without baseline comparison).
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=split_hours)
    hist: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        ts = _parse(ev.get("eventTime", ""))
        if ts is not None and ts < cutoff and ev.get("principal"):
            hist[ev["principal"]].append(ev)

    baselines: dict[str, dict[str, Any]] = {}
    for principal, evs in hist.items():
        hours = sorted({t.hour for t in (_parse(e["eventTime"]) for e in evs) if t})
        days = max(1, len({e["eventTime"][:10] for e in evs}))
        baselines[principal] = {
            "typical_regions": sorted({e["awsRegion"] for e in evs if e["awsRegion"]}),
            "typical_source_ips": sorted({e["sourceIP"] for e in evs if e["sourceIP"]}),
            "typical_event_names": [n for n, _ in Counter(e["eventName"] for e in evs).most_common(15)],
            "typical_hours_utc": hours,
            "avg_events_per_day": round(len(evs) / days, 1),
            "sample_size": len(evs),
        }
    return baselines


# --------------------------------------------------------------------------- #
# IAM metadata
# --------------------------------------------------------------------------- #


def build_iam(session: Any, principals: set[str]) -> dict[str, dict[str, Any]]:
    """IAM metadata for IAM users and roles (incl. assumed-role sessions)."""
    iam = session.client("iam")
    out: dict[str, dict[str, Any]] = {}
    for arn in sorted(principals):
        try:
            meta = _iam_for(iam, arn)
        except Exception as exc:  # AccessDenied, deleted principal, etc.
            meta = {"type": "unknown", "lookup_error": f"{type(exc).__name__}: {exc}"[:300]}
        if meta is not None:
            out[arn] = meta
    return out


def _iam_for(iam: Any, arn: str) -> dict[str, Any] | None:
    if ":user/" in arn:
        name = arn.rsplit("/", 1)[-1]
        user = iam.get_user(UserName=name)["User"]
        attached = [p["PolicyName"] for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]]
        inline = iam.list_user_policies(UserName=name)["PolicyNames"]
        mfa = iam.list_mfa_devices(UserName=name)["MFADevices"]
        keys = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
        return {
            "type": "IAMUser",
            "created": str(user.get("CreateDate", "")),
            "attached_policies": attached,
            "inline_policies": inline,
            "privileged": bool(_PRIVILEGED_POLICIES & set(attached)),
            "mfa_enabled": bool(mfa),
            "active_access_keys": sum(1 for k in keys if k.get("Status") == "Active"),
        }
    role_name = None
    if ":role/" in arn:
        role_name = arn.rsplit("/", 1)[-1]
    elif ":assumed-role/" in arn:
        role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    if role_name:
        role = iam.get_role(RoleName=role_name)["Role"]
        attached = [p["PolicyName"] for p in iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]]
        return {
            "type": "AssumedRole" if ":assumed-role/" in arn else "IAMRole",
            "role_name": role_name,
            "created": str(role.get("CreateDate", "")),
            "attached_policies": attached,
            "privileged": bool(_PRIVILEGED_POLICIES & set(attached)),
        }
    return None  # root, service principals, etc.


# --------------------------------------------------------------------------- #
# Alerts (same rules as the lab's CloudWatch metric filters)
# --------------------------------------------------------------------------- #


def derive_alerts(
    events: list[dict[str, Any]], ignore_principals: set[str] | None = None
) -> list[dict[str, Any]]:
    """One alert per (rule, principal), carrying that principal's matching events."""
    ignore = ignore_principals or set()
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        det = DETECTIONS.get(ev.get("eventName", ""))
        if not det or ev.get("principal") in ignore:
            continue
        # the harness's own AssumeRole into the read-only role is not an incident
        if ev.get("eventName") == "AssumeRole" and "harness-readonly" in json.dumps(
            ev.get("requestParameters") or {}
        ):
            continue
        grouped[(det[0], ev.get("principal", ""))].append(ev)

    alerts = []
    for (rule, principal), evs in grouped.items():
        severity = next(s for r, s in DETECTIONS.values() if r == rule)
        if any(e.get("errorCode") for e in evs) and severity in ("low", "medium"):
            severity = "high"  # denied sensitive calls look like probing
        alerts.append({
            "rule": rule,
            "severity": severity,
            "entity": principal,
            "source": "cloudtrail",
            "alert_id": f"{rule}:{evs[-1]['eventId']}",
            "description": f"{len(evs)} x {evs[0]['eventName']} by {principal}",
            "events": evs[-20:],
        })
    alerts.sort(key=lambda a: ("info", "low", "medium", "high", "critical").index(a["severity"]),
                reverse=True)
    return alerts


# --------------------------------------------------------------------------- #
# One call to build everything
# --------------------------------------------------------------------------- #


def load_live(
    cfg: AwsTelemetryConfig, base_session: Any | None = None
) -> tuple[TelemetryServer, list[dict[str, Any]]]:
    """Assume the harness role, pull telemetry, return (server, alerts)."""
    session = assume_harness_session(cfg, base_session)
    events = fetch_cloudtrail(session, cfg)
    principals = {e["principal"] for e in events if e.get("principal", "").startswith("arn:")}
    server = TelemetryServer(
        events=events,
        baselines=build_baselines(events, cfg.baseline_split_hours),
        iam=build_iam(session, principals),
    )
    return server, derive_alerts(events)


def _parse(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
