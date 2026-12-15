"""Role-chain tracer — merge AssumeRole hops into one actor.

The problem: a single human or workload shows up in CloudTrail under many
identities. They sign in, assume role A (minting a temporary key), use that key
to assume role B, and so on. Each hop looks like a separate principal. To
investigate the *actor*, you have to stitch the hops back together.

The link is the access key: an ``AssumeRole`` call is made *with* one access
key (``userIdentity.accessKeyId``) and *mints* another
(``responseElements.credentials.accessKeyId``). Hop B follows hop A when B's
calling key equals A's minted key. Following those links from a root identity
(one whose calling key was never minted by any hop) reconstructs the whole
chain as one :class:`ActorIdentity`.

This module is pure algorithm — no LLM, no I/O — and is written to survive
messy input: missing/renamed fields, null sections, duplicate events, and
cross-account hops.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class RoleHop:
    """One normalized AssumeRole hop in a chain."""

    source_identity: str      # who did the assuming (arn or key)
    source_key: str           # accessKeyId used to make the call ("" if unknown)
    role_arn: str             # role that was assumed
    session_name: str         # roleSessionName
    issued_key: str           # accessKeyId minted by the assume ("" if unknown)
    assumed_arn: str          # assumedRoleUser.arn
    event_name: str           # AssumeRole / AssumeRoleWithSAML / ...
    ts: float                 # event time (unix seconds; 0.0 if unparseable)
    event_id: str = ""


@dataclass
class ActorIdentity:
    """A single actor resolved across a chain of AssumeRole hops."""

    root_actor: str
    hops: list[RoleHop] = field(default_factory=list)
    members: list[str] = field(default_factory=list)   # every arn/key in the chain
    anomalies: list[str] = field(default_factory=list)
    depth: int = 0

_ASSUME_EVENTS = {"AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"}

# default role-chaining depth above which we flag the chain
DEFAULT_DEPTH_THRESHOLD = 3


# --------------------------------------------------------------------------- #
# Normalization
# --------------------------------------------------------------------------- #


def _get(d: Any, *keys: str, default: Any = None) -> Any:
    """Case-insensitive, defensive nested get across a few candidate keys."""
    if not isinstance(d, dict):
        return default
    lowered = {str(k).lower(): v for k, v in d.items()}
    for key in keys:
        v = lowered.get(key.lower())
        if v is not None:
            return v
    return default


def _parse_ts(raw: Any) -> float:
    """Parse an ISO-8601 time to unix seconds; 0.0 if unparseable."""
    if not raw:
        return 0.0
    s = str(raw).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return 0.0


def _account_of(arn: str) -> str:
    """Extract the 12-digit account id from an ARN, or '' if absent."""
    parts = str(arn).split(":")
    # arn:partition:service:region:account-id:resource
    if len(parts) >= 5 and parts[4].isdigit():
        return parts[4]
    return ""


def normalize_event(raw: dict[str, Any]) -> RoleHop | None:
    """Normalize one CloudTrail record into a :class:`RoleHop`.

    Returns None if the record is not an AssumeRole-family event. Tolerates
    missing sections (``responseElements`` is often absent on failures) by
    leaving the corresponding fields empty.
    """
    if not isinstance(raw, dict):
        return None
    event_name = str(_get(raw, "eventName", "event_name", default="")) or ""
    if event_name not in _ASSUME_EVENTS:
        return None

    user_identity = _get(raw, "userIdentity", "user_identity", default={}) or {}
    req = _get(raw, "requestParameters", "request_parameters", default={}) or {}
    resp = _get(raw, "responseElements", "response_elements", default={}) or {}

    # who made the call, and with which key
    source_identity = str(_get(user_identity, "arn", default="")) or ""
    source_key = str(_get(user_identity, "accessKeyId", "access_key_id", default="")) or ""

    # what was assumed
    role_arn = str(_get(req, "roleArn", "role_arn", default="")) or ""
    session_name = str(_get(req, "roleSessionName", "role_session_name", default="")) or ""

    # what was minted
    creds = _get(resp, "credentials", default={}) or {}
    issued_key = str(_get(creds, "accessKeyId", "access_key_id", default="")) or ""
    assumed_role_user = _get(resp, "assumedRoleUser", "assumed_role_user", default={}) or {}
    assumed_arn = str(_get(assumed_role_user, "arn", default="")) or ""

    return RoleHop(
        source_identity=source_identity,
        source_key=source_key,
        role_arn=role_arn,
        session_name=session_name,
        issued_key=issued_key,
        assumed_arn=assumed_arn,
        event_name=event_name,
        ts=_parse_ts(_get(raw, "eventTime", "event_time")),
        event_id=str(_get(raw, "eventID", "event_id", default="")) or "",
    )


def normalize_events(raw_events: list[dict[str, Any]]) -> list[RoleHop]:
    """Normalize and de-duplicate a batch of records into hops (time-ordered)."""
    hops: list[RoleHop] = []
    seen_ids: set[str] = set()
    for raw in raw_events or []:
        hop = normalize_event(raw)
        if hop is None:
            continue
        # de-dupe on eventID when present; otherwise on the full tuple
        key = hop.event_id or f"{hop.source_key}|{hop.role_arn}|{hop.ts}|{hop.issued_key}"
        if key in seen_ids:
            continue
        seen_ids.add(key)
        hops.append(hop)
    hops.sort(key=lambda h: h.ts)
    return hops


# --------------------------------------------------------------------------- #
# Chain construction
# --------------------------------------------------------------------------- #


def _build_indexes(
    hops: list[RoleHop],
) -> tuple[dict[str, list[RoleHop]], set[str]]:
    """Index hops by calling key, and collect every minted key.

    Returns ``(by_source_key, minted_keys)``.
    """
    by_source_key: dict[str, list[RoleHop]] = {}
    minted_keys: set[str] = set()
    for hop in hops:
        if hop.source_key:
            by_source_key.setdefault(hop.source_key, []).append(hop)
        if hop.issued_key:
            minted_keys.add(hop.issued_key)
    return by_source_key, minted_keys


def _marker(hop: RoleHop) -> str:
    """Stable identity for a hop (eventID if present, else object id)."""
    return hop.event_id or f"obj:{id(hop)}"


def _root_source_keys(hops: list[RoleHop], minted_keys: set[str]) -> list[str]:
    """Distinct calling keys that start a chain (never minted within the batch)."""
    seen: set[str] = set()
    roots: list[str] = []
    for hop in hops:
        if not hop.source_key or hop.source_key in minted_keys:
            continue  # empty key, or a continuation — not a root
        if hop.source_key in seen:
            continue
        seen.add(hop.source_key)
        roots.append(hop.source_key)
    return roots


def _walk(
    seeds: list[RoleHop],
    root_actor: str,
    by_source_key: dict[str, list[RoleHop]],
    depth_threshold: int,
    attached: set[str],
) -> ActorIdentity:
    """Merge every hop reachable from ``seeds`` into one actor identity.

    ``seeds`` are the hops made with the root's calling key (there can be
    several — one root key may branch into multiple roles). Links are followed
    minted-key → calling-key, breadth-first. Cycles, cross-account hops, and
    excessive depth are recorded as anomalies.
    """
    identity = ActorIdentity(root_actor=root_actor or "(unknown origin)")
    members: list[str] = []
    seen_members: set[str] = set()

    def remember(value: str) -> None:
        if value and value not in seen_members:
            seen_members.add(value)
            members.append(value)

    queue: list[tuple[RoleHop, int]] = [(h, 1) for h in seeds]
    processed: set[str] = set()
    expanded_keys: set[str] = set()
    max_depth = 0
    anomalies: list[str] = []

    while queue:
        hop, depth = queue.pop(0)
        m = _marker(hop)
        if m in processed:
            continue
        processed.add(m)
        attached.add(m)

        identity.hops.append(hop)
        max_depth = max(max_depth, depth)
        remember(hop.source_identity)
        remember(hop.source_key)
        remember(hop.role_arn)
        remember(hop.assumed_arn)
        remember(hop.issued_key)

        src_acct = _account_of(hop.source_identity)
        dst_acct = _account_of(hop.role_arn)
        if src_acct and dst_acct and src_acct != dst_acct:
            anomalies.append(
                f"Cross-account hop: {src_acct} → {dst_acct} via {hop.role_arn or '(role)'}"
            )

        if not hop.issued_key:
            continue
        if hop.issued_key in expanded_keys:
            anomalies.append(
                f"Cycle detected at minted key {_mask(hop.issued_key)} "
                f"(role {hop.role_arn or '(unknown)'})"
            )
            continue
        expanded_keys.add(hop.issued_key)
        for nxt in by_source_key.get(hop.issued_key, []):
            if _marker(nxt) not in processed:
                queue.append((nxt, depth + 1))

    if max_depth >= depth_threshold:
        anomalies.append(f"Deep role chaining: {max_depth} hops (threshold {depth_threshold})")

    # order hops by time for a readable chain
    identity.hops.sort(key=lambda h: h.ts)
    identity.members = members
    identity.depth = max_depth
    identity.anomalies = _dedupe(anomalies)
    return identity


def build_chains(
    hops: list[RoleHop],
    depth_threshold: int = DEFAULT_DEPTH_THRESHOLD,
) -> list[ActorIdentity]:
    """Resolve all hops into one :class:`ActorIdentity` per root actor."""
    by_source_key, minted_keys = _build_indexes(hops)
    attached: set[str] = set()
    identities: list[ActorIdentity] = []

    # 1. chains that start from a real root calling key
    for root_key in _root_source_keys(hops, minted_keys):
        seeds = by_source_key.get(root_key, [])
        if not seeds:
            continue
        root_actor = next((s.source_identity for s in seeds if s.source_identity), root_key)
        identities.append(_walk(seeds, root_actor, by_source_key, depth_threshold, attached))

    # 2. hops whose calling key is unknown (e.g. federated, no accessKeyId):
    #    each is its own single-hop origin
    for hop in hops:
        if hop.source_key or _marker(hop) in attached:
            continue
        identities.append(
            _walk([hop], hop.source_identity or "(federated)", by_source_key, depth_threshold, attached)
        )

    # 3. anything still unattached has no root in this data — a self-contained
    #    cycle or a chain missing its origin events
    for hop in hops:
        if _marker(hop) in attached:
            continue
        seeds = by_source_key.get(hop.source_key, [hop]) if hop.source_key else [hop]
        ident = _walk(
            seeds, hop.source_identity or hop.source_key or "(orphan)",
            by_source_key, depth_threshold, attached,
        )
        ident.anomalies = _dedupe(
            ident.anomalies
            + [
                "No root identity in data: calling keys reference credentials not "
                "originated here (possible cycle or missing origin events)."
            ]
        )
        identities.append(ident)

    return identities


def trace_actor(
    raw_events: list[dict[str, Any]],
    focus: str | None = None,
    depth_threshold: int = DEFAULT_DEPTH_THRESHOLD,
) -> ActorIdentity | None:
    """Resolve the actor chain that contains ``focus``.

    ``focus`` may be any identifier appearing in the chain: an ARN, access key,
    role ARN, session name, or assumed-role ARN. Returns the merged
    :class:`ActorIdentity`, or None if nothing matches. With ``focus=None``,
    returns the largest resolved chain (by hop count), or None if there are no
    AssumeRole events.
    """
    hops = normalize_events(raw_events)
    if not hops:
        return None
    identities = build_chains(hops, depth_threshold=depth_threshold)
    if not identities:
        return None

    if focus is None:
        return max(identities, key=lambda i: len(i.hops))

    for identity in identities:
        if _mentions(identity, focus):
            return identity
    return None


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _mentions(identity: ActorIdentity, focus: str) -> bool:
    if focus in identity.members or focus == identity.root_actor:
        return True
    for hop in identity.hops:
        if focus in (
            hop.source_identity,
            hop.source_key,
            hop.role_arn,
            hop.session_name,
            hop.assumed_arn,
            hop.issued_key,
        ):
            return True
    return False


def _mask(key: str) -> str:
    """Mask an access key for display (keep prefix + last 4)."""
    if len(key) <= 8:
        return key
    return f"{key[:4]}…{key[-4:]}"


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for it in items:
        if it and it not in seen:
            seen.add(it)
            out.append(it)
    return out
