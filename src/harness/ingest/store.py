"""Telemetry store: the one place ingested data lives (SQLite file or Postgres).

- The **ingest job** opens it writable and upserts events + an IAM snapshot.
- The **MCP tool servers** open it **read-only** (SQLite ``mode=ro``, or a
  read-only Postgres session) and never write. Each query uses its own short-lived
  connection, so servers are safe to call from multiple threads.
- The target is a file path (SQLite) or a ``postgresql://`` URL; see ``harness.db``.

Tables:
  events      one row per CloudTrail event (indexed columns + full normalized JSON)
  principals  IAM snapshot: users and roles with their metadata
  ingest_runs history of ingest runs (when, window, counts)

SQL is written once with ``?`` placeholders; ``harness.db`` adapts it per backend.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from harness.db import Conn, Database, is_postgres, loads

HARD_ROW_CAP = 2000   # no single store query returns more than this

_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id       TEXT PRIMARY KEY,
    event_time     TEXT NOT NULL,
    event_name     TEXT NOT NULL,
    event_source   TEXT,
    principal      TEXT,
    principal_type TEXT,
    access_key_id  TEXT,
    source_ip      TEXT,
    aws_region     TEXT,
    error_code     TEXT,
    read_only      INTEGER,
    doc            TEXT NOT NULL,
    ingested_at    REAL NOT NULL,
    target_role    TEXT             -- role ARN an AssumeRole* call asked for (requestParameters.roleArn)
);
CREATE INDEX IF NOT EXISTS ix_events_time      ON events(event_time);
CREATE INDEX IF NOT EXISTS ix_events_principal ON events(principal);
CREATE INDEX IF NOT EXISTS ix_events_name      ON events(event_name);
CREATE INDEX IF NOT EXISTS ix_events_key       ON events(access_key_id);

CREATE TABLE IF NOT EXISTS principals (
    arn         TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,          -- IAMUser | IAMRole
    doc         TEXT NOT NULL,
    snapshot_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_principals_name ON principals(name);

CREATE TABLE IF NOT EXISTS ingest_runs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at     REAL NOT NULL,
    finished_at    REAL,
    regions        TEXT,
    lookback_hours INTEGER,
    events_fetched INTEGER,
    events_new     INTEGER,
    principals     INTEGER,
    status         TEXT,
    note           TEXT
);
"""

_PG_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS events (
        event_id       TEXT PRIMARY KEY,
        event_time     TEXT NOT NULL,
        event_name     TEXT NOT NULL,
        event_source   TEXT,
        principal      TEXT,
        principal_type TEXT,
        access_key_id  TEXT,
        source_ip      TEXT,
        aws_region     TEXT,
        error_code     TEXT,
        read_only      INTEGER,
        doc            JSONB NOT NULL,
        ingested_at    DOUBLE PRECISION NOT NULL,
        target_role    TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS ix_events_time        ON events(event_time)",
    "CREATE INDEX IF NOT EXISTS ix_events_principal   ON events(principal)",
    "CREATE INDEX IF NOT EXISTS ix_events_name        ON events(event_name)",
    "CREATE INDEX IF NOT EXISTS ix_events_key         ON events(access_key_id)",
    "CREATE INDEX IF NOT EXISTS ix_events_target_role ON events(target_role)",
    """CREATE TABLE IF NOT EXISTS principals (
        arn         TEXT PRIMARY KEY,
        name        TEXT NOT NULL,
        kind        TEXT NOT NULL,
        doc         JSONB NOT NULL,
        snapshot_at DOUBLE PRECISION NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_principals_name ON principals(name)",
    """CREATE TABLE IF NOT EXISTS ingest_runs (
        id             BIGSERIAL PRIMARY KEY,
        started_at     DOUBLE PRECISION NOT NULL,
        finished_at    DOUBLE PRECISION,
        regions        TEXT,
        lookback_hours INTEGER,
        events_fetched INTEGER,
        events_new     INTEGER,
        principals     INTEGER,
        status         TEXT,
        note           TEXT
    )""",
]


@dataclass(frozen=True)
class EventFilter:
    """Filters for :meth:`TelemetryStore.query_events`. Empty values are ignored."""

    entity: str = ""          # principal ARN, access key id, or substring of the ARN
    event_name: str = ""
    source_ip: str = ""
    region: str = ""
    error_only: bool = False
    since: str = ""           # ISO-8601, inclusive
    until: str = ""           # ISO-8601, exclusive
    name_prefix: str = ""     # e.g. "AssumeRole" matches AssumeRole, AssumeRoleWithSAML, ...
    # Also match ``entity`` against the role an AssumeRole* call targeted, so a
    # role name finds the events where someone (or some service) assumed it.
    # Off by default: baselines and stats must only count what the entity itself did.
    include_target_role: bool = False


class TelemetryStore:
    """Thin, bounded access layer over the SQLite file or Postgres database."""

    def __init__(self, target: str | Path, read_only: bool = True) -> None:
        self.read_only = read_only
        self.postgres = is_postgres(target)
        if not self.postgres and read_only and not Path(target).is_file():
            raise FileNotFoundError(
                f"telemetry store not found: {target} (run `cli/run.py ingest` first)"
            )
        if not self.postgres and not read_only:
            Path(target).parent.mkdir(parents=True, exist_ok=True)
        self._db = Database(target, read_only=read_only)
        self.path = self._db.path           # None for Postgres
        if not read_only:
            self._db.run_schema(sqlite=_SQLITE_SCHEMA, postgres=_PG_SCHEMA)
            if not self.postgres:
                with self._db.connect() as c:
                    _migrate(c)
        # A read-only SQLite store written by an older ingest has no target_role column:
        # fall back to reading the role ARN out of the stored JSON (slower, same result).
        self._target_role_expr = "target_role"
        if not self.postgres:
            with self._db.connect() as c:
                cols = {r["name"] for r in c.execute("PRAGMA table_info(events)")}
            if "target_role" not in cols:
                self._target_role_expr = "json_extract(doc, '$.requestParameters.roleArn')"

    def _conn(self):
        return self._db.connect()

    def close(self) -> None:
        self._db.close()

    def _require_writable(self) -> None:
        if self.read_only:
            raise PermissionError("store opened read-only")

    # ---- writes (ingest only) -----------------------------------------------

    def upsert_events(self, events: list[dict[str, Any]]) -> int:
        """Insert new events; refresh the stored document of ones already present
        (CloudTrail events never change, but a newer ingest may keep more fields).
        Returns how many were new."""
        self._require_writable()
        now = time.time()
        rows = [
            (
                e["eventId"], e.get("eventTime", ""), e.get("eventName", ""),
                e.get("eventSource", ""), e.get("principal", ""), e.get("principalType", ""),
                e.get("accessKeyId", ""), e.get("sourceIP", ""), e.get("awsRegion", ""),
                e.get("errorCode", ""), 1 if e.get("readOnly") else 0,
                json.dumps(e, default=str), now, _target_role(e),
            )
            for e in events
            if e.get("eventId")
        ]
        ids = list(dict.fromkeys(r[0] for r in rows))
        existing: set[str] = set()
        with self._conn() as c:
            for i in range(0, len(ids), 500):      # stay under SQLite's variable limit
                chunk = ids[i:i + 500]
                existing.update(r["event_id"] for r in c.execute(
                    f"SELECT event_id FROM events WHERE event_id IN ({','.join('?' * len(chunk))})",
                    chunk))
            c.executemany(
                "INSERT INTO events (event_id, event_time, event_name, event_source, "
                "principal, principal_type, access_key_id, source_ip, aws_region, error_code, "
                "read_only, doc, ingested_at, target_role) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(event_id) DO UPDATE SET doc=excluded.doc, "
                "target_role=excluded.target_role",
                rows
            )
        return len(set(ids) - existing)

    def replace_principals(self, principals: list[dict[str, Any]]) -> int:
        """Replace the IAM snapshot with a fresh one."""
        self._require_writable()
        now = time.time()
        with self._conn() as c:
            c.execute("DELETE FROM principals")
            c.executemany(
                "INSERT INTO principals VALUES (?,?,?,?,?)",
                [(p["arn"], p["name"], p["type"], json.dumps(p, default=str), now)
                 for p in principals if p.get("arn")],
            )
        return len(principals)

    def start_run(self, regions: list[str], lookback_hours: int) -> int:
        self._require_writable()
        with self._conn() as c:
            rows = c.execute(
                "INSERT INTO ingest_runs (started_at, regions, lookback_hours, status) "
                "VALUES (?,?,?,?) RETURNING id",
                (time.time(), ",".join(regions), lookback_hours, "running"),
            )
            return int(rows[0]["id"])

    def finish_run(self, run_id: int, *, fetched: int, new: int, principals: int,
                   status: str = "ok", note: str = "") -> None:
        self._require_writable()
        with self._conn() as c:
            c.execute(
                "UPDATE ingest_runs SET finished_at=?, events_fetched=?, events_new=?, "
                "principals=?, status=?, note=? WHERE id=?",
                (time.time(), fetched, new, principals, status, note[:500], run_id),
            )

    # ---- reads (tool servers) -----------------------------------------------

    def query_events(self, f: EventFilter, limit: int) -> tuple[list[dict[str, Any]], int]:
        """Matching events, newest first. Returns (rows[:limit], total_matched)."""
        limit = max(1, min(int(limit), HARD_ROW_CAP))
        where, args = _where(f, self._target_role_expr)
        with self._conn() as c:
            total = c.execute(f"SELECT COUNT(*) AS n FROM events {where}", args)[0]["n"]
            rows = c.execute(
                f"SELECT doc FROM events {where} ORDER BY event_time DESC LIMIT ?",
                [*args, limit],
            )
        return [loads(r["doc"]) for r in rows], int(total)

    def iter_events(self, f: EventFilter, max_events: int = 200_000) -> Iterator[dict[str, Any]]:
        """Matching events, oldest first, streamed (for detection runs over a window).
        Stops after ``max_events`` so one call can't read an unbounded store."""
        where, args = _where(f, self._target_role_expr)
        with self._conn() as c:
            for row in c.stream(
                f"SELECT doc FROM events {where} ORDER BY event_time ASC LIMIT ?",
                [*args, max(1, int(max_events))],
            ):
                yield loads(row["doc"])

    def events_after(self, ingested_after: float, limit: int = 50_000
                     ) -> list[tuple[float, dict[str, Any]]]:
        """Events that arrived after ``ingested_after`` (epoch seconds), oldest arrival
        first, as (ingested_at, event). The live monitor reads with this: CloudTrail
        delivers late, so "new" means newly ingested, not newly happened."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT ingested_at, doc FROM events WHERE ingested_at > ? "
                "ORDER BY ingested_at ASC, event_id ASC LIMIT ?",
                [float(ingested_after), max(1, int(limit))])
        return [(float(r["ingested_at"]), loads(r["doc"])) for r in rows]

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            rows = c.execute("SELECT doc FROM events WHERE event_id=?", (event_id,))
        return loads(rows[0]["doc"]) if rows else None

    def existing_event_ids(self, ids: list[str]) -> set[str]:
        """Which of ``ids`` exist (used to reject invented evidence)."""
        ids = [i for i in dict.fromkeys(ids) if i][:HARD_ROW_CAP]
        if not ids:
            return set()
        marks = ",".join("?" * len(ids))
        with self._conn() as c:
            rows = c.execute(f"SELECT event_id FROM events WHERE event_id IN ({marks})", ids)
        return {r["event_id"] for r in rows}

    def event_stats(self, f: EventFilter, top: int = 15) -> dict[str, Any]:
        where, args = _where(f, self._target_role_expr)
        top = max(1, min(int(top), 50))
        with self._conn() as c:
            def grouped(col: str) -> list[dict[str, Any]]:
                q = (f"SELECT {col} AS k, COUNT(*) AS n FROM events {where} "
                     f"GROUP BY {col} ORDER BY n DESC LIMIT ?")
                return [{"value": r["k"], "count": r["n"]} for r in c.execute(q, [*args, top])]
            span = c.execute(
                f"SELECT COUNT(*) AS n, MIN(event_time) AS first_seen, MAX(event_time) AS last_seen, "
                f"SUM(CASE WHEN error_code != '' THEN 1 ELSE 0 END) AS errors FROM events {where}",
                args,
            )[0]
            return {
                "total": int(span["n"]), "first_seen": span["first_seen"],
                "last_seen": span["last_seen"], "errors": int(span["errors"] or 0),
                "by_event_name": grouped("event_name"),
                "by_region": grouped("aws_region"),
                "by_source_ip": grouped("source_ip"),
                "by_principal": grouped("principal"),
            }

    def get_principal(self, arn_or_name: str) -> dict[str, Any] | None:
        with self._conn() as c:
            rows = c.execute("SELECT doc FROM principals WHERE arn=?", (arn_or_name,))
            if not rows:
                rows = c.execute(
                    "SELECT doc FROM principals WHERE name=? ORDER BY kind LIMIT 1", (arn_or_name,))
        return loads(rows[0]["doc"]) if rows else None

    def list_principals(self, kind: str = "", limit: int = 200) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), HARD_ROW_CAP))
        with self._conn() as c:
            if kind:
                rows = c.execute(
                    "SELECT doc FROM principals WHERE kind=? ORDER BY name LIMIT ?", (kind, limit)
                )
            else:
                rows = c.execute("SELECT doc FROM principals ORDER BY kind, name LIMIT ?", (limit,))
        return [loads(r["doc"]) for r in rows]

    def snapshot_info(self) -> dict[str, Any]:
        with self._conn() as c:
            p = c.execute(
                "SELECT COUNT(*) AS n, MAX(snapshot_at) AS taken_at FROM principals")[0]
            runs = c.execute(
                "SELECT finished_at, status FROM ingest_runs ORDER BY id DESC LIMIT 1")
            r = runs[0] if runs else None
        return {
            "principals": int(p["n"]),
            "snapshot_at": p["taken_at"],
            "last_ingest_finished_at": r["finished_at"] if r else None,
            "last_ingest_status": r["status"] if r else None,
        }


def _migrate(c: Conn) -> None:
    """Bring a SQLite store created by an older version up to the current schema."""
    cols = {r["name"] for r in c.execute("PRAGMA table_info(events)")}
    if "target_role" not in cols:
        c.execute("ALTER TABLE events ADD COLUMN target_role TEXT")
        c.execute("UPDATE events SET target_role = "
                  "NULLIF(json_extract(doc, '$.requestParameters.roleArn'), '')")
    c.execute("CREATE INDEX IF NOT EXISTS ix_events_target_role ON events(target_role)")


def _target_role(e: dict[str, Any]) -> str | None:
    rp = e.get("requestParameters")
    arn = rp.get("roleArn") if isinstance(rp, dict) else None
    return str(arn) if arn else None


def _where(f: EventFilter, target_role_expr: str = "target_role") -> tuple[str, list[Any]]:
    clauses: list[str] = []
    args: list[Any] = []
    if f.entity:
        like = "%" + _escape_like(f.entity) + "%"
        match = "principal = ? OR access_key_id = ? OR principal LIKE ? ESCAPE '\\'"
        args += [f.entity, f.entity, like]
        if f.include_target_role:
            match += f" OR {target_role_expr} = ? OR {target_role_expr} LIKE ? ESCAPE '\\'"
            args += [f.entity, like]
        clauses.append(f"({match})")
    if f.event_name:
        clauses.append("event_name = ?")
        args.append(f.event_name)
    if f.name_prefix:
        clauses.append("event_name LIKE ? ESCAPE '\\'")
        args.append(_escape_like(f.name_prefix) + "%")
    if f.source_ip:
        clauses.append("source_ip = ?")
        args.append(f.source_ip)
    if f.region:
        clauses.append("aws_region = ?")
        args.append(f.region)
    if f.error_only:
        clauses.append("error_code != ''")
    if f.since:
        clauses.append("event_time >= ?")
        args.append(f.since)
    if f.until:
        clauses.append("event_time < ?")
        args.append(f.until)
    return ("WHERE " + " AND ".join(clauses)) if clauses else "", args


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
