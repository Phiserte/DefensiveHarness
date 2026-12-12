"""Alert queue: what the detector found and where each investigation stands.

One row per alert, keyed by a fingerprint (rule + principal + time bucket), so the
same detection is never queued twice. Works on SQLite and Postgres through
``harness.db``; several workers can share one Postgres queue (a claim takes one
row with ``FOR UPDATE SKIP LOCKED``).

Statuses: new -> investigating -> done | failed. A crash leaves a row
``investigating``; ``requeue_stale`` puts it back so work is not lost.
The ``monitor_state`` table holds the loop's small settings (scan cursor, pause flag).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.db import Database, is_postgres

DEFAULT_PATH = Path(__file__).resolve().parents[3] / "data" / "alerts.db"

STATUSES = ("new", "investigating", "done", "failed")

_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    fingerprint TEXT PRIMARY KEY,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    started_at  REAL,
    status      TEXT NOT NULL,
    priority    INTEGER NOT NULL,
    rule_id     TEXT NOT NULL,
    rule_title  TEXT NOT NULL,
    level       TEXT NOT NULL,
    principal   TEXT,
    event_time  TEXT,
    alert       TEXT NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    next_try_at REAL NOT NULL DEFAULT 0,
    case_id     TEXT,
    run_id      TEXT,
    verdict     TEXT,
    confidence  REAL,
    tokens      INTEGER NOT NULL DEFAULT 0,
    error       TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_queue ON alerts(status, priority, created_at);
CREATE TABLE IF NOT EXISTS monitor_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_PG_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS alerts (
        fingerprint TEXT PRIMARY KEY,
        created_at  DOUBLE PRECISION NOT NULL,
        updated_at  DOUBLE PRECISION NOT NULL,
        started_at  DOUBLE PRECISION,
        status      TEXT NOT NULL,
        priority    INTEGER NOT NULL,
        rule_id     TEXT NOT NULL,
        rule_title  TEXT NOT NULL,
        level       TEXT NOT NULL,
        principal   TEXT,
        event_time  TEXT,
        alert       TEXT NOT NULL,
        attempts    INTEGER NOT NULL DEFAULT 0,
        next_try_at DOUBLE PRECISION NOT NULL DEFAULT 0,
        case_id     TEXT,
        run_id      TEXT,
        verdict     TEXT,
        confidence  DOUBLE PRECISION,
        tokens      INTEGER NOT NULL DEFAULT 0,
        error       TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS ix_alerts_queue ON alerts(status, priority, created_at)",
    """CREATE TABLE IF NOT EXISTS monitor_state (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )""",
]


@dataclass
class NewAlert:
    """What the detector hands over."""
    fingerprint: str
    rule_id: str
    rule_title: str
    level: str
    priority: int                      # higher = investigated sooner
    principal: str
    event_time: str
    alert: dict[str, Any]              # the alert the agents receive


@dataclass
class Alert:
    fingerprint: str
    status: str
    priority: int
    rule_id: str
    rule_title: str
    level: str
    principal: str
    event_time: str
    alert: dict[str, Any]
    attempts: int = 0
    created_at: float = 0.0
    updated_at: float = 0.0
    started_at: float | None = None
    case_id: str | None = None
    run_id: str | None = None
    verdict: str | None = None
    confidence: float | None = None
    tokens: int = 0
    error: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        return {"fingerprint": self.fingerprint, "status": self.status, "level": self.level,
                "rule": self.rule_title, "principal": self.principal, "verdict": self.verdict,
                "case_id": self.case_id, "attempts": self.attempts, "tokens": self.tokens}


class AlertStore:
    def __init__(self, target: str | Path = DEFAULT_PATH) -> None:
        if not is_postgres(target):
            Path(target).parent.mkdir(parents=True, exist_ok=True)
        self._db = Database(target)
        self._db.run_schema(sqlite=_SQLITE_SCHEMA, postgres=_PG_SCHEMA)

    def close(self) -> None:
        self._db.close()

    # ---- queue ----------------------------------------------------------------

    def add(self, a: NewAlert) -> bool:
        """Queue an alert. False if one with this fingerprint already exists."""
        now = time.time()
        with self._db.connect() as c:
            rows = c.execute(
                "INSERT INTO alerts (fingerprint, created_at, updated_at, status, priority, "
                "rule_id, rule_title, level, principal, event_time, alert) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING RETURNING fingerprint",
                [a.fingerprint, now, now, "new", a.priority, a.rule_id, a.rule_title[:300],
                 a.level, a.principal[:512], a.event_time, json.dumps(a.alert, default=str)])
        return bool(rows)

    def claim_next(self, max_attempts: int = 2) -> Alert | None:
        """Take the most urgent waiting alert and mark it investigating (one worker only)."""
        now = time.time()
        with self._db.connect() as c:
            lock = " FOR UPDATE SKIP LOCKED" if c.dialect == "postgres" else ""
            rows = c.execute(
                "UPDATE alerts SET status = 'investigating', attempts = attempts + 1, "
                "started_at = ?, updated_at = ? WHERE fingerprint = ("
                "SELECT fingerprint FROM alerts WHERE status = 'new' AND attempts < ? "
                f"AND next_try_at <= ? ORDER BY priority DESC, created_at ASC LIMIT 1{lock}) "
                "RETURNING *",
                [now, now, int(max_attempts), now])
        return _to_alert(rows[0]) if rows else None

    def finish(self, fingerprint: str, *, verdict: str | None, confidence: float | None,
               case_id: str | None, run_id: str | None, tokens: int) -> None:
        with self._db.connect() as c:
            c.execute(
                "UPDATE alerts SET status = 'done', updated_at = ?, verdict = ?, confidence = ?, "
                "case_id = ?, run_id = ?, tokens = tokens + ?, error = NULL WHERE fingerprint = ?",
                [time.time(), verdict, confidence, case_id, run_id, int(tokens), fingerprint])

    def fail(self, fingerprint: str, error: str, *, max_attempts: int, tokens: int = 0,
             case_id: str | None = None, run_id: str | None = None,
             retry_delay_s: float = 0.0) -> str:
        """Record a failed attempt: back to 'new' (not claimable for ``retry_delay_s``)
        while attempts remain, else 'failed'."""
        now = time.time()
        with self._db.connect() as c:
            rows = c.execute(
                "UPDATE alerts SET updated_at = ?, error = ?, tokens = tokens + ?, "
                "case_id = COALESCE(?, case_id), run_id = COALESCE(?, run_id), next_try_at = ?, "
                "status = CASE WHEN attempts >= ? THEN 'failed' ELSE 'new' END "
                "WHERE fingerprint = ? RETURNING status",
                [now, error[:1000], int(tokens), case_id, run_id, now + float(retry_delay_s),
                 int(max_attempts), fingerprint])
        return str(rows[0]["status"]) if rows else "missing"

    def requeue_stale(self, older_than_s: float) -> int:
        """Alerts left 'investigating' by a crashed worker go back to the queue."""
        cutoff = time.time() - older_than_s
        with self._db.connect() as c:
            rows = c.execute(
                "UPDATE alerts SET status = 'new', updated_at = ? "
                "WHERE status = 'investigating' AND started_at < ? RETURNING fingerprint",
                [time.time(), cutoff])
        return len(rows)

    # ---- reads ----------------------------------------------------------------

    def get(self, fingerprint: str) -> Alert | None:
        with self._db.connect() as c:
            rows = c.execute("SELECT * FROM alerts WHERE fingerprint = ?", [fingerprint])
        return _to_alert(rows[0]) if rows else None

    def list(self, status: str = "", limit: int = 50) -> list[Alert]:
        limit = max(1, min(int(limit), 500))
        with self._db.connect() as c:
            if status:
                rows = c.execute("SELECT * FROM alerts WHERE status = ? "
                                 "ORDER BY created_at DESC LIMIT ?", [status, limit])
            else:
                rows = c.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?", [limit])
        return [_to_alert(r) for r in rows]

    def counts(self) -> dict[str, int]:
        with self._db.connect() as c:
            rows = c.execute("SELECT status, COUNT(*) AS n FROM alerts GROUP BY status")
        out = {s: 0 for s in STATUSES}
        out.update({str(r["status"]): int(r["n"]) for r in rows})
        return out

    def started_since(self, since: float) -> int:
        """Investigations started after ``since`` (for the per-hour limit)."""
        with self._db.connect() as c:
            return int(c.execute("SELECT COUNT(*) AS n FROM alerts WHERE started_at > ?",
                                 [float(since)])[0]["n"])

    def tokens_since(self, since: float) -> int:
        """Tokens spent by investigations that ended after ``since`` (daily cap)."""
        with self._db.connect() as c:
            row = c.execute("SELECT COALESCE(SUM(tokens), 0) AS n FROM alerts "
                            "WHERE updated_at > ?", [float(since)])[0]
        return int(row["n"])

    # ---- loop state -----------------------------------------------------------

    def get_state(self, key: str, default: str = "") -> str:
        with self._db.connect() as c:
            rows = c.execute("SELECT value FROM monitor_state WHERE key = ?", [key])
        return str(rows[0]["value"]) if rows else default

    def set_state(self, key: str, value: str) -> None:
        with self._db.connect() as c:
            c.execute("INSERT INTO monitor_state (key, value) VALUES (?, ?) "
                      "ON CONFLICT(key) DO UPDATE SET value = excluded.value", [key, str(value)])


def _to_alert(r: dict[str, Any]) -> Alert:
    return Alert(
        fingerprint=r["fingerprint"], status=r["status"], priority=int(r["priority"]),
        rule_id=r["rule_id"], rule_title=r["rule_title"], level=r["level"],
        principal=r["principal"] or "", event_time=r["event_time"] or "",
        alert=json.loads(r["alert"]), attempts=int(r["attempts"]),
        created_at=float(r["created_at"]), updated_at=float(r["updated_at"]),
        started_at=float(r["started_at"]) if r["started_at"] is not None else None,
        case_id=r["case_id"], run_id=r["run_id"], verdict=r["verdict"],
        confidence=float(r["confidence"]) if r["confidence"] is not None else None,
        tokens=int(r["tokens"] or 0), error=r["error"])
