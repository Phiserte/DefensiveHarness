"""Case blackboard: the shared, append-only notebook for one case (plan section 6).

One case is opened per alert. Every agent run on that case reads and writes the
same board. Agents coordinate through it, never by calling each other for results.

Rules enforced here (the gate additionally checks which kinds an agent may write):

- **Append-only.** There is no update or delete method, and database triggers
  (SQLite and Postgres) refuse UPDATE/DELETE on entries, so not even a bug can
  rewrite history.
  A correction is a new entry with ``supersedes``; ``read`` returns the latest view.
- **Typed.** ``kind`` is one of ``KINDS``. Facts, findings and actors must cite
  evidence; findings, actors and decisions need a confidence; a decision starts
  with its verdict word.
- **No invented evidence.** Every ``evidence_ids`` value must exist in the
  telemetry store. If the store can't be checked, evidence-bearing writes are
  refused (fail closed).
- **Bounded.** Content length, evidence count and entries per case are capped.

Entry ids are integers, shown to models as ``bb:<id>``.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Callable

from harness.db import Database, IntegrityError, is_postgres

DEFAULT_PATH = Path(__file__).resolve().parents[3] / "data" / "blackboard.db"

KINDS = ("fact", "finding", "hypothesis", "question", "actor", "decision", "note")
PROVENANCES = ("model", "tool", "human")
VERDICTS = ("dismiss", "escalate", "urgent")
NEEDS_EVIDENCE = {"fact", "finding", "actor"}
NEEDS_CONFIDENCE = {"finding", "actor", "decision"}

MAX_CONTENT = 2000
MAX_EVIDENCE = 50
MAX_ENTRIES_PER_CASE = 500
MAX_READ = 200

# Returns the subset of ids that exist, or None if the store can't be checked.
EvidenceChecker = Callable[[list[str]], "set[str] | None"]

_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id    TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    title      TEXT NOT NULL,
    alert      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      TEXT NOT NULL REFERENCES cases(case_id),
    kind         TEXT NOT NULL,
    content      TEXT NOT NULL,
    evidence_ids TEXT NOT NULL,           -- JSON list
    confidence   REAL,
    author       TEXT NOT NULL,           -- agent@version, or a tool source like ml:anomaly-v1
    run_id       TEXT,
    provenance   TEXT NOT NULL,           -- model | tool | human
    supersedes   INTEGER REFERENCES entries(id),
    ts           REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_entries_case ON entries(case_id, id);
CREATE TABLE IF NOT EXISTS resolutions (
    question_id INTEGER PRIMARY KEY REFERENCES entries(id),
    answer_id   INTEGER NOT NULL REFERENCES entries(id),
    author      TEXT NOT NULL,
    run_id      TEXT,
    ts          REAL NOT NULL
);
CREATE TRIGGER IF NOT EXISTS entries_no_update BEFORE UPDATE ON entries
BEGIN SELECT RAISE(ABORT, 'blackboard is append-only'); END;
CREATE TRIGGER IF NOT EXISTS entries_no_delete BEFORE DELETE ON entries
BEGIN SELECT RAISE(ABORT, 'blackboard is append-only'); END;
CREATE TRIGGER IF NOT EXISTS resolutions_no_update BEFORE UPDATE ON resolutions
BEGIN SELECT RAISE(ABORT, 'blackboard is append-only'); END;
CREATE TRIGGER IF NOT EXISTS resolutions_no_delete BEFORE DELETE ON resolutions
BEGIN SELECT RAISE(ABORT, 'blackboard is append-only'); END;
"""

_PG_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS cases (
        case_id    TEXT PRIMARY KEY,
        created_at DOUBLE PRECISION NOT NULL,
        title      TEXT NOT NULL,
        alert      TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS entries (
        id           BIGSERIAL PRIMARY KEY,
        case_id      TEXT NOT NULL REFERENCES cases(case_id),
        kind         TEXT NOT NULL,
        content      TEXT NOT NULL,
        evidence_ids TEXT NOT NULL,
        confidence   DOUBLE PRECISION,
        author       TEXT NOT NULL,
        run_id       TEXT,
        provenance   TEXT NOT NULL,
        supersedes   BIGINT REFERENCES entries(id),
        ts           DOUBLE PRECISION NOT NULL,
        blocking     INTEGER NOT NULL DEFAULT 0
    )""",
    "CREATE INDEX IF NOT EXISTS ix_entries_case ON entries(case_id, id)",
    """CREATE TABLE IF NOT EXISTS resolutions (
        question_id BIGINT PRIMARY KEY REFERENCES entries(id),
        answer_id   BIGINT NOT NULL REFERENCES entries(id),
        author      TEXT NOT NULL,
        run_id      TEXT,
        ts          DOUBLE PRECISION NOT NULL
    )""",
    """CREATE OR REPLACE FUNCTION blackboard_append_only() RETURNS trigger AS $$
    BEGIN RAISE EXCEPTION 'blackboard is append-only'; END;
    $$ LANGUAGE plpgsql""",
    "DROP TRIGGER IF EXISTS entries_append_only ON entries",
    """CREATE TRIGGER entries_append_only BEFORE UPDATE OR DELETE ON entries
       FOR EACH ROW EXECUTE FUNCTION blackboard_append_only()""",
    "DROP TRIGGER IF EXISTS resolutions_append_only ON resolutions",
    """CREATE TRIGGER resolutions_append_only BEFORE UPDATE OR DELETE ON resolutions
       FOR EACH ROW EXECUTE FUNCTION blackboard_append_only()""",
]


class BlackboardError(ValueError):
    """A write or read was refused. The message is safe to show to the agent."""


@dataclass
class Entry:
    id: int
    case_id: str
    kind: str
    content: str
    evidence_ids: list[str]
    confidence: float | None
    author: str
    run_id: str | None
    provenance: str
    supersedes: int | None
    ts: float
    superseded_by: int | None = None
    blocking: bool = False                  # questions only: must be worked on before a verdict
    resolved_by: int | None = None          # questions only: the answering entry

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["ref"] = f"bb:{self.id}"
        return d


@dataclass
class NewEntry:
    """What a writer supplies; everything else is filled in by the board."""
    kind: str
    content: str
    evidence_ids: list[str] = field(default_factory=list)
    confidence: float | None = None
    supersedes: int | None = None
    blocking: bool = False             # questions only


@dataclass
class WriteOutcome:
    """Result for one entry of ``write_each``: written (``entry``) or refused (``error``)."""
    index: int
    entry: Entry | None = None
    error: str | None = None
    stored_as_note: bool = False        # a fact with no evidence, kept as a note


class Blackboard:
    def __init__(self, path: str | Path = DEFAULT_PATH,
                 evidence_checker: EvidenceChecker | None = None) -> None:
        """``path`` is a SQLite file, or a ``postgresql://`` URL for Postgres."""
        self.postgres = is_postgres(path)
        if not self.postgres:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = Database(path)
        self.path = self._db.path           # None for Postgres
        self._check_evidence = evidence_checker
        self._db.run_schema(sqlite=_SQLITE_SCHEMA, postgres=_PG_SCHEMA)
        if not self.postgres:
            with self._db.connect() as c:
                cols = {r["name"] for r in c.execute("PRAGMA table_info(entries)")}
                if "blocking" not in cols:  # older boards: add the column (no rewrite of rows)
                    c.execute("ALTER TABLE entries ADD COLUMN blocking INTEGER NOT NULL DEFAULT 0")

    def _conn(self):
        return self._db.connect()

    def close(self) -> None:
        self._db.close()

    # ---- cases ----------------------------------------------------------------

    def open_case(self, alert: dict[str, Any], case_id: str | None = None,
                  title: str = "") -> str:
        """Create a case (or return ``case_id`` if it already exists)."""
        cid = case_id or ("case-" + time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6])
        title = (title or _alert_title(alert))[:200]
        with self._conn() as c:
            c.execute("INSERT INTO cases VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
                      (cid, time.time(), title, json.dumps(alert, default=str)[:20000]))
        return cid

    def case_exists(self, case_id: str) -> bool:
        with self._conn() as c:
            return bool(c.execute("SELECT 1 AS x FROM cases WHERE case_id=?", (case_id,)))

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            found = c.execute("SELECT * FROM cases WHERE case_id=?", (case_id,))
            if not found:
                return None
            r = found[0]
            n = c.execute("SELECT COUNT(*) AS n FROM entries WHERE case_id=?", (case_id,))[0]["n"]
        return {"case_id": r["case_id"], "created_at": r["created_at"], "title": r["title"],
                "alert": json.loads(r["alert"]), "entries": int(n)}

    def list_cases(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT c.case_id, c.created_at, c.title, COUNT(e.id) AS n FROM cases c "
                "LEFT JOIN entries e ON e.case_id = c.case_id GROUP BY c.case_id "
                "ORDER BY c.created_at DESC LIMIT ?", (max(1, min(limit, 500)),))
        return [{"case_id": r["case_id"], "created_at": r["created_at"], "title": r["title"],
                 "entries": int(r["n"])} for r in rows]

    # ---- writes ---------------------------------------------------------------

    def write(self, case_id: str, entries: list[NewEntry], *, author: str,
              run_id: str | None = None, provenance: str = "model") -> list[Entry]:
        """Validate every entry, then append all of them in one transaction (all or nothing)."""
        if provenance not in PROVENANCES:
            raise BlackboardError(f"provenance must be one of {PROVENANCES}")
        if not entries:
            raise BlackboardError("no entries to write")
        if not self.case_exists(case_id):
            raise BlackboardError(f"unknown case {case_id!r}")
        clean = [_validate(e) for e in entries]

        ids = list(dict.fromkeys(i for e in clean for i in e.evidence_ids))
        if ids:
            if self._check_evidence is None:
                raise BlackboardError("cannot verify evidence ids (no event store); refused")
            existing = self._check_evidence(ids)
            if existing is None:
                raise BlackboardError("cannot verify evidence ids (event store unavailable); refused")
            missing = [i for i in ids if i not in existing]
            if missing:
                raise BlackboardError(
                    f"these evidence_ids do not exist in the event store: {missing[:10]}. "
                    "Cite only event ids you saw in tool results.")

        now = time.time()
        with self._conn() as c:
            count = c.execute("SELECT COUNT(*) AS n FROM entries WHERE case_id=?", (case_id,))[0]["n"]
            if count + len(clean) > MAX_ENTRIES_PER_CASE:
                raise BlackboardError(f"case is full ({MAX_ENTRIES_PER_CASE} entries)")
            for e in clean:
                if e.supersedes is not None:
                    found = c.execute("SELECT case_id FROM entries WHERE id=?", (e.supersedes,))
                    if not found or found[0]["case_id"] != case_id:
                        raise BlackboardError(f"supersedes bb:{e.supersedes} is not an entry of this case")
            new_ids = []
            for e in clean:
                new_ids.append(_insert_entry(c, case_id, e, author, run_id, provenance, now))
        return [self.get(i) for i in new_ids]          # type: ignore[misc]

    def write_each(self, case_id: str, entries: list[NewEntry], *, author: str,
                   run_id: str | None = None, provenance: str = "model",
                   facts_without_evidence_as_notes: bool = False) -> list[WriteOutcome]:
        """Like ``write``, but each entry stands or falls on its own.

        Valid entries are appended (one transaction); each invalid one is refused
        with its reason, so one bad entry doesn't cost the writer a resend of the
        whole batch. The rules are exactly ``write``'s: nothing is stored that
        ``write`` would refuse. One opt-in exception: with
        ``facts_without_evidence_as_notes``, a ``fact`` that cites no event id is
        stored as a ``note`` (a note claims no evidence, so nothing unproven
        becomes a fact). Outcomes are returned in input order.
        """
        if provenance not in PROVENANCES:
            raise BlackboardError(f"provenance must be one of {PROVENANCES}")
        if not entries:
            raise BlackboardError("no entries to write")
        if not self.case_exists(case_id):
            raise BlackboardError(f"unknown case {case_id!r}")

        outcomes: dict[int, WriteOutcome] = {}
        pending: list[tuple[int, NewEntry, bool]] = []      # (index, clean entry, stored as note)
        for i, e in enumerate(entries):
            as_note = (facts_without_evidence_as_notes and str(e.kind or "").strip() == "fact"
                       and isinstance(e.evidence_ids, list)
                       and not any(isinstance(x, str) and x.strip() for x in e.evidence_ids))
            try:
                pending.append((i, _validate(replace(e, kind="note") if as_note else e), as_note))
            except BlackboardError as exc:
                outcomes[i] = WriteOutcome(i, error=str(exc))

        ids = list(dict.fromkeys(x for _, e, _ in pending for x in e.evidence_ids))
        if ids:
            existing = self._check_evidence(ids) if self._check_evidence is not None else None
            kept = []
            for i, e, n in pending:
                if not e.evidence_ids:
                    kept.append((i, e, n))
                elif existing is None:               # fail closed, per entry
                    outcomes[i] = WriteOutcome(i, error="cannot verify evidence ids (event store "
                                                        "unavailable); refused")
                elif missing := [x for x in e.evidence_ids if x not in existing]:
                    outcomes[i] = WriteOutcome(i, error=(
                        f"these evidence_ids do not exist in the event store: {missing[:10]}. "
                        "Cite only event ids you saw in tool results."))
                else:
                    kept.append((i, e, n))
            pending = kept

        now = time.time()
        written: list[tuple[int, int, bool]] = []
        with self._conn() as c:
            count = c.execute("SELECT COUNT(*) AS n FROM entries WHERE case_id=?", (case_id,))[0]["n"]
            for i, e, n in pending:
                if count + len(written) >= MAX_ENTRIES_PER_CASE:
                    outcomes[i] = WriteOutcome(i, error=f"case is full ({MAX_ENTRIES_PER_CASE} entries)")
                    continue
                if e.supersedes is not None:
                    found = c.execute("SELECT case_id FROM entries WHERE id=?", (e.supersedes,))
                    if not found or found[0]["case_id"] != case_id:
                        outcomes[i] = WriteOutcome(
                            i, error=f"supersedes bb:{e.supersedes} is not an entry of this case")
                        continue
                written.append((i, _insert_entry(c, case_id, e, author, run_id, provenance, now), n))
        for i, entry_id, n in written:
            outcomes[i] = WriteOutcome(i, entry=self.get(entry_id), stored_as_note=n)
        return [outcomes[i] for i in sorted(outcomes)]

    def resolve(self, case_id: str, question_id: int, answer_id: int, *, author: str,
                run_id: str | None = None) -> None:
        """Mark a question answered by another entry of the same case."""
        with self._conn() as c:
            qr = c.execute("SELECT case_id, kind FROM entries WHERE id=?", (question_id,))
            ar = c.execute("SELECT case_id, kind FROM entries WHERE id=?", (answer_id,))
            q = qr[0] if qr else None
            a = ar[0] if ar else None
            if q is None or q["case_id"] != case_id:
                raise BlackboardError(f"bb:{question_id} is not an entry of this case")
            if q["kind"] != "question":
                raise BlackboardError(f"bb:{question_id} is a {q['kind']}, not a question")
            if a is None or a["case_id"] != case_id:
                raise BlackboardError(f"bb:{answer_id} is not an entry of this case")
            if answer_id == question_id:
                raise BlackboardError("a question cannot answer itself")
            try:
                c.execute("INSERT INTO resolutions VALUES (?,?,?,?,?)",
                          (question_id, answer_id, author[:200], run_id, time.time()))
            except IntegrityError:
                raise BlackboardError(f"bb:{question_id} is already resolved") from None

    # ---- reads ----------------------------------------------------------------

    def get(self, entry_id: int) -> Entry | None:
        with self._conn() as c:
            rows = self._select(c, "e.id = ?", [entry_id], include_superseded=True, limit=1)
        return rows[0] if rows else None

    def read(self, case_id: str, kinds: list[str] | None = None, since_id: int = 0,
             include_superseded: bool = False, limit: int = MAX_READ) -> list[Entry]:
        """Entries of a case, oldest first. By default superseded entries are hidden."""
        where, args = "e.case_id = ? AND e.id > ?", [case_id, int(since_id)]
        if kinds:
            bad = [k for k in kinds if k not in KINDS]
            if bad:
                raise BlackboardError(f"unknown kinds {bad}; use {list(KINDS)}")
            where += f" AND e.kind IN ({','.join('?' * len(kinds))})"
            args += list(kinds)
        with self._conn() as c:
            return self._select(c, where, args, include_superseded, max(1, min(limit, MAX_READ)))

    def query(self, case_id: str, text: str = "", evidence_id: str = "",
              limit: int = 50) -> list[Entry]:
        """Entries whose content contains ``text`` and/or that cite ``evidence_id``."""
        if not text and not evidence_id:
            raise BlackboardError("give text or evidence_id")
        where, args = "e.case_id = ?", [case_id]
        if text:
            where += " AND e.content LIKE ? ESCAPE '\\'"
            args.append("%" + _escape_like(text) + "%")
        if evidence_id:
            # evidence_ids is stored as a JSON list of strings, so an id appears as "<id>".
            where += " AND e.evidence_ids LIKE ? ESCAPE '\\'"
            args.append('%"' + _escape_like(json.dumps(evidence_id)[1:-1]) + '"%')
        with self._conn() as c:
            return self._select(c, where, args, True, max(1, min(limit, MAX_READ)))

    def _select(self, c: Any, where: str, args: list[Any],
                include_superseded: bool, limit: int) -> list[Entry]:
        sql = (
            "SELECT e.*, (SELECT MIN(s.id) FROM entries s WHERE s.supersedes = e.id) AS superseded_by, "
            "r.answer_id AS resolved_by FROM entries e "
            "LEFT JOIN resolutions r ON r.question_id = e.id "
            f"WHERE {where}"
        )
        if not include_superseded:
            sql += " AND NOT EXISTS (SELECT 1 FROM entries s WHERE s.supersedes = e.id)"
        sql += " ORDER BY e.id LIMIT ?"
        return [_row_to_entry(r) for r in c.execute(sql, [*args, limit])]


def _insert_entry(c: Any, case_id: str, e: "NewEntry", author: str, run_id: str | None,
                  provenance: str, now: float) -> int:
    rows = c.execute(
        "INSERT INTO entries (case_id, kind, content, evidence_ids, confidence, author, "
        "run_id, provenance, supersedes, ts, blocking) VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING id",
        (case_id, e.kind, e.content, json.dumps(e.evidence_ids), e.confidence,
         author[:200], run_id, provenance, e.supersedes, now, int(e.blocking)))
    return int(rows[0]["id"])


# ---- helpers -------------------------------------------------------------------


def _validate(e: NewEntry) -> NewEntry:
    kind = str(e.kind or "").strip()
    if kind not in KINDS:
        raise BlackboardError(f"kind must be one of {list(KINDS)}, got {kind!r}")
    content = str(e.content or "").strip()
    if not content:
        raise BlackboardError(f"{kind}: content is empty")
    if len(content) > MAX_CONTENT:
        raise BlackboardError(f"{kind}: content is longer than {MAX_CONTENT} characters")
    if not isinstance(e.evidence_ids, list) or not all(isinstance(i, str) for i in e.evidence_ids):
        raise BlackboardError(f"{kind}: evidence_ids must be a list of event id strings")
    ids = list(dict.fromkeys(i.strip() for i in e.evidence_ids if i.strip()))
    if len(ids) > MAX_EVIDENCE:
        raise BlackboardError(f"{kind}: at most {MAX_EVIDENCE} evidence ids")
    if kind in NEEDS_EVIDENCE and not ids:
        raise BlackboardError(f"{kind}: must cite at least one event id in evidence_ids")
    conf = e.confidence
    if conf is not None:
        try:
            conf = float(conf)
        except (TypeError, ValueError):
            raise BlackboardError(f"{kind}: confidence must be a number 0.0-1.0") from None
        if not 0.0 <= conf <= 1.0:
            raise BlackboardError(f"{kind}: confidence must be between 0.0 and 1.0")
    if kind in NEEDS_CONFIDENCE and conf is None:
        raise BlackboardError(f"{kind}: confidence is required")
    if kind == "decision" and content.split(None, 1)[0].strip(":.,").lower() not in VERDICTS:
        raise BlackboardError(f"decision: content must start with one of {list(VERDICTS)}")
    sup = e.supersedes
    if sup is not None:
        sup = _parse_ref(sup)
    blocking = bool(e.blocking)
    if blocking and kind != "question":
        raise BlackboardError(f"{kind}: only a question can be blocking")
    return NewEntry(kind=kind, content=content, evidence_ids=ids, confidence=conf, supersedes=sup,
                    blocking=blocking)


def _parse_ref(ref: Any) -> int:
    """Accept 12, "12" or "bb:12"."""
    s = str(ref).strip()
    if s.lower().startswith("bb:"):
        s = s[3:]
    try:
        n = int(s)
    except ValueError:
        raise BlackboardError(f"not an entry reference: {ref!r} (use bb:<id>)") from None
    if n <= 0:
        raise BlackboardError(f"not an entry reference: {ref!r}")
    return n


parse_ref = _parse_ref


def _row_to_entry(r: dict[str, Any]) -> Entry:
    return Entry(id=r["id"], case_id=r["case_id"], kind=r["kind"], content=r["content"],
                 evidence_ids=json.loads(r["evidence_ids"]), confidence=r["confidence"],
                 author=r["author"], run_id=r["run_id"], provenance=r["provenance"],
                 supersedes=r["supersedes"], ts=r["ts"], superseded_by=r["superseded_by"],
                 resolved_by=r["resolved_by"], blocking=bool(r["blocking"]))


def _alert_title(alert: dict[str, Any]) -> str:
    parts = [str(alert.get(k)) for k in ("rule", "event_name", "entity", "principal") if alert.get(k)]
    return " · ".join(parts) or "alert"


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
