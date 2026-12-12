"""Telemetry store and blackboard behave the same on SQLite and Postgres.

SQLite always runs. Postgres runs when HARNESS_TEST_PG_URL points at a throwaway
database (CI provides one; locally: a docker postgres). Each test gets its own
schema, dropped afterwards.
"""

import os
import uuid
from urllib.parse import quote

import pytest

from harness.blackboard import Blackboard
from harness.blackboard.store import BlackboardError, NewEntry
from harness.db import Database, IntegrityError, _translate, database_url, is_postgres, loads
from harness.ingest.store import EventFilter, TelemetryStore

PG_URL = os.getenv("HARNESS_TEST_PG_URL", "")
BACKENDS = ["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(
    not PG_URL, reason="HARNESS_TEST_PG_URL not set"))]

ROLE = "arn:aws:iam::111122223333:role/RoleB"


def _ev(eid, t, name="GetCallerIdentity", principal="arn:aws:iam::1:user/alice", ip="198.51.100.7",
        region="ap-south-1", err="", key="AKIAEXAMPLE", target=None):
    e = {"eventId": eid, "eventTime": t, "eventName": name, "eventSource": "sts.amazonaws.com",
         "principal": principal, "principalType": "IAMUser", "accessKeyId": key, "sourceIP": ip,
         "awsRegion": region, "errorCode": err, "readOnly": True}
    if target:
        e["requestParameters"] = {"roleArn": target}
    return e


EVENTS = [
    _ev("e1", "2026-12-01T10:00:00Z"),
    _ev("e2", "2026-12-01T11:00:00Z", name="ListRoles", err="AccessDenied"),
    _ev("e3", "2026-12-02T09:00:00Z", name="AssumeRole", target=ROLE, ip="203.0.113.9"),
    _ev("e4", "2026-12-03T09:00:00Z", name="GetParameter", principal=ROLE, key="ASIAEXAMPLE"),
]


@pytest.fixture(params=BACKENDS)
def target(request, tmp_path):
    """A fresh, empty database target for one test."""
    if request.param == "sqlite":
        yield str(tmp_path / "t.db")
        return
    import psycopg

    schema = "t_" + uuid.uuid4().hex[:12]
    with psycopg.connect(PG_URL, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
    sep = "&" if "?" in PG_URL else "?"
    yield f"{PG_URL}{sep}options={quote('-c search_path=' + schema)}"
    with psycopg.connect(PG_URL, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")


@pytest.fixture
def store(target):
    s = TelemetryStore(target, read_only=False)
    s.upsert_events(EVENTS)
    yield s
    s.close()


# ---- telemetry store -----------------------------------------------------------

def test_upsert_counts_only_new_events_and_is_idempotent(store):
    assert store.upsert_events(EVENTS) == 0
    assert store.upsert_events([_ev("e5", "2026-12-04T00:00:00Z")]) == 1
    assert store.get_event("e5")["eventId"] == "e5"
    assert store.get_event("missing") is None


def test_query_filters_and_total(store):
    rows, total = store.query_events(EventFilter(entity="alice"), 10)
    assert total == 3 and [r["eventId"] for r in rows] == ["e3", "e2", "e1"]     # newest first
    assert store.query_events(EventFilter(entity="alice", error_only=True), 10)[1] == 1
    assert store.query_events(EventFilter(name_prefix="Assume"), 10)[1] == 1
    assert store.query_events(EventFilter(since="2026-12-02", until="2026-12-03"), 10)[1] == 1
    assert store.query_events(EventFilter(entity="alice"), 1)[0][0]["eventId"] == "e3"
    assert store.query_events(EventFilter(entity="alice"), 1)[1] == 3            # total ignores limit


def test_target_role_matching_is_opt_in(store):
    assert store.query_events(EventFilter(entity="RoleB"), 10)[1] == 1           # its own events
    both = EventFilter(entity="RoleB", include_target_role=True)
    assert {r["eventId"] for r in store.query_events(both, 10)[0]} == {"e3", "e4"}


def test_iter_events_oldest_first_and_capped(store):
    assert [e["eventId"] for e in store.iter_events(EventFilter())] == ["e1", "e2", "e3", "e4"]
    assert len(list(store.iter_events(EventFilter(), max_events=2))) == 2


def test_event_stats_and_existing_ids(store):
    st = store.event_stats(EventFilter(entity="alice"))
    assert st["total"] == 3 and st["errors"] == 1
    assert st["first_seen"] == "2026-12-01T10:00:00Z" and st["last_seen"] == "2026-12-02T09:00:00Z"
    assert {x["value"] for x in st["by_source_ip"]} == {"198.51.100.7", "203.0.113.9"}
    assert store.existing_event_ids(["e1", "nope", "e4"]) == {"e1", "e4"}
    assert store.existing_event_ids([]) == set()


def test_principals_snapshot_and_ingest_runs(store):
    assert store.replace_principals([
        {"arn": "arn:aws:iam::1:user/alice", "name": "alice", "type": "IAMUser"},
        {"arn": ROLE, "name": "RoleB", "type": "IAMRole"}]) == 2
    assert store.get_principal(ROLE)["name"] == "RoleB"
    assert store.get_principal("alice")["type"] == "IAMUser"                     # by name
    assert [p["name"] for p in store.list_principals("IAMRole")] == ["RoleB"]
    store.replace_principals([{"arn": ROLE, "name": "RoleB", "type": "IAMRole"}])
    assert len(store.list_principals()) == 1                                     # replaced, not appended
    run = store.start_run(["ap-south-1"], 24)
    store.finish_run(run, fetched=4, new=4, principals=1)
    info = store.snapshot_info()
    assert info["principals"] == 1 and info["last_ingest_status"] == "ok"


def test_read_only_store_cannot_write(target, store):
    ro = TelemetryStore(target, read_only=True)
    assert ro.query_events(EventFilter(), 10)[1] == 4
    with pytest.raises(PermissionError):
        ro.upsert_events([_ev("x", "2026-12-05T00:00:00Z")])
    with pytest.raises(Exception):                           # the database itself refuses too
        with ro._conn() as c:
            c.execute("DELETE FROM events")
    ro.close()
    assert store.query_events(EventFilter(), 10)[1] == 4


# ---- blackboard ----------------------------------------------------------------

@pytest.fixture
def board(target):
    known = {"e1", "e2", "e3"}
    b = Blackboard(target, evidence_checker=lambda ids: {i for i in ids if i in known})
    yield b
    b.close()


def _fact(text="saw it", ids=("e1",)):
    return NewEntry(kind="fact", content=text, evidence_ids=list(ids))


def test_case_lifecycle(board):
    cid = board.open_case({"rule": "r", "principal": "alice"}, case_id="c1")
    assert board.open_case({"rule": "other"}, case_id="c1") == cid          # existing id: no change
    assert board.case_exists("c1") and not board.case_exists("c2")
    assert board.get_case("c1")["alert"] == {"rule": "r", "principal": "alice"}
    assert [c["case_id"] for c in board.list_cases()] == ["c1"]


def test_write_read_and_evidence_must_exist(board):
    board.open_case({}, case_id="c1")
    out = board.write("c1", [_fact(), NewEntry(kind="note", content="n")], author="a@1")
    assert [e.kind for e in out] == ["fact", "note"] and out[0].evidence_ids == ["e1"]
    with pytest.raises(BlackboardError, match="do not exist"):
        board.write("c1", [_fact(ids=("invented",))], author="a@1")
    assert len(board.read("c1")) == 2                                         # the refusal wrote nothing
    assert [e.kind for e in board.read("c1", kinds=["note"])] == ["note"]


def test_supersede_hides_the_old_entry(board):
    board.open_case({}, case_id="c1")
    first = board.write("c1", [_fact("v1")], author="a@1")[0]
    second = board.write("c1", [NewEntry(kind="fact", content="v2", evidence_ids=["e1"],
                                         supersedes=first.id)], author="a@1")[0]
    assert [e.content for e in board.read("c1")] == ["v2"]
    assert len(board.read("c1", include_superseded=True)) == 2
    assert board.get(first.id).superseded_by == second.id
    with pytest.raises(BlackboardError, match="not an entry of this case"):
        board.write("c1", [NewEntry(kind="note", content="x", supersedes=99999)], author="a@1")


def test_write_each_keeps_good_entries_and_refuses_bad_ones(board):
    board.open_case({}, case_id="c1")
    res = board.write_each("c1", [_fact("good"), _fact("bad", ids=("invented",)),
                                  NewEntry(kind="note", content="n")], author="a@1")
    assert [bool(r.entry) for r in res] == [True, False, True]
    assert "do not exist" in res[1].error
    assert len(board.read("c1")) == 2


def test_questions_resolve_once(board):
    board.open_case({}, case_id="c1")
    q, a = board.write("c1", [NewEntry(kind="question", content="why?", blocking=True),
                              NewEntry(kind="note", content="because")], author="a@1")
    assert q.blocking
    board.resolve("c1", q.id, a.id, author="b@1")
    assert board.get(q.id).resolved_by == a.id
    with pytest.raises(BlackboardError, match="already resolved"):
        board.resolve("c1", q.id, a.id, author="b@1")


def test_query_by_text_and_evidence_id(board):
    board.open_case({}, case_id="c1")
    board.write("c1", [_fact("alpha 100%_odd", ids=("e1",)), _fact("beta", ids=("e2", "e3"))],
                author="a@1")
    assert [e.content for e in board.query("c1", text="100%_odd")] == ["alpha 100%_odd"]
    assert [e.content for e in board.query("c1", evidence_id="e3")] == ["beta"]
    assert board.query("c1", evidence_id="e") == []                           # whole ids only


def test_board_is_append_only_in_the_database(board):
    board.open_case({}, case_id="c1")
    e = board.write("c1", [_fact()], author="a@1")[0]
    with pytest.raises(Exception, match="append-only"):
        with board._conn() as c:
            c.execute("UPDATE entries SET content = 'changed' WHERE id = ?", [e.id])
    with pytest.raises(Exception, match="append-only"):
        with board._conn() as c:
            c.execute("DELETE FROM entries WHERE id = ?", [e.id])
    assert board.get(e.id).content == "saw it"


def test_reopening_keeps_data(target):
    b1 = Blackboard(target)
    b1.open_case({"x": 1}, case_id="c1")
    b1.close()
    b2 = Blackboard(target)
    assert b2.case_exists("c1")
    b2.close()


# ---- adapter -------------------------------------------------------------------

def test_placeholder_translation_escapes_literal_percent():
    assert _translate("SELECT 1 WHERE a = ? AND b LIKE '50%'") == \
        "SELECT 1 WHERE a = %s AND b LIKE '50%%'"


def test_integrity_errors_are_mapped(target):
    db = Database(target)
    db.run_schema(sqlite="CREATE TABLE IF NOT EXISTS u (k TEXT PRIMARY KEY);",
                  postgres=["CREATE TABLE IF NOT EXISTS u (k TEXT PRIMARY KEY)"])
    with db.connect() as c:
        c.execute("INSERT INTO u VALUES (?)", ["a"])
    with pytest.raises(IntegrityError):
        with db.connect() as c:
            c.execute("INSERT INTO u VALUES (?)", ["a"])
    db.close()


def test_loads_accepts_text_or_parsed_json():
    assert loads('{"a": 1}') == {"a": 1} and loads({"a": 1}) == {"a": 1} and loads([1]) == [1]


def test_database_url_from_environment(monkeypatch):
    for k in ("HARNESS_DATABASE_URL", "HARNESS_DB_HOST", "HARNESS_DB_SECRET_ARN"):
        monkeypatch.delenv(k, raising=False)
    assert database_url() is None and not is_postgres("/tmp/x.db")
    monkeypatch.setenv("HARNESS_DATABASE_URL", "postgresql://u:p@h/db")
    assert database_url() == "postgresql://u:p@h/db"
    monkeypatch.setenv("HARNESS_DATABASE_URL", "mysql://nope")
    with pytest.raises(Exception, match="postgresql://"):
        database_url()
    monkeypatch.delenv("HARNESS_DATABASE_URL")
    monkeypatch.setenv("HARNESS_DB_HOST", "db.example.internal")
    with pytest.raises(Exception, match="HARNESS_DB_SECRET_ARN"):
        database_url()


def test_database_url_assembled_from_the_secret(monkeypatch):
    monkeypatch.delenv("HARNESS_DATABASE_URL", raising=False)
    monkeypatch.setenv("HARNESS_DB_HOST", "db.example.internal")
    monkeypatch.setenv("HARNESS_DB_SECRET_ARN", "arn:aws:secretsmanager:x:1:secret:rds!db-1")
    monkeypatch.setattr("harness.db._read_secret", lambda arn: ("soc_admin", "p@ss/w:rd"))
    url = database_url()
    assert url == ("postgresql://soc_admin:p%40ss%2Fw%3Ard@db.example.internal:5432/soc"
                   "?sslmode=require")
