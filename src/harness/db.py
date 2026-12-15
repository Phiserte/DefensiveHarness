"""Database access shared by the telemetry store and the blackboard.

Two backends behind one small interface:

- **SQLite** (default): a local file, as before.
- **Postgres**: used when a ``postgresql://`` target is given, or when the
  environment names one (``HARNESS_DATABASE_URL``, or ``HARNESS_DB_HOST`` plus a
  Secrets Manager secret, see :func:`database_url`).

The stores write their SQL once, with ``?`` placeholders; this module adapts it.
Rows always come back as plain dicts. Everything a caller can see is the same on
both backends, so the stores and their tests do not branch on the dialect except
for schema text.

    db = Database(target, read_only=False)
    with db.connect() as c:                  # commits on success, rolls back on error
        rows = c.execute("SELECT * FROM events WHERE principal = ?", [arn])
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import quote

ENV_URL = "HARNESS_DATABASE_URL"
ENV_HOST = "HARNESS_DB_HOST"
ENV_PORT = "HARNESS_DB_PORT"
ENV_NAME = "HARNESS_DB_NAME"
ENV_USER = "HARNESS_DB_USER"
ENV_SECRET = "HARNESS_DB_SECRET_ARN"

_PG_SCHEMES = ("postgresql://", "postgres://")
# Any two processes starting at once must not both create the schema.
_SCHEMA_LOCK_KEY = 7_316_504_211


class DatabaseError(Exception):
    """The database is misconfigured or unreachable (message is safe to show)."""


class IntegrityError(DatabaseError):
    """A uniqueness or foreign-key rule refused a write (both backends)."""


def is_postgres(target: Any) -> bool:
    return isinstance(target, str) and target.startswith(_PG_SCHEMES)


def database_url() -> str | None:
    """The Postgres URL named by the environment, or None (= use the SQLite files).

    ``HARNESS_DATABASE_URL`` wins. Otherwise, if ``HARNESS_DB_HOST`` and
    ``HARNESS_DB_SECRET_ARN`` are set (the deployed app: host from Terraform, the
    password from the RDS-managed secret), the URL is assembled at startup so the
    password is never written to config, an image or git.
    """
    url = os.getenv(ENV_URL, "").strip()
    if url:
        if not is_postgres(url):
            raise DatabaseError(f"{ENV_URL} must start with postgresql://")
        return url
    host = os.getenv(ENV_HOST, "").strip()
    secret_arn = os.getenv(ENV_SECRET, "").strip()
    if not host:
        return None
    if not secret_arn:
        raise DatabaseError(f"{ENV_HOST} is set but {ENV_SECRET} is not")
    user, password = _read_secret(secret_arn)
    user = os.getenv(ENV_USER, "").strip() or user
    port = os.getenv(ENV_PORT, "5432").strip() or "5432"
    name = os.getenv(ENV_NAME, "soc").strip() or "soc"
    # sslmode=require: the connection is encrypted, as RDS expects.
    return (f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}"
            f"@{host}:{port}/{name}?sslmode=require")


def _read_secret(secret_arn: str) -> tuple[str, str]:
    import boto3

    try:
        raw = boto3.client("secretsmanager").get_secret_value(SecretId=secret_arn)["SecretString"]
        data = json.loads(raw)
        return str(data["username"]), str(data["password"])
    except Exception as exc:       # never include the secret or the raw error text
        raise DatabaseError(
            f"cannot read the database secret ({type(exc).__name__})") from None


def _translate(sql: str) -> str:
    """``?`` placeholders (and literal ``%``) to psycopg's style."""
    return sql.replace("%", "%%").replace("?", "%s")


class Conn:
    """One open connection (one transaction) with dict rows."""

    def __init__(self, raw: Any, dialect: str) -> None:
        self._raw = raw
        self.dialect = dialect

    def execute(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        """Run a statement. Returns its rows (empty for statements that return none)."""
        try:
            if self.dialect == "sqlite":
                cur = self._raw.execute(sql, list(params))
                rows = [dict(r) for r in cur.fetchall()] if cur.description else []
                cur.close()
                return rows
            cur = self._raw.execute(_translate(sql), list(params))
            return list(cur.fetchall()) if cur.description else []
        except Exception as exc:
            raise _wrap(exc) from None

    def executemany(self, sql: str, seq: Iterable[Iterable[Any]]) -> None:
        try:
            if self.dialect == "sqlite":
                self._raw.executemany(sql, [list(p) for p in seq])
            else:
                with self._raw.cursor() as cur:
                    cur.executemany(_translate(sql), [list(p) for p in seq])
        except Exception as exc:
            raise _wrap(exc) from None

    def stream(self, sql: str, params: Iterable[Any] = ()) -> Iterator[dict[str, Any]]:
        """Rows one by one, without loading the whole result (Postgres: server-side cursor)."""
        try:
            if self.dialect == "sqlite":
                cur = self._raw.execute(sql, list(params))
                for r in cur:
                    yield dict(r)
                cur.close()
                return
            with self._raw.cursor(name="harness_stream") as cur:
                cur.itersize = 500
                cur.execute(_translate(sql), list(params))
                for r in cur:
                    yield r
        except Exception as exc:
            raise _wrap(exc) from None


def _wrap(exc: Exception) -> Exception:
    """Map backend errors onto ours; anything else passes through unchanged."""
    if isinstance(exc, sqlite3.IntegrityError):
        return IntegrityError(str(exc))
    try:
        import psycopg
    except ImportError:                                  # pragma: no cover
        return exc
    if isinstance(exc, psycopg.errors.IntegrityError):
        return IntegrityError(str(exc).splitlines()[0])
    return exc


class Database:
    """A SQLite file or a Postgres database, chosen by the target."""

    def __init__(self, target: str | Path, *, read_only: bool = False,
                 pool_max: int = 5) -> None:
        self.read_only = read_only
        self.dialect = "postgres" if is_postgres(target) else "sqlite"
        self._pool: Any = None
        if self.dialect == "sqlite":
            self.path: Path | None = Path(target)
            self.target = str(self.path)
        else:
            self.path = None
            self.target = str(target)
            self._pool = self._open_pool(self.target, pool_max)

    # ---- connections ----------------------------------------------------------

    def _open_pool(self, url: str, pool_max: int) -> Any:
        try:
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
        except ImportError:
            raise DatabaseError("Postgres needs psycopg: pip install 'security-harness[postgres]'"
                                ) from None
        kwargs: dict[str, Any] = {"row_factory": dict_row, "autocommit": False}
        if self.read_only:
            # Keep any options the URL already carries (e.g. a schema search path).
            from psycopg.conninfo import conninfo_to_dict

            existing = str(conninfo_to_dict(url).get("options") or "")
            kwargs["options"] = (existing + " -c default_transaction_read_only=on").strip()
        pool = ConnectionPool(url, min_size=1, max_size=pool_max, kwargs=kwargs, open=False)
        try:
            pool.open(wait=True, timeout=15)
        except Exception as exc:
            pool.close()
            raise DatabaseError(f"cannot connect to the database ({type(exc).__name__})") from None
        return pool

    @contextmanager
    def connect(self) -> Iterator[Conn]:
        """A transaction: commits when the block ends, rolls back if it raises."""
        if self.dialect == "sqlite":
            assert self.path is not None
            if self.read_only:
                raw = sqlite3.connect(f"file:{self.path.resolve()}?mode=ro", uri=True, timeout=10)
            else:
                raw = sqlite3.connect(str(self.path), timeout=10)
            raw.row_factory = sqlite3.Row
            raw.execute("PRAGMA foreign_keys = ON")
            try:
                yield Conn(raw, "sqlite")
                if not self.read_only:
                    raw.commit()
            except BaseException:
                raw.rollback()
                raise
            finally:
                raw.close()
        else:
            with self._pool.connection() as raw:        # commits or rolls back for us
                yield Conn(raw, "postgres")

    def run_schema(self, *, sqlite: str, postgres: list[str]) -> None:
        """Create tables if missing. Safe to call from several processes at once."""
        if self.dialect == "sqlite":
            raw = sqlite3.connect(str(self.path), timeout=10)
            try:
                raw.executescript(sqlite)
                raw.commit()
            finally:
                raw.close()
            return
        with self.connect() as c:
            c.execute("SELECT pg_advisory_xact_lock(?)", [_SCHEMA_LOCK_KEY])
            for stmt in postgres:
                c.execute(stmt)

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
            self._pool = None


def loads(value: Any) -> Any:
    """A JSON document column as Python: Postgres JSONB arrives parsed, SQLite as text."""
    return value if isinstance(value, (dict, list)) else json.loads(value)
