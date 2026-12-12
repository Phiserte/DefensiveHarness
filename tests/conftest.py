"""Shared test fixtures.

``target`` is an empty database for one test, on each backend: a SQLite file, and (when
HARNESS_TEST_PG_URL points at a throwaway Postgres) a private schema, dropped afterwards.
"""

import os
import uuid
from urllib.parse import quote

import pytest

PG_URL = os.getenv("HARNESS_TEST_PG_URL", "")
BACKENDS = ["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(
    not PG_URL, reason="HARNESS_TEST_PG_URL not set"))]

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
