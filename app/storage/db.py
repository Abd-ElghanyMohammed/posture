"""SQLite access.

One small module owns the connection and the schema. A new connection is opened
per operation, which keeps the code safe under the async server's thread pool
without a connection pool to tune.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS domains (
    host         TEXT PRIMARY KEY,
    token        TEXT NOT NULL,
    status       TEXT NOT NULL,
    method       TEXT,
    verified_at  TEXT,
    expires_at   TEXT,
    note         TEXT
);

CREATE TABLE IF NOT EXISTS reports (
    id          TEXT PRIMARY KEY,
    host        TEXT NOT NULL,
    target_url  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    score       INTEGER NOT NULL,
    grade       TEXT NOT NULL,
    payload     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reports_target_created
    ON reports (target_url, created_at DESC);
"""


class Database:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def initialise(self) -> None:
        with self.connect() as connection:
            connection.executescript(SCHEMA)
