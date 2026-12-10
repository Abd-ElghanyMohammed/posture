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

CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL DEFAULT '',
    phone         TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL DEFAULT '',
    provider      TEXT NOT NULL DEFAULT 'password',
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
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
            self._migrate(connection)

    @staticmethod
    def _migrate(connection: sqlite3.Connection) -> None:
        """Add columns an older database is missing, without losing rows."""
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(reports)")}
        if "owner_id" not in columns:
            connection.execute("ALTER TABLE reports ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_reports_owner ON reports (owner_id, created_at DESC)")
