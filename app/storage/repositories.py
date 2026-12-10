"""Repositories: the only place that knows SQL."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.models.report import Report
from app.storage.db import Database


@dataclass
class DomainRecord:
    host: str
    token: str
    status: str                      # pending | verified
    method: str = ""                 # dns_txt | http_file | owner_config
    verified_at: str = ""
    expires_at: str = ""
    note: str = ""

    @property
    def verified(self) -> bool:
        if self.status != "verified":
            return False
        if not self.expires_at:
            return True
        return datetime.fromisoformat(self.expires_at) > datetime.now(timezone.utc)


class DomainRepository:
    def __init__(self, database: Database) -> None:
        self._db = database

    def get(self, host: str) -> DomainRecord | None:
        with self._db.connect() as connection:
            row = connection.execute("SELECT * FROM domains WHERE host = ?", (host,)).fetchone()
        return _to_record(row) if row else None

    def upsert(self, record: DomainRecord) -> None:
        with self._db.connect() as connection:
            connection.execute(
                """
                INSERT INTO domains (host, token, status, method, verified_at, expires_at, note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(host) DO UPDATE SET
                    token = excluded.token,
                    status = excluded.status,
                    method = excluded.method,
                    verified_at = excluded.verified_at,
                    expires_at = excluded.expires_at,
                    note = excluded.note
                """,
                (
                    record.host, record.token, record.status, record.method,
                    record.verified_at, record.expires_at, record.note,
                ),
            )

    def all_verified(self) -> list[DomainRecord]:
        with self._db.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM domains WHERE status = 'verified' ORDER BY host"
            ).fetchall()
        return [_to_record(row) for row in rows]


class ReportRepository:
    def __init__(self, database: Database, secret: str = "") -> None:
        self._db = database
        self._secret = secret

    def save(self, report: Report) -> None:
        with self._db.connect() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO reports (id, host, target_url, created_at, score, grade, payload, owner_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    report.id,
                    report.target.host,
                    report.target.url,
                    report.scanned_at.isoformat(),
                    report.score,
                    report.grade,
                    report.to_json(),
                    report.owner_id,
                ),
            )

    def get(self, report_id: str) -> Report | None:
        with self._db.connect() as connection:
            row = connection.execute("SELECT payload FROM reports WHERE id = ?", (report_id,)).fetchone()
        if row:
            return Report.from_json(row["payload"])
        # Serverless instances do not share a disk; a link outlives the row.
        return Report.from_token(report_id, self._secret) if self._secret else None

    def list_for_owner(self, owner_id: str, limit: int = 50) -> list[Report]:
        """Only this account's reports. Never another account's."""
        if not owner_id:
            return []
        with self._db.connect() as connection:
            rows = connection.execute(
                "SELECT payload FROM reports WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?",
                (owner_id, limit),
            ).fetchall()
        return [Report.from_json(row["payload"]) for row in rows]

    def owned_by(self, report_id: str, owner_id: str) -> Report | None:
        if not owner_id:
            return None
        with self._db.connect() as connection:
            row = connection.execute(
                "SELECT payload FROM reports WHERE id = ? AND owner_id = ?", (report_id, owner_id)
            ).fetchone()
        return Report.from_json(row["payload"]) if row else None

    def latest_for(self, target_url: str, max_age: timedelta) -> Report | None:
        cutoff = (datetime.now(timezone.utc) - max_age).isoformat()
        with self._db.connect() as connection:
            row = connection.execute(
                "SELECT payload FROM reports WHERE target_url = ? AND created_at >= ? "
                "ORDER BY created_at DESC LIMIT 1",
                (target_url, cutoff),
            ).fetchone()
        return Report.from_json(row["payload"]) if row else None


def _to_record(row) -> DomainRecord:
    return DomainRecord(
        host=row["host"],
        token=row["token"],
        status=row["status"],
        method=row["method"] or "",
        verified_at=row["verified_at"] or "",
        expires_at=row["expires_at"] or "",
        note=row["note"] or "",
    )
