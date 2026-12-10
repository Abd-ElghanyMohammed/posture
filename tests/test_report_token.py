"""A report link must outlive the instance that made it."""
from __future__ import annotations

from app.models.report import Category, Finding, Report, Severity, Target
from app.storage.db import Database
from app.storage.repositories import ReportRepository


def _report() -> Report:
    return Report(
        target=Target.parse("https://example.com/"),
        findings=[Finding("HDR-010", "CSP missing", Severity.HIGH, Category.HEADERS, "s", "i", "e", "r")],
    )


def test_token_round_trips_the_report():
    report = _report()
    restored = Report.from_token(report.token)
    assert restored is not None
    assert restored.target.url == report.target.url
    assert restored.id == report.id
    assert [f.id for f in restored.findings] == ["HDR-010"]
    assert restored.score == report.score


def test_link_survives_an_instance_without_the_row(tmp_path):
    report = _report()
    database = Database(tmp_path / "posture.db")
    database.initialise()
    ReportRepository(database).save(report)

    other = Database(tmp_path / "other.db")
    other.initialise()
    repository = ReportRepository(other)

    assert repository.get(report.token) is not None
    assert repository.get("not-a-report") is None
