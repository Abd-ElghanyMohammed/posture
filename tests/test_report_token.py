"""A report link must outlive the instance that made it, and must be ours.

The link carries the report, so it works on a host with no shared disk. It is
signed, it expires, and anything that was not issued here is refused before a
single byte is decompressed.
"""
from __future__ import annotations

import base64
import json
import time
import zlib

import pytest

from app.core import tokens
from app.models.report import Category, Finding, Report, Severity, Target
from app.storage.db import Database
from app.storage.repositories import ReportRepository

SECRET = "test-signing-key"
TTL = 3600


def _report() -> Report:
    return Report(
        target=Target.parse("https://example.com/"),
        findings=[Finding("HDR-010", "CSP missing", Severity.HIGH, Category.HEADERS, "s", "i", "e", "r")],
    )


def _token(report: Report | None = None, ttl: int = TTL) -> str:
    return (report or _report()).share_token(SECRET, ttl)


def test_token_round_trips_the_report():
    report = _report()
    restored = Report.from_token(_token(report), SECRET)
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
    repository = ReportRepository(other, SECRET)

    assert repository.get(_token(report)) is not None
    assert repository.get("not-a-report") is None


def test_a_forged_report_is_refused():
    """The old hole: anyone could hand Posture a report to render under its name."""
    forged = {
        "target": "https://bank.example/",
        "findings": [],
        "facts": {"company": "Somebody Else Ltd"},
        "scanned_at": "2026-01-01T00:00:00+00:00",
        "id": "forged",
        "exp": int(time.time()) + 3600,
    }
    unsigned = base64.urlsafe_b64encode(zlib.compress(json.dumps(forged).encode(), 9)).decode().rstrip("=")
    assert Report.from_token(unsigned, SECRET) is None
    # Also refused when a plausible-looking second part is bolted on.
    assert Report.from_token(f"{unsigned}.{unsigned}", SECRET) is None


def test_a_tampered_link_is_refused():
    token = _token()
    body, signature = token.split(".")
    flipped = ("A" if body[0] != "A" else "B") + body[1:]
    assert Report.from_token(f"{flipped}.{signature}", SECRET) is None


def test_a_link_signed_with_another_key_is_refused():
    assert Report.from_token(_token(), "some-other-key") is None


def test_an_expired_link_is_refused():
    assert Report.from_token(_token(ttl=-1), SECRET) is None


def test_a_decompression_bomb_is_refused_without_expanding():
    bomb = zlib.compress(b"\x00" * 50_000_000, 9)
    mac = tokens._mac(SECRET, bomb)  # signed, so it gets as far as the size cap
    token = f"{tokens._b64(bomb)}.{tokens._b64(mac)}"
    with pytest.raises(tokens.BadToken):
        tokens.open_token(token, SECRET)


def test_an_empty_key_never_signs_anything():
    with pytest.raises(tokens.BadToken):
        tokens.sign({"a": 1}, "", 60)
    with pytest.raises(tokens.BadToken):
        tokens.open_token("abc.def", "")
