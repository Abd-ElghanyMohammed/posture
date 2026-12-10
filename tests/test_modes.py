"""The rules around scan modes: refuse before you touch the network, and label
every finding with the mode that produced it.
"""
from __future__ import annotations

import asyncio
import types

import httpx
import pytest

from app.config import Settings
from app.core.errors import ModeRequiresCredentials
from app.models.finding import Finding, Severity, Category
from app.models.report import Report, Target
from app.scanners.authenticated import AuthenticatedScanner
from app.services.audit import AuditService
from app.services.credentials import Credentials, redact


class ExplodingFetcher:
    """Any network use fails the test loudly."""

    async def get(self, *args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("the fetcher must not be called")

    async def fetch_page(self, *args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("the fetcher must not be called")


class FakeVerifications:
    def is_verified(self, key: str) -> bool:
        return True

    def record(self, key: str):
        return types.SimpleNamespace(method="dns_txt")


class FakeReports:
    def latest_for(self, *args, **kwargs):
        return None

    def save(self, report):
        self.saved = report


def build_service() -> AuditService:
    return AuditService(
        settings=Settings(),
        fetcher=ExplodingFetcher(),
        reports=FakeReports(),
        verifications=FakeVerifications(),
    )


def test_internal_scan_without_credentials_is_refused_before_any_request():
    service = build_service()
    target = Target.parse("example.com")
    with pytest.raises(ModeRequiresCredentials):
        asyncio.run(service.run(target, mode="internal"))


def test_unknown_mode_is_refused():
    service = build_service()
    with pytest.raises(ModeRequiresCredentials):
        asyncio.run(service.run(Target.parse("example.com"), mode="pentest"))


def test_findings_default_to_external_and_survive_a_round_trip():
    finding = Finding(
        id="HDR-010", title="t", severity=Severity.HIGH, category=Category.HEADERS,
        summary="s", impact="i", evidence="e", remediation="r",
    )
    assert finding.mode == "external"
    report = Report(target=Target.parse("example.com"), findings=[finding], mode="internal")
    restored = Report.from_json(report.to_json())
    assert restored.mode == "internal"
    assert restored.findings[0].mode == "external"
    assert report.to_dict()["mode"] == "internal"


def test_credentials_never_render_their_value():
    creds = Credentials(kind="cookie", value="session=super-secret")
    assert "super-secret" not in repr(creds)
    assert "super-secret" not in str(creds)
    assert creds.headers()["Cookie"] == "session=super-secret"


def test_redact_strips_cookie_and_token_headers():
    text = "Cookie: session=abc\nAuthorization: Bearer xyz\nSet-Cookie: sid=1; HttpOnly\nX-Frame-Options: DENY"
    cleaned = redact(text)
    assert "abc" not in cleaned
    assert "xyz" not in cleaned
    assert "sid=1" not in cleaned
    assert "X-Frame-Options: DENY" in cleaned


def _response(headers, body: str = "") -> httpx.Response:
    return httpx.Response(200, headers=headers, content=body.encode())


def test_authenticated_scanner_flags_session_cookie_flags():
    scanner = AuthenticatedScanner()
    response = _response([("set-cookie", "sid=abc123; Path=/")])
    findings = scanner._cookie_flags("https://example.com/", response)
    ids = {f.id for f in findings}
    assert ids == {"AUTH-010", "AUTH-011", "AUTH-012"}
    for finding in findings:
        assert finding.mode == "internal"
        assert "abc123" not in finding.evidence


def test_authenticated_scanner_flags_post_forms_without_a_token():
    scanner = AuthenticatedScanner()
    body = (
        '<form method="post" action="/a"><input name="x"></form>'
        '<form method="post" action="/b"><input name="csrf_token" value="t"></form>'
    )
    findings = scanner._csrf("https://example.com/", body)
    assert len(findings) == 1
    assert findings[0].id == "AUTH-030"
    assert "1 of 2" in findings[0].summary


def test_authenticated_scanner_ignores_guarded_forms():
    scanner = AuthenticatedScanner()
    body = '<form method="post" action="/b"><input name="csrf_token" value="t"></form>'
    assert scanner._csrf("https://example.com/", body) == []
