"""Unit tests for the parts that decide what a report says.

No network is touched: scanners are fed a FetchResult built by hand.
"""
from __future__ import annotations

import asyncio

import pytest

from app.config import Settings
from app.core.errors import InvalidTarget
from app.core.http import FetchResult
from app.export.pdf import build_pdf
from app.models.finding import Category, Finding, Severity
from app.models.report import Report, Target
from app.scanners.base import ScanContext
from app.scanners.cookies import CookieScanner
from app.scanners.headers import HeadersScanner
from app.scanners.paths import _looks_like_soft_404
from app.web.format import format_remediation


def response(pairs=(), body: str = "", status: int = 200, url: str = "https://example.com/") -> FetchResult:
    headers: dict[str, str] = {}
    for name, value in pairs:
        headers[name.lower()] = value
    return FetchResult(
        url=url,
        status=status,
        headers=headers,
        header_list=[(name.lower(), value) for name, value in pairs],
        body=body.encode("utf-8"),
    )


def context(result: FetchResult, **kwargs) -> ScanContext:
    return ScanContext(
        target=kwargs.pop("target", Target.parse("example.com")),
        page=result,
        fetcher=None,          # type: ignore[arg-type]
        settings=Settings(),
        **kwargs,
    )


def run(scanner, ctx: ScanContext) -> list[Finding]:
    return asyncio.run(scanner.run(ctx))


def ids(findings: list[Finding]) -> set[str]:
    return {finding.id for finding in findings}


# -- target parsing ---------------------------------------------------------

def test_bare_domain_defaults_to_https_root():
    target = Target.parse("example.com")
    assert target.url == "https://example.com/"
    assert target.origin == "https://example.com"


def test_host_case_is_preserved_for_display_but_keyed_lowercase():
    target = Target.parse("Abd-ElghanyMohammed.github.io/agent-office/")
    assert target.host == "Abd-ElghanyMohammed.github.io"
    assert target.key == "abd-elghanymohammed.github.io"
    assert target.url == "https://Abd-ElghanyMohammed.github.io/agent-office/"


def test_query_string_is_kept_in_the_path():
    assert Target.parse("example.com/login?next=1").path == "/login?next=1"


@pytest.mark.parametrize("value", ["", "ftp://example.com", "http://user:pass@example.com", "localhost", "not a domain"])
def test_invalid_targets_are_rejected(value):
    with pytest.raises(InvalidTarget):
        Target.parse(value)


# -- scoring ----------------------------------------------------------------

def test_score_subtracts_severity_weights():
    findings = [
        Finding("A", "a", Severity.CRITICAL, Category.HEADERS, "", "", "", ""),
        Finding("B", "b", Severity.MEDIUM, Category.HEADERS, "", "", "", ""),
        Finding("C", "c", Severity.INFO, Category.HEADERS, "", "", "", ""),
    ]
    report = Report(target=Target.parse("example.com"), findings=findings)
    assert report.score == 70
    assert report.grade == "C"
    assert report.counts["critical"] == 1
    assert report.sorted_findings()[0].severity is Severity.CRITICAL


def test_score_floors_at_zero():
    findings = [Finding(str(i), "x", Severity.CRITICAL, Category.HEADERS, "", "", "", "") for i in range(9)]
    report = Report(target=Target.parse("example.com"), findings=findings)
    assert report.score == 0
    assert report.grade == "F"


def test_report_json_round_trip():
    report = Report(
        target=Target.parse("example.com"),
        findings=[Finding("HDR-010", "CSP", Severity.HIGH, Category.HEADERS, "s", "i", "e", "r")],
        facts={"server": "nginx"},
    )
    restored = Report.from_json(report.to_json())
    assert restored.id == report.id
    assert restored.score == report.score
    assert restored.findings[0].severity is Severity.HIGH
    assert restored.target.url == report.target.url


# -- header scanner ---------------------------------------------------------

def test_missing_csp_is_high_severity():
    findings = run(HeadersScanner(), context(response()))
    assert "HDR-010" in ids(findings)


def test_strict_csp_does_not_report_missing_policy():
    policy = "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    findings = run(HeadersScanner(), context(response([("content-security-policy", policy)])))
    assert "HDR-010" not in ids(findings)
    assert "HDR-015" not in ids(findings)
    assert "HDR-020" not in ids(findings)


def test_unsafe_inline_is_reported():
    policy = "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'"
    findings = run(HeadersScanner(), context(response([("content-security-policy", policy)])))
    assert "HDR-012" in ids(findings)


def test_short_hsts_max_age_is_reported():
    findings = run(HeadersScanner(), context(response([("strict-transport-security", "max-age=600")])))
    assert "HDR-002" in ids(findings)


def test_full_headers_produce_no_header_findings():
    pairs = [
        ("content-security-policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"),
        ("strict-transport-security", "max-age=31536000; includeSubDomains"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "camera=()"),
        ("cross-origin-opener-policy", "same-origin"),
    ]
    findings = run(HeadersScanner(), context(response(pairs)))
    assert findings == []


# -- cookie scanner ---------------------------------------------------------

def test_cookie_flags_are_reported_per_problem():
    result = response([("set-cookie", "session=abc; Path=/")])
    findings = run(CookieScanner(), context(result))
    reported = ids(findings)
    assert {"CKY-001", "CKY-002", "CKY-003"} <= reported
    secure_finding = next(f for f in findings if f.id == "CKY-001")
    assert secure_finding.severity is Severity.HIGH          # session cookie, so escalated


def test_hardened_cookie_is_clean():
    result = response([("set-cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")])
    assert run(CookieScanner(), context(result)) == []


def test_multiple_set_cookie_headers_are_all_seen():
    result = response([
        ("set-cookie", "a=1; Secure; HttpOnly; SameSite=Lax"),
        ("set-cookie", "b=2; Path=/"),
    ])
    findings = run(CookieScanner(), context(result))
    assert any("b" in finding.evidence for finding in findings)


# -- soft 404 ---------------------------------------------------------------

def test_soft_404_detection():
    baseline = response(body="<html>not found</html>", status=200)
    same = response(body="<html>not found</html>", status=200)
    different = response(body="ref: refs/heads/main\n", status=200)
    assert _looks_like_soft_404(same, baseline) is True
    assert _looks_like_soft_404(different, baseline) is False
    assert _looks_like_soft_404(different, None) is False


# -- presentation -----------------------------------------------------------

def test_remediation_escapes_html_and_marks_code():
    rendered = str(format_remediation("Add the header.\n\nX-Frame-Options: DENY"))
    assert "<script>" not in str(format_remediation("<script>alert(1)</script>"))
    assert "snippet" in rendered
    assert "X-Frame-Options: DENY" in rendered


def test_pdf_is_generated():
    report = Report(
        target=Target.parse("example.com"),
        findings=[Finding("HDR-010", "CSP missing", Severity.HIGH, Category.HEADERS,
                          "summary", "impact", "evidence line", "Content-Security-Policy: default-src 'self'")],
    )
    payload = build_pdf(report, Settings())
    assert payload.startswith(b"%PDF")
    assert len(payload) > 1000
