"""The audit orchestrator.

Responsibilities: enforce the verification gate, reuse a recent report instead
of hammering the target, build the scan context, run every scanner, and persist
the result. Scanners are independent: one failing is recorded and does not
cancel the rest of the report.
"""
from __future__ import annotations

import asyncio
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.config import Settings
from app.core.errors import ModeRequiresCredentials,  FetchFailed, RateLimited, TargetNotVerified
from app.core.http import SafeFetcher
from app.models.finding import Category, Finding, Severity
from app.models.report import Report, Target
from app.scanners.base import ScanContext
from app.scanners.registry import EXTERNAL_SCANNERS, INTERNAL_SCANNERS
from app.services.verification import VerificationService
from app.storage.repositories import ReportRepository

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@dataclass
class AuditOutcome:
    report: Report
    cached: bool


class AuditService:
    def __init__(
        self,
        settings: Settings,
        fetcher: SafeFetcher,
        reports: ReportRepository,
        verifications: VerificationService,
    ) -> None:
        self._settings = settings
        self._fetcher = fetcher
        self._reports = reports
        self._verifications = verifications
        self._last_scan: dict[str, float] = {}

    async def run(
        self,
        target: Target,
        force: bool = False,
        mode: str = "external",
        credentials: object | None = None,
        declared_stack: tuple[str, ...] = (),
        theme: dict | None = None,
        on_stage: object | None = None,
        owner_id: str = "",
    ) -> AuditOutcome:
        if mode not in ("external", "internal"):
            raise ModeRequiresCredentials("Unknown scan mode.")
        # An internal scan without a credential is refused here, before any
        # request is made. The mode is not a label the caller can set to look thorough.
        if mode == "internal" and credentials is None:
            raise ModeRequiresCredentials(
                "An internal scan needs a session cookie or token. Supply one for this scan only."
            )
        if not self._verifications.is_verified(target.key):
            raise TargetNotVerified(
                f"{target.host} is not verified yet. Prove you control it with a DNS TXT record "
                "or the verification file, then run the audit."
            )

        cached = self._reports.latest_for(
            target.url, timedelta(minutes=self._settings.report_cache_minutes)
        )
        if cached and not force:
            return AuditOutcome(report=cached, cached=True)

        last = self._last_scan.get(target.key, 0.0)
        elapsed = time.time() - last
        if last and elapsed < self._settings.scan_cooldown_seconds:
            wait = int(self._settings.scan_cooldown_seconds - elapsed)
            raise RateLimited(
                f"{target.host} was scanned less than {self._settings.scan_cooldown_seconds // 60} "
                f"minutes ago. Try again in {wait} seconds."
            )

        started = time.perf_counter()
        page = await self._fetcher.fetch_page(target.url)
        insecure = await self._fetch_quietly(f"http://{target.host}{target.path}")
        baseline = await self._fetch_quietly(
            f"{target.origin}/posture-not-a-real-path-{secrets.token_hex(6)}"
        )

        scanners = EXTERNAL_SCANNERS + (INTERNAL_SCANNERS if mode == "internal" else ())
        context = ScanContext(
            target=target, page=page, fetcher=self._fetcher,
            settings=self._settings, insecure=insecure, baseline=baseline,
            mode=mode, credentials=credentials,
        )

        async def timed(scanner):
            # The scanners run together, so every one of them is "running" from
            # the start; what the caller learns from this is the moment each
            # one finishes, which is the only honest progress a parallel scan has.
            if on_stage:
                on_stage(scanner.name, "running")
            try:
                return await scanner.run(context)
            finally:
                if on_stage:
                    on_stage(scanner.name, "done")

        results = await asyncio.gather(*(timed(scanner) for scanner in scanners), return_exceptions=True)
        findings: list[Finding] = []
        errors: dict[str, str] = {}
        for scanner, outcome in zip(scanners, results):
            if isinstance(outcome, BaseException):
                errors[scanner.name] = f"{outcome.__class__.__name__}: {outcome}"
                continue
            findings.extend(outcome)

        self._last_scan[target.key] = time.time()
        facts = dict(context.facts)
        facts.update({
            "scanners": [scanner.name for scanner in scanners],
            "mode": mode,
            "credentials_used": credentials is not None,
            "declared_stack": list(declared_stack),
            "scanner_errors": errors,
            "page": {
                "status": page.status,
                "title": _title(page.text),
                "content_type": page.header("content-type"),
                "bytes": len(page.body),
                "truncated": page.truncated,
            },
            "server": page.header("server"),
            "verified_by": (
                self._verifications.record(target.key).note
                or self._verifications.record(target.key).method
                or "unknown"
            ),
            "user_agent": self._settings.user_agent,
        })
        if errors and not findings:
            raise FetchFailed("The scan could not collect any results. The site may be blocking automated requests.")

        report = Report(
            target=target,
            findings=findings,
            facts=facts,
            mode=mode,
            duration_ms=int((time.perf_counter() - started) * 1000),
            owner_id=owner_id,
        )
        self._reports.save(report)
        return AuditOutcome(report=report, cached=False)

    async def _fetch_quietly(self, url: str):
        try:
            return await self._fetcher.get(url, max_bytes=8192, max_redirects=0)
        except Exception:  # noqa: BLE001 - optional context, never fatal
            return None


def _title(html: str) -> str:
    match = TITLE_RE.search(html[:20_000])
    return " ".join(match.group(1).split())[:120] if match else ""
