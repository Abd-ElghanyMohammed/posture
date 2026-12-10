"""Domain ownership verification.

A scan is only allowed on a domain the requester has proven they control. Two
proofs are accepted:

  1. a DNS TXT record containing the challenge token, at either
     _posture-challenge.<domain> or <domain>
  2. a file at https://<domain>/.well-known/posture-verify.txt containing it

The result is cached per domain for POSTURE_VERIFICATION_DAYS.
"""
from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from app.config import Settings
from app.core import dns
from app.core.errors import FetchFailed, InvalidTarget, UnsafeTarget
from app.core.http import SafeFetcher
from app.models.report import Target
from app.storage.repositories import DomainRecord, DomainRepository

TOKEN_PREFIX = "posture-verify="
FILE_PATH = "/.well-known/posture-verify.txt"
TXT_HOST_PREFIX = "_posture-challenge."
METHOD_OWNER = "owner_config"


@dataclass
class VerificationAttempt:
    method: str
    checked: str
    passed: bool
    detail: str


@dataclass
class VerificationResult:
    host: str
    verified: bool
    method: str = ""
    attempts: list[VerificationAttempt] = field(default_factory=list)


class VerificationService:
    def __init__(self, settings: Settings, domains: DomainRepository, fetcher: SafeFetcher) -> None:
        self._settings = settings
        self._domains = domains
        self._fetcher = fetcher

    # -- challenge lifecycle ---------------------------------------------
    def record(self, host: str) -> DomainRecord:
        existing = self._domains.get(host)
        if existing:
            return existing
        record = DomainRecord(host=host, token=secrets.token_urlsafe(18), status="pending")
        self._domains.upsert(record)
        return record

    def is_verified(self, host: str) -> bool:
        record = self._domains.get(host)
        return bool(record and record.verified)

    def seed_owner_domains(self) -> list[str]:
        """Mark the operator's own domains verified. Empty unless configured."""
        seeded = []
        for entry, note in self._settings.demo_entries:
            try:
                target = Target.parse(entry)
            except InvalidTarget:
                continue
            self._domains.upsert(DomainRecord(
                host=target.key,
                token="",
                status="verified",
                method=METHOD_OWNER,
                verified_at=datetime.now(timezone.utc).isoformat(),
                note=note or "Owner-asserted domain from POSTURE_DEMO_TARGETS",
            ))
            seeded.append(target.key)
        return seeded

    def instructions(self, host: str) -> dict:
        record = self.record(host)
        return {
            "host": host,
            "status": record.status,
            "verified": record.verified,
            "method": record.method,
            "verified_at": record.verified_at,
            "token": record.token,
            "dns": {
                "record_type": "TXT",
                "name": f"{TXT_HOST_PREFIX}{host}",
                "alt_name": host,
                "value": f"{TOKEN_PREFIX}{record.token}",
            },
            "file": {
                "url": f"https://{host}{FILE_PATH}",
                "path": FILE_PATH,
                "content": record.token,
            },
        }

    # -- verification ----------------------------------------------------
    async def verify(self, target: Target) -> VerificationResult:
        record = self.record(target.key)
        expected = record.token
        result = VerificationResult(host=target.host, verified=False)

        # 1. DNS TXT
        for name in (f"{TXT_HOST_PREFIX}{target.key}", target.key):
            values = await dns.txt_records(name, self._fetcher.client)
            passed = any(expected in value for value in values)
            result.attempts.append(VerificationAttempt(
                method="dns_txt",
                checked=name,
                passed=passed,
                detail=("Found the token in a TXT record." if passed
                        else ("No matching TXT record." if values else "No TXT records at this name.")),
            ))
            if passed:
                self._mark_verified(record, "dns_txt")
                result.verified = True
                result.method = "dns_txt"
                return result

        # 2. Verification file
        url = f"https://{target.host}{FILE_PATH}"
        try:
            response = await self._fetcher.get(url, max_bytes=4096, max_redirects=1)
            body = response.text.strip() if response.ok else ""
            passed = bool(body) and expected in body
            detail = (
                "Found the token in the verification file." if passed
                else (f"File answered {response.status} but did not contain the token." if response.ok
                      else f"File not reachable ({response.error or response.status}).")
            )
        except (UnsafeTarget, InvalidTarget, FetchFailed) as exc:
            passed, detail = False, f"File not reachable ({exc})."
        result.attempts.append(VerificationAttempt(
            method="http_file", checked=url, passed=passed, detail=detail
        ))
        if passed:
            self._mark_verified(record, "http_file")
            result.verified = True
            result.method = "http_file"
        return result

    def _mark_verified(self, record: DomainRecord, method: str) -> None:
        now = datetime.now(timezone.utc)
        record.status = "verified"
        record.method = method
        record.verified_at = now.isoformat()
        record.expires_at = (now + timedelta(days=self._settings.verification_days)).isoformat()
        self._domains.upsert(record)
