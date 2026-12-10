"""Verification proof logic, with DNS and HTTP stubbed out."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.config import Settings
from app.core.http import FetchResult
from app.models.report import Target
from app.services import verification as verification_module
from app.services.verification import VerificationService
from app.storage.db import Database
from app.storage.repositories import DomainRecord, DomainRepository


class StubFetcher:
    """Stands in for SafeFetcher: returns whatever the test configures."""

    def __init__(self, body: str = "", status: int = 404):
        self.body = body
        self.status = status

    async def get(self, url, max_bytes=None, max_redirects=3, same_host_redirects=True):
        return FetchResult(url=url, status=self.status, body=self.body.encode())

    @property
    def client(self):
        return None


def build(tmp_path, fetcher=None, txt=()):
    settings = Settings(database_path=tmp_path / "test.db")
    database = Database(settings.database_path)
    database.initialise()
    domains = DomainRepository(database)
    service = VerificationService(settings, domains, fetcher or StubFetcher())

    async def fake_txt(name, client):
        return list(txt)

    verification_module.dns.txt_records = fake_txt
    return service, domains


def test_pending_domain_is_not_verified(tmp_path):
    service, _ = build(tmp_path)
    assert service.is_verified("example.com") is False


def test_dns_txt_proof_verifies_the_domain(tmp_path):
    service, domains = build(tmp_path)
    record = service.record("example.com")
    service_txt = (f"posture-verify={record.token}",)
    service, domains = build(tmp_path, txt=service_txt)

    result = asyncio.run(service.verify(Target.parse("example.com")))
    assert result.verified is True
    assert result.method == "dns_txt"
    assert domains.get("example.com").status == "verified"


def test_wrong_token_does_not_verify(tmp_path):
    service, domains = build(tmp_path, txt=("posture-verify=not-the-token",))
    service.record("example.com")
    result = asyncio.run(service.verify(Target.parse("example.com")))
    assert result.verified is False
    assert domains.get("example.com").status == "pending"


def test_verification_file_proof_verifies_the_domain(tmp_path):
    service, domains = build(tmp_path)
    record = service.record("example.com")
    service, domains = build(tmp_path, fetcher=StubFetcher(body=record.token, status=200))

    result = asyncio.run(service.verify(Target.parse("example.com")))
    assert result.verified is True
    assert result.method == "http_file"


def test_expired_verification_is_not_valid(tmp_path):
    service, domains = build(tmp_path)
    domains.upsert(DomainRecord(
        host="example.com",
        token="t",
        status="verified",
        method="dns_txt",
        expires_at=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
    ))
    assert service.is_verified("example.com") is False


def test_owner_domains_are_seeded_verified(tmp_path):
    settings = Settings(database_path=tmp_path / "demo.db", demo_targets=("Example.com/",))
    database = Database(settings.database_path)
    database.initialise()
    domains = DomainRepository(database)
    service = VerificationService(settings, domains, StubFetcher())

    assert service.seed_owner_domains() == ["example.com"]
    assert service.is_verified("example.com") is True
    assert domains.get("example.com").method == "owner_config"
