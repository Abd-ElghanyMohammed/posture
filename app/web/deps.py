"""Service container shared by the routes."""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request

from app.config import Settings
from app.core.http import SafeFetcher
from app.services.audit import AuditService
from app.services.verification import VerificationService
from app.storage.db import Database
from app.storage.repositories import DomainRepository, ReportRepository


@dataclass
class Services:
    settings: Settings
    database: Database
    fetcher: SafeFetcher
    domains: DomainRepository
    reports: ReportRepository
    verifications: VerificationService
    audit: AuditService


def build_services(settings: Settings) -> Services:
    database = Database(settings.database_path)
    database.initialise()
    fetcher = SafeFetcher(settings)
    domains = DomainRepository(database)
    reports = ReportRepository(database, settings.signing_key)
    verifications = VerificationService(settings, domains, fetcher)
    verifications.seed_owner_domains()
    audit = AuditService(settings, fetcher, reports, verifications)
    return Services(
        settings=settings, database=database, fetcher=fetcher, domains=domains,
        reports=reports, verifications=verifications, audit=audit,
    )


def get_services(request: Request) -> Services:
    return request.app.state.services
