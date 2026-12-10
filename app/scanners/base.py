"""Scanner contract.

A scanner is a small, single-purpose object: it receives the context built by
the audit service and returns findings. Adding a check means adding a scanner
and registering it in app/scanners/registry.py, nothing else.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from app.config import Settings
from app.core.http import FetchResult, SafeFetcher
from app.models.finding import Category, Finding
from app.models.report import Target


@dataclass
class ScanContext:
    target: Target
    page: FetchResult
    fetcher: SafeFetcher
    settings: Settings
    insecure: FetchResult | None = None      # plain http:// response, if the host answers it
    baseline: FetchResult | None = None      # response for a random path, for soft-404 comparison
    facts: dict = field(default_factory=dict)  # scanners add the raw data they collected here
    mode: str = "external"
    credentials: object | None = None       # only set for an internal scan


class Scanner(Protocol):
    name: str
    category: Category

    async def run(self, context: ScanContext) -> list[Finding]:
        ...
