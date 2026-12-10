"""The scanner registry. Order here is the order they run in the report."""
from __future__ import annotations

from app.scanners.authenticated import AuthenticatedScanner
from app.scanners.base import Scanner
from app.scanners.cookies import CookieScanner
from app.scanners.disclosure import DisclosureScanner
from app.scanners.headers import HeadersScanner
from app.scanners.mixed_content import MixedContentScanner
from app.scanners.paths import PathScanner
from app.scanners.tls import TlsScanner
from app.scanners.transport import TransportScanner

EXTERNAL_SCANNERS: tuple[Scanner, ...] = (
    TlsScanner(),
    TransportScanner(),
    HeadersScanner(),
    CookieScanner(),
    PathScanner(),
    MixedContentScanner(),
    DisclosureScanner(),
)

# Only run when the caller supplied a credential for a verified target.
INTERNAL_SCANNERS: tuple[Scanner, ...] = (AuthenticatedScanner(),)

# Kept for callers that only ever run the public checks.
SCANNERS = EXTERNAL_SCANNERS
