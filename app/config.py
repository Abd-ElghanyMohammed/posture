"""Application settings.

Every knob is read from the environment so the same code runs locally and on the
host without edits. Defaults are safe for a public deployment: no demo domains,
short report cache, one scan per domain every few minutes.
"""
from __future__ import annotations

import os
import secrets as _secrets
from dataclasses import dataclass, field
from pathlib import Path


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _csv(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name, "")
    return tuple(part.strip() for part in raw.split(",") if part.strip())


@dataclass(frozen=True)
class Settings:
    app_name: str = "Posture"
    tagline: str = "Website security audit"
    author_name: str = os.environ.get("POSTURE_AUTHOR_NAME", "Mohamed Abd-Elghany")
    author_url: str = os.environ.get("POSTURE_AUTHOR_URL", "https://github.com/Abd-ElghanyMohammed")
    base_url: str = os.environ.get("POSTURE_BASE_URL", "http://127.0.0.1:8000")

    database_path: Path = Path(os.environ.get("POSTURE_DB_PATH", "data/posture.db"))

    # Signs report links. Must be set in any real deployment: a link signed with
    # one instance's throwaway key will not open on another. Local runs get a
    # per-process key so nothing is ever signed with a published constant.
    secret_key: str = os.environ.get("POSTURE_SECRET", "")
    report_link_days: int = _int("POSTURE_REPORT_LINK_DAYS", 30)

    # Reports younger than this are served from cache instead of re-scanning.
    report_cache_minutes: int = _int("POSTURE_REPORT_CACHE_MINUTES", 30)
    # Minimum gap between two live scans of the same host, regardless of caller.
    scan_cooldown_seconds: int = _int("POSTURE_SCAN_COOLDOWN_SECONDS", 300)
    # How long a completed ownership check stays valid.
    verification_days: int = _int("POSTURE_VERIFICATION_DAYS", 90)

    request_timeout_seconds: float = float(os.environ.get("POSTURE_REQUEST_TIMEOUT", "8"))
    max_page_bytes: int = _int("POSTURE_MAX_PAGE_BYTES", 3_000_000)
    max_probe_bytes: int = _int("POSTURE_MAX_PROBE_BYTES", 65_536)
    probe_concurrency: int = _int("POSTURE_PROBE_CONCURRENCY", 6)

    # Operator-asserted domains the owner has told us they own (used for the
    # demo report on the author's own site). Left empty on a shared deployment.
    demo_targets: tuple[str, ...] = field(default_factory=lambda: _csv("POSTURE_DEMO_TARGETS"))

    @property
    def demo_entries(self) -> list[tuple[str, str]]:
        """Operator-asserted targets, each with the basis for scanning it.

        An entry is `host` or `host|note`. The note is what the report prints on
        its ownership line, so a check made on someone else's instruction says
        exactly that instead of implying a DNS proof that never happened.
        """
        entries = []
        for raw in self.demo_targets:
            host, _, note = raw.partition("|")
            host = host.strip()
            if host:
                entries.append((host, note.strip()))
        return entries

    user_agent: str = os.environ.get(
        "POSTURE_USER_AGENT",
        "PostureAudit/1.0 (+authorized security audit; contact via report page)",
    )

    @property
    def signing_key(self) -> str:
        return self.secret_key or _FALLBACK_KEY

    @property
    def report_link_seconds(self) -> int:
        return max(1, self.report_link_days) * 86_400

    def __post_init__(self) -> None:  # pragma: no cover - trivial
        if isinstance(self.database_path, str):
            object.__setattr__(self, "database_path", Path(self.database_path))


# One random key per process. Fine for local runs and tests, and deliberately
# useless on a shared host, where POSTURE_SECRET has to be set.
_FALLBACK_KEY = _secrets.token_urlsafe(32)

settings = Settings()
