"""Report aggregate: findings, score and the facts collected during the scan."""
from __future__ import annotations

import ipaddress
import json
import base64
import secrets

from app.core import tokens
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

from app.core.errors import InvalidTarget
from app.models.finding import Category, Finding, Severity


@dataclass(frozen=True)
class Target:
    """A scan target: an https/http host with an optional base path."""

    host: str
    path: str = "/"
    scheme: str = "https"

    @property
    def key(self) -> str:
        """Lowercase host, used for DNS lookups and storage keys."""
        return self.host.lower()

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}{self.path}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}"

    @classmethod
    def parse(cls, raw: str) -> "Target":
        text = (raw or "").strip()
        if not text:
            raise InvalidTarget("Enter the address of the site you want to audit.")
        if "://" not in text:
            text = "https://" + text
        parsed = urlparse(text)
        if parsed.scheme not in ("http", "https"):
            raise InvalidTarget("Only http and https addresses can be audited.")
        if parsed.username or parsed.password:
            raise InvalidTarget("Do not put credentials in the address.")
        # urlparse lowercases .hostname, so take the host from netloc to keep the
        # owner's own capitalisation for display.
        host = parsed.netloc.rsplit("@", 1)[-1]
        host = host[1:].split("]")[0] if host.startswith("[") else host.split(":")[0]
        host = host.rstrip(".")
        if not host or "." not in host:
            raise InvalidTarget("That does not look like a domain name.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise InvalidTarget("Audits run on domain names, not IP addresses.")
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        return cls(host=host, path=path, scheme=parsed.scheme)


@dataclass
class Report:
    target: Target
    findings: list[Finding]
    facts: dict = field(default_factory=dict)
    scanned_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    duration_ms: int = 0
    id: str = field(default_factory=lambda: secrets.token_urlsafe(9))
    # "external" or "internal"; internal reports also contain the external findings.
    mode: str = "external"
    # Rendering skin. Never touches findings, evidence or score.
    theme: dict = field(default_factory=dict)
    # Who asked for it. Empty for an anonymous scan; a signed-in scan is only
    # ever readable by that account unless it is explicitly shared by link.
    owner_id: str = ""

    # -- scoring ---------------------------------------------------------
    @property
    def score(self) -> int:
        penalty = sum(f.severity.weight for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        score = self.score
        for threshold, grade in ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (40, "E")):
            if score >= threshold:
                return grade
        return "F"

    @property
    def counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    @property
    def headline(self) -> str:
        """One sentence a client reads first."""
        counts = self.counts
        if counts["critical"]:
            return f"{counts['critical']} critical issue{'s' if counts['critical'] > 1 else ''} need fixing first"
        if counts["high"]:
            return f"{counts['high']} high severity issue{'s' if counts['high'] > 1 else ''} found"
        if counts["medium"]:
            return "No critical issues; medium severity gaps remain"
        if counts["low"]:
            return "Solid baseline with a few hardening gaps"
        return "No issues found in the checks that were run"

    @property
    def theme_obj(self):
        """The resolved theme for rendering. Never affects findings."""
        from app.models.theme import from_payload

        return from_payload(self.theme or None)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (f.severity.rank, f.category.value, f.title))

    def by_category(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = {}
        for finding in self.sorted_findings():
            grouped.setdefault(finding.category.value, []).append(finding)
        return grouped

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "target": self.target.url,
            "host": self.target.host,
            "scanned_at": self.scanned_at.isoformat(),
            "duration_ms": self.duration_ms,
            "score": self.score,
            "grade": self.grade,
            "headline": self.headline,
            "counts": self.counts,
            "mode": self.mode,
            "theme": self.theme,
            "facts": self.facts,
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }

    # -- signed link -----------------------------------------------------
    # The token carries the report so a link works on a host with no shared
    # disk, but it is signed and it expires. A link that was not issued here,
    # or that has been changed, is refused before anything is decompressed.
    def share_token(self, secret: str, ttl_seconds: int) -> str:
        return tokens.sign(self.to_dict(), secret, ttl_seconds)

    @classmethod
    def from_token(cls, token: str, secret: str) -> "Report | None":
        try:
            return cls.from_json(json.dumps(tokens.open_token(token, secret)))
        except tokens.BadToken:
            return None

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, payload: str) -> "Report":
        data = json.loads(payload)
        target = Target.parse(data["target"])
        findings = [
            Finding(
                id=f["id"],
                title=f["title"],
                severity=Severity(f["severity"]),
                category=Category(f["category"]),
                summary=f["summary"],
                impact=f["impact"],
                evidence=f["evidence"],
                remediation=f["remediation"],
                references=f.get("references", []),
                mode=f.get("mode", "external"),
            )
            for f in data["findings"]
        ]
        return cls(
            id=data["id"],
            target=target,
            findings=findings,
            facts=data.get("facts", {}),
            scanned_at=datetime.fromisoformat(data["scanned_at"]),
            duration_ms=data.get("duration_ms", 0),
            mode=data.get("mode", "external"),
            theme=data.get("theme", {}),
        )
