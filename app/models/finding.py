"""Finding model: one check result, written for a client to read."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}[self.value]

    @property
    def rank(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[self.value]

    @property
    def label(self) -> str:
        return self.value.capitalize()


class Category(str, Enum):
    HEADERS = "Security headers"
    TLS = "TLS and certificate"
    COOKIES = "Cookies"
    EXPOSURE = "Exposed paths and files"
    DISCLOSURE = "Information disclosure"
    CONTENT = "Page content"
    TRANSPORT = "Transport"


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    category: Category
    summary: str          # what it is, one line
    impact: str           # what it means in plain language
    evidence: str         # exactly what was observed
    remediation: str      # concrete fix, may include a code block
    references: list[str] = field(default_factory=list)
    # Which scan produced this: "external" (what a stranger sees) or
    # "internal" (what an authenticated user sees).
    mode: str = "external"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category.value,
            "summary": self.summary,
            "impact": self.impact,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": self.references,
            "mode": self.mode,
        }
