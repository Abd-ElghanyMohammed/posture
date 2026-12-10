"""Credentials for an internal scan.

The rule this module exists to enforce: a credential lives in memory for one
scan and nowhere else. It is never written to the database, the report, the log
or the PDF, and anything quoted from an authenticated response is redacted
before a finding is built.
"""
from __future__ import annotations

from dataclasses import dataclass

REDACTED = "[redacted]"

# Header names whose values never appear in evidence.
SENSITIVE_HEADERS = (
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "proxy-authorization",
)


@dataclass(frozen=True)
class Credentials:
    """A session cookie or a bearer token, supplied for a single scan."""

    kind: str   # "cookie" or "bearer"
    value: str

    def __post_init__(self) -> None:
        if self.kind not in ("cookie", "bearer"):
            raise ValueError("kind must be 'cookie' or 'bearer'")
        if not self.value.strip():
            raise ValueError("credential is empty")

    def headers(self) -> dict[str, str]:
        if self.kind == "cookie":
            return {"Cookie": self.value}
        return {"Authorization": f"Bearer {self.value}"}

    def __repr__(self) -> str:  # never leak into a log line
        return f"Credentials(kind={self.kind!r}, value={REDACTED})"

    __str__ = __repr__


def redact(value: str) -> str:
    """Strip anything that looks like a secret from a string bound for a report."""
    if not value:
        return value
    for name in SENSITIVE_HEADERS:
        value = _redact_header(value, name)
    return value


def _redact_header(text: str, name: str) -> str:
    lowered = text.lower()
    out: list[str] = []
    index = 0
    while True:
        found = lowered.find(f"{name}:", index)
        if found == -1:
            out.append(text[index:])
            return "".join(out)
        end = text.find("\n", found)
        end = len(text) if end == -1 else end
        out.append(text[index:found])
        out.append(f"{text[found:found + len(name) + 1]} {REDACTED}")
        index = end
