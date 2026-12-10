"""Mixed content: HTTPS pages that still pull resources over plain HTTP."""
from __future__ import annotations

import re

from app.models.finding import Category, Finding, Severity
from app.scanners.base import ScanContext

# Only real fetch attributes, so prose and XML namespaces do not create noise.
ACTIVE = re.compile(r"""(?:src|href)\s*=\s*["'](http://[^"'>\s]+)""", re.IGNORECASE)
FORM = re.compile(r"""action\s*=\s*["'](http://[^"'>\s]+)""", re.IGNORECASE)
CSS_URL = re.compile(r"""url\(\s*['"]?(http://[^)'"\s]+)""", re.IGNORECASE)
IGNORED_HOSTS = ("www.w3.org", "w3.org", "localhost", "127.0.0.1", "schemas.", "purl.org", "xmlns")


def _clean(matches: list[str]) -> list[str]:
    out: list[str] = []
    for value in matches:
        host = value.split("//", 1)[-1].split("/")[0].lower()
        if any(ignored in host for ignored in IGNORED_HOSTS):
            continue
        if value not in out:
            out.append(value)
    return out


class MixedContentScanner:
    name = "mixed_content"
    category = Category.CONTENT

    async def run(self, context: ScanContext) -> list[Finding]:
        if context.target.scheme != "https":
            return []
        html = context.page.text
        resources = _clean(ACTIVE.findall(html) + CSS_URL.findall(html))
        forms = _clean(FORM.findall(html))
        context.facts["mixed_content"] = {"resources": resources[:20], "forms": forms[:20]}
        if not resources and not forms:
            return []

        findings: list[Finding] = []
        if resources:
            findings.append(Finding(
                id="CNT-001",
                title="The page loads resources over plain HTTP",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="Part of the page is fetched without TLS even though the page itself is HTTPS.",
                impact=(
                    "The padlock still shows, so visitors believe the page is protected, but an attacker on the "
                    "network can replace those files and run their own script inside the page."
                ),
                evidence=_evidence(resources),
                remediation="Change every http:// reference to https:// (or to a protocol-relative path on your own domain).",
                references=["https://developer.mozilla.org/docs/Web/Security/Mixed_content"],
            ))
        if forms:
            findings.append(Finding(
                id="CNT-002",
                title="A form submits to a plain HTTP endpoint",
                severity=Severity.HIGH,
                category=self.category,
                summary="Form data, potentially including credentials, travels without encryption.",
                impact="Anyone on the path between the visitor and the server can read and modify what the form sends.",
                evidence=_evidence(forms),
                remediation="Point the form action at the https:// endpoint and add HSTS so the browser refuses the downgrade.",
                references=[],
            ))
        return findings


def _evidence(values: list[str]) -> str:
    shown = values[:6]
    lines = "\n".join(shown)
    if len(values) > len(shown):
        lines += f"\n... and {len(values) - len(shown)} more"
    return lines
