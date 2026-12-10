"""Version and stack disclosure from headers and page metadata."""
from __future__ import annotations

import re

from app.models.finding import Category, Finding, Severity
from app.scanners.base import ScanContext

VERSIONED = re.compile(r"\d+\.\d+", re.IGNORECASE)


class DisclosureScanner:
    name = "disclosure"
    category = Category.DISCLOSURE

    async def run(self, context: ScanContext) -> list[Finding]:
        headers = context.page.headers
        findings: list[Finding] = []
        disclosed: dict[str, str] = {}

        for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache"):
            value = headers.get(name, "")
            if value:
                disclosed[name] = value

        banner = headers.get("server", "")
        if banner and VERSIONED.search(banner):
            findings.append(Finding(
                id="DSC-001",
                title="The server advertises its exact version",
                severity=Severity.LOW,
                category=self.category,
                summary="The response header names the server software and version.",
                impact=(
                    "An attacker can skip straight to public exploits for that version instead of probing "
                    "blindly. This is not a vulnerability on its own, but it shortens the work of finding one."
                ),
                evidence=f"Server: {banner}",
                remediation=(
                    "Turn the version banner off: nginx `server_tokens off;`, Apache `ServerTokens Prod` "
                    "and `ServerSignature Off`, or the equivalent setting on your host."
                ),
                references=["https://owasp.org/www-project-secure-headers/"],
            ))
        if headers.get("x-powered-by"):
            findings.append(Finding(
                id="DSC-002",
                title="X-Powered-By discloses the framework",
                severity=Severity.LOW,
                category=self.category,
                summary="The application framework and often its version are published in a header.",
                impact="It tells an attacker which framework-specific bugs are worth trying first.",
                evidence=f"X-Powered-By: {headers['x-powered-by']}",
                remediation="Remove the header at the framework or proxy level (for Express: app.disable('x-powered-by')).",
                references=[],
            ))

        page_text = context.page.text[:200_000]
        generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', page_text, re.IGNORECASE)
        if generator:
            findings.append(Finding(
                id="DSC-003",
                title="The page reveals its generator in a meta tag",
                severity=Severity.INFO,
                category=self.category,
                summary="A generator meta tag names the CMS or site builder.",
                impact="It narrows down which CMS exploits and default paths are worth trying.",
                evidence=f'<meta name="generator" content="{generator.group(1)}">',
                remediation="Remove the generator meta tag from the page template.",
                references=[],
            ))

        context.facts["disclosed_headers"] = disclosed
        return findings
