"""Transport checks: does plain HTTP get upgraded to HTTPS?"""
from __future__ import annotations

from app.models.finding import Category, Finding, Severity
from app.scanners.base import ScanContext


class TransportScanner:
    name = "transport"
    category = Category.TRANSPORT

    async def run(self, context: ScanContext) -> list[Finding]:
        plain = context.insecure
        if context.target.scheme != "https":
            return [Finding(
                id="TRN-002",
                title="The audited address is plain HTTP",
                severity=Severity.HIGH,
                category=self.category,
                summary="The site is reachable without TLS.",
                impact="Everything a visitor sends or receives can be read and changed on the network.",
                evidence=f"Audited URL: {context.target.url}",
                remediation="Serve the site over HTTPS only and redirect http:// to https:// with a 301.",
                references=[],
            )]
        if plain is None or plain.error:
            return []
        location = plain.header("location")
        context.facts["http_redirect"] = {"status": plain.status, "location": location}
        if plain.status in (301, 302, 307, 308) and location.lower().startswith("https://"):
            return []
        if plain.status >= 400:
            # Nothing is served in the clear at this path, so there is nothing to downgrade to.
            return []
        return [Finding(
            id="TRN-001",
            title="Plain HTTP is served without redirecting to HTTPS",
            severity=Severity.MEDIUM,
            category=self.category,
            summary="The http:// address answers instead of sending the browser to https://.",
            impact=(
                "A visitor who types the domain without a scheme stays on plain HTTP, where their traffic "
                "can be read and modified, and any cookie without the Secure flag travels with it."
            ),
            evidence=f"GET http://{context.target.host}/ -> {plain.status}"
                     + (f", Location: {location}" if location else " (no Location header)"),
            remediation=(
                "Add a permanent redirect from http to https at the web server or load balancer, and send HSTS."
            ),
            references=[],
        )]
