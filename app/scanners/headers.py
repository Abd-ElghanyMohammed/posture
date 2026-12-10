"""HTTP security header checks, including a real CSP evaluation."""
from __future__ import annotations

import re

from app.models.finding import Category, Finding, Severity
from app.scanners.base import ScanContext

MIN_HSTS_MAX_AGE = 15_552_000  # six months, the usual baseline


def _parse_max_age(value: str) -> int | None:
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value or "", re.IGNORECASE)
    return int(match.group(1)) if match else None


class HeadersScanner:
    name = "headers"
    category = Category.HEADERS

    async def run(self, context: ScanContext) -> list[Finding]:
        headers = context.page.headers
        findings: list[Finding] = []
        findings += self._hsts(headers)
        findings += self._csp(headers)
        findings += self._frame_protection(headers)
        findings += self._nosniff(headers)
        findings += self._referrer(headers)
        findings += self._permissions(headers)
        findings += self._cross_origin(headers)
        return findings

    # -- HSTS ------------------------------------------------------------
    def _hsts(self, headers: dict[str, str]) -> list[Finding]:
        value = headers.get("strict-transport-security", "")
        if not value:
            return [Finding(
                id="HDR-001",
                title="Strict-Transport-Security header is missing",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="The site never tells browsers to stay on HTTPS for this domain.",
                impact=(
                    "A visitor on a hostile network can be pushed back to plain HTTP on the next visit, "
                    "where their session cookie or login form can be read and modified. Without HSTS the "
                    "padlock only protects the current request, not the next one."
                ),
                evidence="No Strict-Transport-Security header in the response.",
                remediation=(
                    "Send HSTS on every HTTPS response, starting with a short max-age while you confirm "
                    "the site works over HTTPS only:\n\n"
                    "Strict-Transport-Security: max-age=31536000; includeSubDomains"
                ),
                references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"],
            )]
        max_age = _parse_max_age(value)
        findings: list[Finding] = []
        if max_age is None or max_age < MIN_HSTS_MAX_AGE:
            findings.append(Finding(
                id="HDR-002",
                title="HSTS max-age is too short to be effective",
                severity=Severity.LOW,
                category=self.category,
                summary="Browsers forget the HTTPS-only rule almost immediately.",
                impact="With a short max-age the protection lapses between visits, so a downgrade attempt only has to wait.",
                evidence=f"Strict-Transport-Security: {value}",
                remediation="Raise max-age to at least 15552000 (six months); 31536000 is the common choice.",
                references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"],
            ))
        if "includesubdomains" not in value.lower():
            findings.append(Finding(
                id="HDR-003",
                title="HSTS does not cover subdomains",
                severity=Severity.INFO,
                category=self.category,
                summary="Only the exact host is pinned to HTTPS.",
                impact="A subdomain served over plain HTTP can still be attacked, and a cookie scoped to the parent domain may travel over it.",
                evidence=f"Strict-Transport-Security: {value}",
                remediation="Add includeSubDomains once every subdomain is HTTPS-ready: max-age=31536000; includeSubDomains",
                references=[],
            ))
        return findings

    # -- CSP -------------------------------------------------------------
    def _csp(self, headers: dict[str, str]) -> list[Finding]:
        enforcing = headers.get("content-security-policy", "")
        report_only = headers.get("content-security-policy-report-only", "")
        if not enforcing and not report_only:
            return [Finding(
                id="HDR-010",
                title="Content-Security-Policy is missing",
                severity=Severity.HIGH,
                category=self.category,
                summary="Nothing constrains which scripts the browser will run on this page.",
                impact=(
                    "Any injected script runs with full page privileges: it can read the DOM, take session "
                    "tokens and post them elsewhere. CSP is the main defence that turns a markup injection "
                    "into a harmless one, and it is the single highest-value header to add."
                ),
                evidence="No Content-Security-Policy header in the response.",
                remediation=(
                    "Start in report-only mode, collect violations, then enforce. A workable baseline:\n\n"
                    "Content-Security-Policy: default-src 'self'; object-src 'none'; "
                    "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
                ),
                references=[
                    "https://developer.mozilla.org/docs/Web/HTTP/CSP",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
                ],
            )]
        if not enforcing and report_only:
            return [Finding(
                id="HDR-011",
                title="Content-Security-Policy is report-only",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="The policy observes violations but blocks nothing.",
                impact="Report-only mode is a rollout step, not protection: injected scripts still execute.",
                evidence=f"Content-Security-Policy-Report-Only: {_shorten(report_only)}",
                remediation="Once the reports are clean, send the same policy as Content-Security-Policy.",
                references=["https://developer.mozilla.org/docs/Web/HTTP/CSP"],
            )]

        policy = enforcing
        lowered = policy.lower()
        findings: list[Finding] = []

        if "unsafe-inline" in lowered:
            findings.append(Finding(
                id="HDR-012",
                title="CSP allows inline scripts ('unsafe-inline')",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="The policy permits inline <script> blocks, the most common injection sink.",
                impact="An attacker who can get text into the page can run script through an inline block, which is exactly what CSP should stop.",
                evidence=f"Content-Security-Policy: {_shorten(policy)}",
                remediation="Move inline handlers into files, then use nonces or hashes: script-src 'nonce-<random>' 'strict-dynamic'.",
                references=["https://developer.mozilla.org/docs/Web/HTTP/CSP"],
            ))
        if "unsafe-eval" in lowered:
            findings.append(Finding(
                id="HDR-013",
                title="CSP allows 'unsafe-eval'",
                severity=Severity.LOW,
                category=self.category,
                summary="String-to-code evaluation is allowed.",
                impact="eval() and new Function() turn any data-handling bug into script execution.",
                evidence=f"Content-Security-Policy: {_shorten(policy)}",
                remediation="Remove 'unsafe-eval' and replace eval-style code with direct calls or JSON.parse.",
                references=[],
            ))
        if re.search(r"(script-src|default-src)[^;]*(\s\*|\shttps?:)(\s|;|$)", lowered):
            findings.append(Finding(
                id="HDR-014",
                title="CSP uses a wildcard script source",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="Scripts may be loaded from any host (or any host over a scheme).",
                impact="A wildcard source lets an attacker host their payload anywhere and still satisfy the policy.",
                evidence=f"Content-Security-Policy: {_shorten(policy)}",
                remediation="List the exact origins you load scripts from, and prefer nonce or hash based script-src.",
                references=[],
            ))
        if "frame-ancestors" not in lowered:
            findings.append(Finding(
                id="HDR-015",
                title="CSP has no frame-ancestors directive",
                severity=Severity.LOW,
                category=self.category,
                summary="The policy does not say who may frame the site.",
                impact="Framing protection then depends entirely on X-Frame-Options, which browsers are phasing out.",
                evidence=f"Content-Security-Policy: {_shorten(policy)}",
                remediation="Add frame-ancestors 'none' (or list the one origin that legitimately embeds you).",
                references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors"],
            ))
        if "object-src" not in lowered:
            findings.append(Finding(
                id="HDR-016",
                title="CSP has no object-src directive",
                severity=Severity.INFO,
                category=self.category,
                summary="Legacy plugin content (Flash, Java applets) is not blocked.",
                impact="Object and embed tags inherit default-src, which is often broader than needed.",
                evidence=f"Content-Security-Policy: {_shorten(policy)}",
                remediation="Add object-src 'none'.",
                references=[],
            ))
        return findings

    # -- framing ---------------------------------------------------------
    def _frame_protection(self, headers: dict[str, str]) -> list[Finding]:
        xfo = headers.get("x-frame-options", "")
        csp = headers.get("content-security-policy", "").lower()
        if "frame-ancestors" in csp:
            return []
        if not xfo:
            return [Finding(
                id="HDR-020",
                title="No clickjacking protection",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="The page can be embedded in an attacker's frame.",
                impact=(
                    "A hostile page can load this site invisibly and place its own buttons on top, so a "
                    "logged-in user clicks 'delete' or 'pay' while believing they are somewhere else."
                ),
                evidence="Neither X-Frame-Options nor a CSP frame-ancestors directive is present.",
                remediation=(
                    "Send both, since older browsers only read X-Frame-Options:\n\n"
                    "X-Frame-Options: DENY\n"
                    "Content-Security-Policy: frame-ancestors 'none'"
                ),
                references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options"],
            )]
        if xfo.lower() not in ("deny", "sameorigin"):
            return [Finding(
                id="HDR-021",
                title="X-Frame-Options uses an invalid value",
                severity=Severity.LOW,
                category=self.category,
                summary="Browsers ignore the header when the value is not DENY or SAMEORIGIN.",
                impact="The header is present, so it looks like protection in a review, but nothing is enforced.",
                evidence=f"X-Frame-Options: {xfo}",
                remediation="Use DENY, or SAMEORIGIN if the site frames itself.",
                references=[],
            )]
        return []

    # -- nosniff ---------------------------------------------------------
    def _nosniff(self, headers: dict[str, str]) -> list[Finding]:
        if headers.get("x-content-type-options", "").lower() == "nosniff":
            return []
        return [Finding(
            id="HDR-030",
            title="X-Content-Type-Options is missing",
            severity=Severity.LOW,
            category=self.category,
            summary="Browsers may guess a file's type instead of trusting the declared one.",
            impact=(
                "An uploaded image or text file that contains markup can be sniffed as HTML and executed "
                "in the site's origin, which turns a file upload into stored cross-site scripting."
            ),
            evidence="No X-Content-Type-Options header in the response.",
            remediation="X-Content-Type-Options: nosniff",
            references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options"],
        )]

    # -- referrer --------------------------------------------------------
    def _referrer(self, headers: dict[str, str]) -> list[Finding]:
        value = headers.get("referrer-policy", "")
        if not value:
            return [Finding(
                id="HDR-040",
                title="Referrer-Policy is missing",
                severity=Severity.LOW,
                category=self.category,
                summary="Full URLs, including tokens in query strings, leak to other sites.",
                impact=(
                    "When a visitor clicks an outbound link, the browser sends the current page URL as the "
                    "Referer. Password reset and invitation links carry their token in that URL, so it can "
                    "end up in a third party's logs."
                ),
                evidence="No Referrer-Policy header in the response.",
                remediation="Referrer-Policy: strict-origin-when-cross-origin",
                references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy"],
            )]
        if "unsafe-url" in value.lower():
            return [Finding(
                id="HDR-041",
                title="Referrer-Policy sends full URLs everywhere",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="The strictest possible leakage setting is enabled.",
                impact="Every outbound click hands the full page URL, path and query string included, to the destination.",
                evidence=f"Referrer-Policy: {value}",
                remediation="Use strict-origin-when-cross-origin; keep full URLs for same-origin requests only.",
                references=[],
            )]
        return []

    # -- permissions -----------------------------------------------------
    def _permissions(self, headers: dict[str, str]) -> list[Finding]:
        if headers.get("permissions-policy"):
            return []
        if headers.get("feature-policy"):
            return [Finding(
                id="HDR-051",
                title="Only the deprecated Feature-Policy is set",
                severity=Severity.INFO,
                category=self.category,
                summary="Feature-Policy has been replaced by Permissions-Policy.",
                impact="Newer browsers ignore the old header, so device features are not actually restricted.",
                evidence=f"Feature-Policy: {headers.get('feature-policy')}",
                remediation="Rename the header to Permissions-Policy and use the new directive syntax.",
                references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy"],
            )]
        return [Finding(
            id="HDR-050",
            title="Permissions-Policy is missing",
            severity=Severity.INFO,
            category=self.category,
            summary="No policy limits camera, microphone, geolocation or payment access.",
            impact=(
                "Third-party frames can request powerful browser features from your origin. The default is "
                "usually safe in modern browsers, but an explicit policy removes the ambiguity."
            ),
            evidence="No Permissions-Policy header in the response.",
            remediation="Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()",
            references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy"],
        )]

    # -- cross-origin isolation ------------------------------------------
    def _cross_origin(self, headers: dict[str, str]) -> list[Finding]:
        if headers.get("cross-origin-opener-policy"):
            return []
        return [Finding(
            id="HDR-060",
            title="Cross-Origin-Opener-Policy is not set",
            severity=Severity.INFO,
            category=self.category,
            summary="Windows opened from this page share a browsing context group with it.",
            impact="A page you open via window.open keeps a handle on your window, which enables cross-window scripting attacks (XS-Leaks).",
            evidence="No Cross-Origin-Opener-Policy header in the response.",
            remediation="Cross-Origin-Opener-Policy: same-origin",
            references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy"],
        )]


def _shorten(value: str, limit: int = 220) -> str:
    value = " ".join(value.split())
    return value if len(value) <= limit else value[:limit] + "..."
