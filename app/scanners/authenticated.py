"""Internal mode: what an authenticated user sees that a stranger does not.

This scanner only runs when the caller supplied a credential for a target whose
ownership is already proven. It re-checks the public-address guard itself before
it sends anything, and every piece of evidence it builds goes through
`redact()` first, so a cookie value or a token cannot end up in a report.
"""
from __future__ import annotations

import re

import httpx

from app.core import dns
from app.core.errors import UnsafeTarget
from app.models.finding import Category, Finding, Severity
from app.scanners.base import ScanContext
from app.services.credentials import redact

FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.IGNORECASE | re.DOTALL)
METHOD_RE = re.compile(r'method\s*=\s*["\']?post', re.IGNORECASE)
TOKEN_RE = re.compile(
    r'name\s*=\s*["\'][^"\']*(csrf|xsrf|_token|authenticity_token|__requestverificationtoken)[^"\']*["\']',
    re.IGNORECASE,
)


class AuthenticatedScanner:
    name = "authenticated"
    category = Category.HEADERS

    async def run(self, context: ScanContext) -> list[Finding]:
        credentials = context.credentials
        if credentials is None:  # the service refuses this before we get here
            return []

        resolution = dns.resolve(context.target.host)
        if not resolution.ok:
            raise UnsafeTarget(resolution.reason or "The host is not publicly routable.")

        url = context.target.url
        settings = context.settings
        async with httpx.AsyncClient(
            timeout=settings.request_timeout_seconds,
            follow_redirects=False,
            headers={**credentials.headers(), "User-Agent": settings.user_agent},
        ) as client:
            response = await client.get(url)

        findings: list[Finding] = []
        body = response.text[: settings.max_page_bytes] if response.content else ""

        if response.status_code in (401, 403):
            findings.append(self._refused(url, response.status_code))
            return findings

        findings.extend(self._cookie_flags(url, response))
        findings.extend(self._caching(url, response))
        findings.extend(self._csrf(url, body))
        context.facts["internal"] = {
            "url": url,
            "status": response.status_code,
            "bytes": len(response.content or b""),
            "credential_kind": getattr(credentials, "kind", "unknown"),
        }
        return findings

    # -- checks ---------------------------------------------------------
    def _refused(self, url: str, status: int) -> Finding:
        return Finding(
            id="AUTH-000",
            title="The supplied credential was refused",
            severity=Severity.INFO,
            category=Category.HEADERS,
            summary="The site answered the authenticated request with an error.",
            impact=(
                "The internal checks could not run, so this report covers only what an outsider sees. "
                "Nothing was retried and no other address was tried with the credential."
            ),
            evidence=redact(f"GET {url} with the supplied credential returned HTTP {status}."),
            remediation="Supply a fresh session cookie or token and run the internal scan again.",
            mode="internal",
        )

    def _cookie_flags(self, url: str, response: httpx.Response) -> list[Finding]:
        cookies = response.headers.get_list("set-cookie")
        if not cookies:
            return []
        findings: list[Finding] = []
        missing_httponly = [c.split("=", 1)[0].strip() for c in cookies if "httponly" not in c.lower()]
        missing_secure = [c.split("=", 1)[0].strip() for c in cookies if "secure" not in c.lower()]
        missing_samesite = [c.split("=", 1)[0].strip() for c in cookies if "samesite" not in c.lower()]

        if missing_httponly:
            findings.append(Finding(
                id="AUTH-010",
                title="Session cookie is readable by scripts",
                severity=Severity.HIGH,
                category=Category.COOKIES,
                summary="A cookie set on the authenticated response is missing HttpOnly.",
                impact=(
                    "Any script running on the page can read this cookie and send it elsewhere, so a single "
                    "injected script becomes a stolen session. This is the flag that makes XSS survivable."
                ),
                evidence=redact(f"Cookie(s) without HttpOnly: {', '.join(missing_httponly)}. Source: GET {url}."),
                remediation="Add HttpOnly to every session cookie:\nSet-Cookie: session=...; HttpOnly; Secure; SameSite=Lax",
                mode="internal",
            ))
        if missing_secure:
            findings.append(Finding(
                id="AUTH-011",
                title="Session cookie can travel over plain HTTP",
                severity=Severity.HIGH,
                category=Category.COOKIES,
                summary="A cookie set on the authenticated response is missing Secure.",
                impact=(
                    "Without Secure the browser will also send this cookie over http://, where anyone on the "
                    "network path can read it."
                ),
                evidence=redact(f"Cookie(s) without Secure: {', '.join(missing_secure)}. Source: GET {url}."),
                remediation="Add Secure to every session cookie and redirect http:// to https://.",
                mode="internal",
            ))
        if missing_samesite:
            findings.append(Finding(
                id="AUTH-012",
                title="Session cookie has no SameSite policy",
                severity=Severity.MEDIUM,
                category=Category.COOKIES,
                summary="A cookie set on the authenticated response is missing SameSite.",
                impact=(
                    "A page on another site can trigger requests that carry this cookie, which is the "
                    "foundation of cross-site request forgery."
                ),
                evidence=redact(f"Cookie(s) without SameSite: {', '.join(missing_samesite)}. Source: GET {url}."),
                remediation="Set SameSite=Lax (or Strict) unless the cookie is genuinely needed in a cross-site flow.",
                mode="internal",
            ))
        return findings

    def _caching(self, url: str, response: httpx.Response) -> list[Finding]:
        cache_control = response.headers.get("cache-control", "").lower()
        if "no-store" in cache_control or "private" in cache_control:
            return []
        return [Finding(
            id="AUTH-020",
            title="Authenticated page may be cached",
            severity=Severity.MEDIUM,
            category=Category.HEADERS,
            summary="The authenticated response is cacheable.",
            impact=(
                "A shared cache, a proxy or a browser's back button can hand this page to the next person on "
                "the device or the network, which is how private pages end up in someone else's history."
            ),
            evidence=redact(f"Cache-Control: {cache_control or 'not set'}. Source: GET {url}."),
            remediation="Send Cache-Control: no-store on every page that is rendered for a signed-in user.",
            mode="internal",
        )]

    def _csrf(self, url: str, body: str) -> list[Finding]:
        if not body:
            return []
        unguarded = 0
        total = 0
        for match in FORM_RE.finditer(body):
            form_html = match.group(0)
            if not METHOD_RE.search(form_html[:200]):
                continue
            total += 1
            if not TOKEN_RE.search(match.group(1)):
                unguarded += 1
        if not total or not unguarded:
            return []
        return [Finding(
            id="AUTH-030",
            title="Form posts without a CSRF token",
            severity=Severity.HIGH,
            category=Category.CONTENT,
            summary=f"{unguarded} of {total} POST forms on the authenticated page carry no anti-CSRF token.",
            impact=(
                "Another site can make a signed-in user submit these forms without their knowledge: change a "
                "password, add an admin, move money. SameSite cookies help, but they are not a substitute for a "
                "token the attacker cannot read."
            ),
            evidence=redact(f"{unguarded} of {total} POST forms had no token field. Source: GET {url}."),
            remediation=(
                "Add a per-session token to every state-changing form and reject the request when it is missing "
                "or wrong. Django, Rails, Laravel and most frameworks already do this by default; check it is not "
                "switched off."
            ),
            mode="internal",
        )]
