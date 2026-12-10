"""Cookie flag checks, grouped per problem so the report stays readable."""
from __future__ import annotations

from http.cookies import SimpleCookie

from app.models.finding import Category, Finding, Severity
from app.scanners.base import ScanContext

SENSITIVE_HINTS = ("sess", "auth", "token", "jwt", "login", "remember", "sid")


class CookieScanner:
    name = "cookies"
    category = Category.COOKIES

    async def run(self, context: ScanContext) -> list[Finding]:
        raw = context.page.all_headers("set-cookie")
        cookies: dict[str, SimpleCookie] = {}
        for header in raw:
            jar = SimpleCookie()
            try:
                jar.load(header)
            except Exception:  # noqa: BLE001 - malformed cookie, skip it
                continue
            for name, morsel in jar.items():
                cookies.setdefault(name, morsel)

        context.facts["cookies"] = [
            {
                "name": name,
                "secure": bool(morsel["secure"]),
                "httponly": bool(morsel["httponly"]),
                "samesite": morsel["samesite"] or "",
                "domain": morsel["domain"] or "",
                "path": morsel["path"] or "",
            }
            for name, morsel in sorted(cookies.items())
        ]
        if not cookies:
            return []

        https = context.target.scheme == "https"
        no_secure = [n for n, m in cookies.items() if https and not m["secure"]]
        no_httponly = [n for n, m in cookies.items() if not m["httponly"]]
        no_samesite = [n for n, m in cookies.items() if not m["samesite"]]
        none_insecure = [n for n, m in cookies.items() if (m["samesite"] or "").lower() == "none" and not m["secure"]]

        findings: list[Finding] = []
        if no_secure:
            sensitive = any(hint in name.lower() for name in no_secure for hint in SENSITIVE_HINTS)
            findings.append(Finding(
                id="CKY-001",
                title="Cookies are sent without the Secure flag",
                severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                category=self.category,
                summary="The browser will also send these cookies over plain HTTP.",
                impact=(
                    "One request to the http:// version of the site, or one downgrade on a public network, puts "
                    "the cookie value on the wire in clear text where it can be copied and replayed."
                ),
                evidence="Missing Secure: " + ", ".join(sorted(no_secure)),
                remediation="Add the Secure attribute to every cookie set over HTTPS, then make the whole site HTTPS-only.",
                references=["https://developer.mozilla.org/docs/Web/HTTP/Cookies"],
            ))
        if no_httponly:
            sensitive = any(hint in name.lower() for name in no_httponly for hint in SENSITIVE_HINTS)
            findings.append(Finding(
                id="CKY-002",
                title="Cookies are readable from JavaScript",
                severity=Severity.MEDIUM if sensitive else Severity.LOW,
                category=self.category,
                summary="The HttpOnly flag is missing, so scripts on the page can read these cookies.",
                impact=(
                    "Any cross-site scripting bug, including one in a third-party widget, can read the cookie "
                    "and send it to the attacker. HttpOnly does not fix the bug, but it removes the payout."
                ),
                evidence="Missing HttpOnly: " + ", ".join(sorted(no_httponly)),
                remediation="Set HttpOnly on session and authentication cookies. Only cookies a script must read should skip it.",
                references=["https://developer.mozilla.org/docs/Web/HTTP/Cookies"],
            ))
        if no_samesite:
            findings.append(Finding(
                id="CKY-003",
                title="Cookies have no SameSite attribute",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="The browser may attach these cookies to requests started by other sites.",
                impact=(
                    "That is what makes cross-site request forgery work: a page on another site can trigger a "
                    "state-changing request that arrives already authenticated."
                ),
                evidence="Missing SameSite: " + ", ".join(sorted(no_samesite)),
                remediation="Use SameSite=Lax by default; SameSite=Strict for cookies that only matter inside the app.",
                references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie/SameSite"],
            ))
        if none_insecure:
            findings.append(Finding(
                id="CKY-004",
                title="SameSite=None cookie without Secure is rejected by browsers",
                severity=Severity.LOW,
                category=self.category,
                summary="Modern browsers drop these cookies entirely.",
                impact="Features that depend on the cookie will silently fail on current Chrome, Firefox and Safari.",
                evidence="SameSite=None without Secure: " + ", ".join(sorted(none_insecure)),
                remediation="Either add Secure (the cookie then only works over HTTPS) or switch to SameSite=Lax.",
                references=[],
            ))
        return findings
