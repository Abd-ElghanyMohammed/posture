"""TLS and certificate facts.

The socket work is blocking, so it runs in a worker thread. Two connections are
made: one that verifies the chain (to catch an invalid certificate) and one that
accepts anything (to read the certificate details and the negotiated protocol).
"""
from __future__ import annotations

import asyncio
import os
import socket
import ssl
import tempfile
from dataclasses import dataclass, field

from app.core import dns
from datetime import datetime, timezone

from app.models.finding import Category, Finding, Severity
from app.scanners.base import ScanContext


@dataclass
class TlsFacts:
    connected: bool = False
    protocol: str = ""
    cipher: str = ""
    issuer: str = ""
    subject: str = ""
    not_before: str = ""
    not_after: str = ""
    days_left: int | None = None
    sans: list[str] = field(default_factory=list)
    verify_error: str = ""
    legacy_protocols: list[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "connected": self.connected,
            "protocol": self.protocol,
            "cipher": self.cipher,
            "issuer": self.issuer,
            "subject": self.subject,
            "valid_from": self.not_before,
            "valid_to": self.not_after,
            "days_left": self.days_left,
            "san_count": len(self.sans),
            "verify_error": self.verify_error,
            "legacy_protocols": self.legacy_protocols,
            "error": self.error,
        }


def _format_name(entries) -> str:
    parts = []
    for rdn in entries or ():
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                parts.append(f"{key}={value}")
    return ", ".join(parts)


def _decode_der(der: bytes) -> dict:
    """Decode a DER certificate without a third-party library."""
    if not der:
        return {}
    path = ""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
            handle.write(pem)
            path = handle.name
        return ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - stdlib decoder, stable for years
    except Exception:  # noqa: BLE001 - details are a bonus, never fatal
        return {}
    finally:
        if path and os.path.exists(path):
            os.unlink(path)


def _apply_cert(facts: TlsFacts, cert: dict) -> None:
    facts.issuer = _format_name(cert.get("issuer"))
    facts.subject = _format_name(cert.get("subject"))
    facts.sans = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
    not_after, not_before = cert.get("notAfter"), cert.get("notBefore")
    if not_after:
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        facts.not_after = expires.strftime("%Y-%m-%d")
        facts.days_left = (expires - datetime.now(timezone.utc)).days
    if not_before:
        facts.not_before = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        ).strftime("%Y-%m-%d")


def _connect(host: str, port: int, timeout: float):
    """Open a socket to the address we validated, not to the name again.

    Resolving twice is the DNS rebinding hole: the check sees a public address,
    the second lookup can see a private one. The certificate is still verified
    against the hostname through server_hostname.
    """
    resolution = dns.resolve(host)
    if not resolution.ok:
        raise OSError(resolution.reason)
    address = resolution.public_addresses[0]
    return socket.create_connection((address, port), timeout=timeout)


def _collect(host: str, port: int = 443) -> TlsFacts:
    facts = TlsFacts()
    cert: dict = {}

    # 1. Verified connection: does the chain validate, and what is negotiated?
    try:
        with _connect(host, port, 6) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
                facts.connected = True
                facts.protocol = tls.version() or ""
                cipher = tls.cipher()
                facts.cipher = f"{cipher[0]} ({cipher[2]} bit)" if cipher else ""
                cert = tls.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        facts.verify_error = exc.verify_message or str(exc)
    except (ssl.SSLError, OSError, socket.timeout) as exc:
        facts.error = str(exc)
        return facts

    # 2. Invalid chain: read the certificate anyway so the report can name it.
    if not cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with _connect(host, port, 6) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    facts.connected = True
                    facts.protocol = facts.protocol or (tls.version() or "")
                    cert = _decode_der(tls.getpeercert(binary_form=True))
        except (ssl.SSLError, OSError, socket.timeout) as exc:
            facts.error = facts.error or str(exc)
            return facts

    _apply_cert(facts, cert)

    # 3. Are obsolete protocol versions still accepted?
    for label, version in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.minimum_version = version
            context.maximum_version = version
            context.set_ciphers("DEFAULT@SECLEVEL=0")
            with _connect(host, port, 5) as raw:
                with context.wrap_socket(raw, server_hostname=host):
                    facts.legacy_protocols.append(label)
        except (ssl.SSLError, OSError, ValueError):
            continue
    return facts


class TlsScanner:
    name = "tls"
    category = Category.TLS

    async def run(self, context: ScanContext) -> list[Finding]:
        facts = await asyncio.to_thread(_collect, context.target.host)
        context.facts["tls"] = facts.to_dict()
        if not facts.connected and facts.error:
            return [Finding(
                id="TLS-001",
                title="Could not establish a TLS connection",
                severity=Severity.HIGH,
                category=self.category,
                summary="The HTTPS handshake failed.",
                impact="Visitors will see a browser error page, or the site is only reachable over plain HTTP.",
                evidence=f"Handshake error: {facts.error}",
                remediation="Confirm the certificate is installed for this hostname and that port 443 serves the site.",
                references=[],
            )]

        findings: list[Finding] = []
        if facts.verify_error:
            findings.append(Finding(
                id="TLS-002",
                title="The certificate does not validate",
                severity=Severity.HIGH,
                category=self.category,
                summary="Browsers will warn visitors before they reach the site.",
                impact=(
                    "An untrusted chain (self-signed, expired or wrong hostname) trains users to click through "
                    "browser warnings, and every such click destroys the assurance HTTPS is supposed to give."
                ),
                evidence=f"Verification error: {facts.verify_error}",
                remediation="Install a certificate from a public CA (Let's Encrypt is free) that covers this hostname, and renew it automatically.",
                references=["https://letsencrypt.org/"],
            ))
        if facts.days_left is not None:
            if facts.days_left < 0:
                findings.append(Finding(
                    id="TLS-003",
                    title="The certificate has expired",
                    severity=Severity.CRITICAL,
                    category=self.category,
                    summary="The certificate's validity period ended.",
                    impact="Every visitor gets an interstitial warning, and the site looks compromised even if it is not.",
                    evidence=f"Valid until {facts.not_after} ({abs(facts.days_left)} days ago)",
                    remediation="Renew now, then automate renewal so it cannot lapse again.",
                    references=[],
                ))
            elif facts.days_left < 15:
                findings.append(Finding(
                    id="TLS-004",
                    title="The certificate expires within two weeks",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    summary="Renewal is due.",
                    impact="If renewal fails or is missed, the site starts showing warnings to every visitor.",
                    evidence=f"Valid until {facts.not_after} ({facts.days_left} days left)",
                    remediation="Renew now and confirm the renewal job (certbot timer or host automation) is actually running.",
                    references=[],
                ))
            elif facts.days_left < 30:
                findings.append(Finding(
                    id="TLS-005",
                    title="The certificate expires within a month",
                    severity=Severity.LOW,
                    category=self.category,
                    summary="Renewal should be scheduled.",
                    impact="A missed renewal takes the site down for visitors once the certificate lapses.",
                    evidence=f"Valid until {facts.not_after} ({facts.days_left} days left)",
                    remediation="Confirm automatic renewal is enabled for this certificate.",
                    references=[],
                ))
        if facts.legacy_protocols:
            findings.append(Finding(
                id="TLS-006",
                title="Obsolete TLS versions are accepted",
                severity=Severity.MEDIUM,
                category=self.category,
                summary="The server still negotiates protocol versions with known weaknesses.",
                impact="TLS 1.0 and 1.1 are deprecated and fail modern compliance checks; they allow downgrade-style attacks on old clients.",
                evidence="Accepted: " + ", ".join(facts.legacy_protocols),
                remediation="Require TLS 1.2 or newer. In nginx: ssl_protocols TLSv1.2 TLSv1.3; in Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3",
                references=["https://datatracker.ietf.org/doc/rfc8996/"],
            ))
        return findings
