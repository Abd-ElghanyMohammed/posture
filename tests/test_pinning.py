"""The scanner must connect to the address it checked, never resolve again.

Resolving twice is the DNS rebinding hole: the check sees a public address, the
connection resolves the name a second time and can land in private space.
"""
from __future__ import annotations

from urllib.parse import urlparse

import pytest

from app.core import dns, http
from app.core.http import _pin
from app.scanners import tls


def test_pin_replaces_the_hostname_with_the_checked_address():
    parsed = urlparse("https://example.com/a?b=1")
    assert _pin("https://example.com/a?b=1", parsed, "93.184.216.34") == "https://93.184.216.34/a?b=1"


def test_pin_keeps_a_non_default_port():
    parsed = urlparse("http://example.com:8080/x")
    assert _pin("http://example.com:8080/x", parsed, "93.184.216.34") == "http://93.184.216.34:8080/x"


def test_pin_brackets_an_ipv6_address():
    parsed = urlparse("https://example.com/")
    assert _pin("https://example.com/", parsed, "2606:2800:220:1::1") == "https://[2606:2800:220:1::1]/"


def test_tls_connects_to_the_validated_address(monkeypatch):
    seen: list[tuple[str, int]] = []

    monkeypatch.setattr(dns, "resolve", lambda host: dns.Resolution(host=host, addresses=("93.184.216.34",), ok=True))

    def fake_create_connection(address, timeout=None):
        seen.append(address)
        raise OSError("stop here - the address is what we are testing")

    monkeypatch.setattr(tls.socket, "create_connection", fake_create_connection)
    with pytest.raises(OSError):
        tls._connect("example.com", 443, 5)
    assert seen == [("93.184.216.34", 443)]


def test_tls_refuses_a_host_that_resolves_private(monkeypatch):
    monkeypatch.setattr(
        dns, "resolve", lambda host: dns.Resolution(host=host, addresses=("10.0.0.5",), ok=False, reason="private address")
    )
    with pytest.raises(OSError):
        tls._connect("internal.example", 443, 5)
