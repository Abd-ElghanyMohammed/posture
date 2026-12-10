"""DNS helpers: public-address validation (anti-SSRF) and TXT lookups.

TXT records are read over DNS-over-HTTPS so the tool needs no local resolver
configuration and works unchanged on PaaS hosts.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

import httpx

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"

# Ranges a scan must never touch: loopback, private, link-local (cloud metadata),
# CGNAT, multicast, reserved and documentation space.
_BLOCKED = [
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
        "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "::/128", "ff00::/8",
    )
]


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not any(ip in network for network in _BLOCKED)


@dataclass(frozen=True)
class Resolution:
    host: str
    addresses: tuple[str, ...]
    ok: bool
    reason: str = ""

    @property
    def public_addresses(self) -> tuple[str, ...]:
        return tuple(a for a in self.addresses if is_public_ip(a))


def resolve(host: str) -> Resolution:
    """Resolve a host and report whether every address is publicly routable."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return Resolution(host=host, addresses=(), ok=False, reason=f"DNS lookup failed ({exc.strerror or 'no address'})")
    addresses = tuple(sorted({info[4][0] for info in infos}))
    if not addresses:
        return Resolution(host=host, addresses=(), ok=False, reason="DNS returned no addresses")
    if not all(is_public_ip(a) for a in addresses):
        return Resolution(host=host, addresses=addresses, ok=False, reason="Host resolves to a private or reserved address")
    return Resolution(host=host, addresses=addresses, ok=True)


async def txt_records(name: str, client: httpx.AsyncClient) -> list[str]:
    """Return TXT record values for a name, flattened and unquoted."""
    try:
        response = await client.get(
            DOH_ENDPOINT,
            params={"name": name, "type": "TXT"},
            headers={"accept": "application/dns-json"},
            timeout=6.0,
        )
        payload = response.json()
    except Exception:  # noqa: BLE001 - a DNS failure is a verification failure, not a crash
        return []
    values: list[str] = []
    for answer in payload.get("Answer", []) or []:
        if answer.get("type") != 16:
            continue
        raw = str(answer.get("data", ""))
        # DoH returns TXT data quoted and chunked: "part1" "part2"
        joined = "".join(part for part in raw.replace('" "', "").split('"') if part)
        values.append(joined.strip())
    return values
