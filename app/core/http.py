"""A deliberately boring HTTP fetcher for scanning.

Rules it enforces:
  * http/https only, no credentials in the URL
  * the host must resolve to public addresses (blocks SSRF into private space
    and cloud metadata endpoints)
  * redirects are followed by hand, at most three, and only to hosts that pass
    the same public-address check
  * response bodies are capped, timeouts are short, no cookies or auth are sent
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import httpx

from app.config import Settings
from app.core import dns
from app.core.errors import FetchFailed, InvalidTarget, UnsafeTarget

REDIRECT_CODES = {301, 302, 303, 307, 308}


@dataclass
class FetchResult:
    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: int = 0
    truncated: bool = False
    redirect_chain: list[str] = field(default_factory=list)
    header_list: list[tuple[str, str]] = field(default_factory=list)
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and self.status > 0

    @property
    def text(self) -> str:
        charset = "utf-8"
        content_type = self.headers.get("content-type", "")
        if "charset=" in content_type:
            charset = content_type.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def all_headers(self, name: str) -> list[str]:
        """Every value for a header, in order (Set-Cookie appears many times)."""
        lowered = name.lower()
        return [value for key, value in self.header_list if key == lowered]


class SafeFetcher:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.request_timeout_seconds, connect=6.0),
            headers={
                "user-agent": settings.user_agent,
                "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.5",
                "accept-language": "en",
                "connection": "close",
            },
            follow_redirects=False,
            verify=True,
        )

    @property
    def client(self) -> httpx.AsyncClient:
        """Shared client, for services that need the same timeouts and headers."""
        return self._client

    async def aclose(self) -> None:
        await self._client.aclose()

    async def get(
        self,
        url: str,
        max_bytes: int | None = None,
        max_redirects: int = 3,
        same_host_redirects: bool = True,
    ) -> FetchResult:
        cap = max_bytes or self._settings.max_probe_bytes
        chain: list[str] = []
        current = url
        started = time.perf_counter()

        for _ in range(max_redirects + 1):
            parsed = urlparse(current)
            if parsed.scheme not in ("http", "https"):
                raise InvalidTarget("Only http and https URLs can be fetched.")
            if not parsed.hostname:
                raise InvalidTarget("That URL has no host.")

            resolution = await asyncio.to_thread(dns.resolve, parsed.hostname)
            if not resolution.ok:
                raise UnsafeTarget(f"Refusing to scan {parsed.hostname}: {resolution.reason}.")

            # Connect to the address that was just checked, not to the name
            # again. Handing the hostname to the client would let it resolve a
            # second time, and a DNS server that changes its answer in between
            # (rebinding) would reach private space after passing this check.
            address = resolution.public_addresses[0]
            connect_url = _pin(current, parsed, address)

            try:
                async with self._client.stream(
                    "GET",
                    connect_url,
                    headers={"host": parsed.netloc},
                    extensions={"sni_hostname": parsed.hostname},
                ) as response:
                    location = response.headers.get("location")
                    if response.status_code in REDIRECT_CODES and location and len(chain) < max_redirects:
                        target = urljoin(current, location)
                        if same_host_redirects and urlparse(target).hostname != parsed.hostname:
                            return FetchResult(
                                url=current,
                                status=response.status_code,
                                headers=dict(response.headers),
                                header_list=[(k.lower(), v) for k, v in response.headers.items()],
                                redirect_chain=chain,
                                elapsed_ms=int((time.perf_counter() - started) * 1000),
                            )
                        chain.append(current)
                        current = target
                        continue

                    body = bytearray()
                    truncated = False
                    async for chunk in response.aiter_bytes():
                        body.extend(chunk)
                        if len(body) >= cap:
                            truncated = True
                            break
                    return FetchResult(
                        url=current,
                        status=response.status_code,
                        headers={k.lower(): v for k, v in response.headers.items()},
                        header_list=[(k.lower(), v) for k, v in response.headers.items()],
                        body=bytes(body[:cap]),
                        elapsed_ms=int((time.perf_counter() - started) * 1000),
                        truncated=truncated,
                        redirect_chain=chain,
                    )
            except (httpx.HTTPError, OSError) as exc:
                return FetchResult(
                    url=current,
                    elapsed_ms=int((time.perf_counter() - started) * 1000),
                    redirect_chain=chain,
                    error=_describe(exc),
                )

        raise FetchFailed("Too many redirects while fetching the target.")

    async def fetch_page(self, url: str) -> FetchResult:
        result = await self.get(url, max_bytes=self._settings.max_page_bytes)
        if not result.ok:
            raise FetchFailed(f"Could not load {url}: {result.error}")
        return result


def _pin(url: str, parsed, address: str) -> str:
    """The same URL, with the hostname replaced by the address we validated."""
    literal = f"[{address}]" if ":" in address else address
    netloc = literal if parsed.port in (None, 80, 443) else f"{literal}:{parsed.port}"
    return parsed._replace(netloc=netloc).geturl()


def _describe(exc: Exception) -> str:
    if isinstance(exc, httpx.ConnectTimeout):
        return "connection timed out"
    if isinstance(exc, httpx.ReadTimeout):
        return "server did not answer in time"
    if isinstance(exc, httpx.TooManyRedirects):
        return "too many redirects"
    if isinstance(exc, httpx.ConnectError):
        return f"connection failed ({exc})"
    if isinstance(exc, httpx.InvalidURL):
        return "malformed URL"
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return str(exc) or exc.__class__.__name__
