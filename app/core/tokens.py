"""Signed, expiring report links.

A report link used to be the report itself: compressed JSON, base64ed, with no
signature. Anyone could build one containing any report they liked and Posture
would render it under its own name, and a small crafted link could expand into
hundreds of megabytes.

A link is now two parts: the compressed payload, and an HMAC-SHA256 over those
exact bytes. The signature is checked before anything is decompressed, the
decompressed size is capped, and the payload carries an expiry.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import zlib

# A report is a few hundred kilobytes at most. Anything past this is refused
# without being fully expanded, which is what stops a decompression bomb.
MAX_PAYLOAD_BYTES = 2_000_000


class BadToken(Exception):
    """A link that was not issued by us, was altered, has expired, or is too big."""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(secret: str, body: bytes) -> bytes:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).digest()


def sign(payload: dict, secret: str, ttl_seconds: int) -> str:
    if not secret:
        raise BadToken("No signing key is configured, so no link can be issued.")
    body = dict(payload)
    body["exp"] = int(time.time()) + int(ttl_seconds)
    compressed = zlib.compress(json.dumps(body, separators=(",", ":")).encode("utf-8"), 9)
    return f"{_b64(compressed)}.{_b64(_mac(secret, compressed))}"


def open_token(token: str, secret: str) -> dict:
    if not secret:
        raise BadToken("No signing key is configured, so no link can be read.")
    parts = token.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise BadToken("That is not a Posture report link.")
    try:
        compressed = _unb64(parts[0])
        signature = _unb64(parts[1])
    except (ValueError, TypeError) as exc:
        raise BadToken("That is not a Posture report link.") from exc
    if not hmac.compare_digest(signature, _mac(secret, compressed)):
        raise BadToken("This link was not issued by Posture, or it has been changed since.")
    # Only now, with the signature proven, do we expand anything - and never past the cap.
    decompressor = zlib.decompressobj()
    try:
        raw = decompressor.decompress(compressed, MAX_PAYLOAD_BYTES)
    except zlib.error as exc:
        raise BadToken("That link is damaged.") from exc
    if decompressor.unconsumed_tail:
        raise BadToken("That report is too large to open.")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BadToken("That link is damaged.") from exc
    if not isinstance(data, dict):
        raise BadToken("That link is damaged.")
    if int(data.get("exp", 0)) < time.time():
        raise BadToken("This report link has expired. Run the scan again for a fresh one.")
    return data
