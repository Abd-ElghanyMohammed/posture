"""Password storage.

scrypt from the standard library, per-password salt, and a stored format that
carries its own parameters so a future change can be detected and rehashed on
next sign-in instead of locking anyone out.

No password is ever logged, returned, or written anywhere except this hash.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

# 64 MB of memory per hash. Deliberately slow for an attacker with a GPU,
# still about a tenth of a second on the host.
_N = 2 ** 15
_R = 8
_P = 1
_DKLEN = 32
# OpenSSL refuses a scrypt call above its own default memory ceiling; say so here.
_MAXMEM = 64 * 1024 * 1024
_SCHEME = "scrypt"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def hash_password(password: str) -> str:
    if not password:
        raise ValueError("A password cannot be empty.")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN, maxmem=_MAXMEM
    )
    return f"{_SCHEME}${_N}${_R}${_P}${_b64(salt)}${_b64(derived)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != _SCHEME:
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"), salt=_unb64(salt), n=int(n), r=int(r), p=int(p),
            dklen=len(_unb64(digest)), maxmem=_MAXMEM,
        )
    except (ValueError, TypeError):
        return False
    # Constant time, so a wrong password and a wrong hash take the same time.
    return hmac.compare_digest(derived, _unb64(digest))


def needs_rehash(stored: str) -> bool:
    try:
        scheme, n, r, p, _salt, _digest = stored.split("$")
    except ValueError:
        return True
    return scheme != _SCHEME or int(n) != _N or int(r) != _R or int(p) != _P


def password_problems(password: str) -> list[str]:
    """What is wrong with a password, in the words the form shows."""
    problems = []
    if len(password) < 10:
        problems.append("Use at least 10 characters.")
    if password.lower() in {"password", "12345678910", "qwertyuiop", "letmein123"}:
        problems.append("That password is one of the first ones anyone tries.")
    return problems
