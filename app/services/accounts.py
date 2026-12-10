"""Accounts and sessions.

What this module is responsible for, and the rules it holds itself to:

  * an email is stored lowercased and trimmed, and one email is one account
  * a password is stored only as a scrypt hash (see passwords.py)
  * a session token is random, is stored only as a SHA-256 hash, and expires
  * signing in always mints a new token, so a token an attacker planted before
    sign-in is never the one that ends up authenticated (session fixation)
  * a wrong password and an unknown email take the same path and the same
    message, so the form cannot be used to find out who has an account
  * failed sign-ins are rate limited per email and per client address
"""
from __future__ import annotations

import hashlib
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.services import passwords

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
SESSION_COOKIE = "posture_session"
SESSION_DAYS = 14


class AccountError(Exception):
    """Something the person can fix, worded for the form."""


@dataclass(frozen=True)
class User:
    id: str
    email: str
    name: str
    phone: str
    provider: str


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def clean_email(email: str) -> str:
    value = (email or "").strip().lower()
    if not EMAIL_RE.match(value) or len(value) > 254:
        raise AccountError("That email address does not look right.")
    return value


def clean_phone(phone: str) -> str:
    """Digits and a leading + only. Collected, not verified."""
    value = (phone or "").strip()
    if not value:
        raise AccountError("Add a phone number.")
    digits = re.sub(r"[^0-9+]", "", value)
    if len(digits.lstrip("+")) < 7 or len(digits) > 20:
        raise AccountError("That phone number does not look right.")
    return digits


def clean_name(name: str) -> str:
    value = " ".join((name or "").split())
    if len(value) < 2:
        raise AccountError("Add your name.")
    if len(value) > 80:
        raise AccountError("That name is too long.")
    return value


class Accounts:
    def __init__(self, database, session_days: int = SESSION_DAYS) -> None:
        self._db = database
        self._session_days = session_days
        # Per-process counters. Enough for one instance; the shared limit is the
        # per-host scan cooldown, and a multi-instance deployment needs a shared
        # store here (noted in SECURITY.md).
        self._failures: dict[str, list[float]] = {}
        self._max_failures = 8
        self._window_seconds = 900

    # -- users ---------------------------------------------------------
    def sign_up(self, email: str, name: str, phone: str, password: str) -> User:
        email = clean_email(email)
        name = clean_name(name)
        phone = clean_phone(phone)
        problems = passwords.password_problems(password)
        if problems:
            raise AccountError(" ".join(problems))
        with self._db.connect() as connection:
            existing = connection.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if existing:
                raise AccountError("That email already has an account. Sign in instead.")
            user_id = secrets.token_urlsafe(12)
            connection.execute(
                "INSERT INTO users (id, email, name, phone, password_hash, provider, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'password', ?)",
                (user_id, email, name, phone, passwords.hash_password(password), _now().isoformat()),
            )
        return User(id=user_id, email=email, name=name, phone=phone, provider="password")

    def sign_in(self, email: str, password: str, client: str = "") -> User:
        try:
            email = clean_email(email)
        except AccountError:
            raise AccountError("That email and password do not match an account.") from None
        self._check_rate(email, client)
        with self._db.connect() as connection:
            row = connection.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if row is None:
                # Same work, same message: no way to learn which emails exist.
                passwords.verify_password(password, passwords.hash_password("not-a-real-password"))
                self._record_failure(email, client)
                raise AccountError("That email and password do not match an account.")
            if not passwords.verify_password(password, row["password_hash"]):
                self._record_failure(email, client)
                raise AccountError("That email and password do not match an account.")
            if passwords.needs_rehash(row["password_hash"]):
                connection.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (passwords.hash_password(password), row["id"]),
                )
        self._clear_failures(email, client)
        return User(id=row["id"], email=row["email"], name=row["name"], phone=row["phone"], provider=row["provider"])

    def by_id(self, user_id: str) -> User | None:
        with self._db.connect() as connection:
            row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            return None
        return User(id=row["id"], email=row["email"], name=row["name"], phone=row["phone"], provider=row["provider"])

    # -- sessions ------------------------------------------------------
    def start_session(self, user: User, user_agent: str = "") -> str:
        token = secrets.token_urlsafe(32)
        expires = _now() + timedelta(days=self._session_days)
        with self._db.connect() as connection:
            connection.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, user_agent) "
                "VALUES (?, ?, ?, ?, ?)",
                (_hash_token(token), user.id, _now().isoformat(), expires.isoformat(), user_agent[:200]),
            )
        return token

    def user_for_token(self, token: str) -> User | None:
        if not token:
            return None
        with self._db.connect() as connection:
            row = connection.execute(
                "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?", (_hash_token(token),)
            ).fetchone()
        if row is None:
            return None
        if datetime.fromisoformat(row["expires_at"]) <= _now():
            self.end_session(token)
            return None
        return self.by_id(row["user_id"])

    def end_session(self, token: str) -> None:
        if not token:
            return
        with self._db.connect() as connection:
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(token),))

    def end_all_sessions(self, user_id: str) -> None:
        with self._db.connect() as connection:
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    # -- rate limiting -------------------------------------------------
    def _key(self, email: str, client: str) -> str:
        return f"{email}|{client}"

    def _check_rate(self, email: str, client: str) -> None:
        now = time.time()
        for key in (self._key(email, client), f"*|{client}"):
            recent = [t for t in self._failures.get(key, []) if now - t < self._window_seconds]
            self._failures[key] = recent
            if len(recent) >= self._max_failures:
                wait = int(self._window_seconds - (now - recent[0]))
                raise AccountError(f"Too many attempts. Try again in {max(wait, 1)} seconds.")

    def _record_failure(self, email: str, client: str) -> None:
        now = time.time()
        for key in (self._key(email, client), f"*|{client}"):
            self._failures.setdefault(key, []).append(now)

    def _clear_failures(self, email: str, client: str) -> None:
        self._failures.pop(self._key(email, client), None)
