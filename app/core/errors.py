"""Domain errors mapped to HTTP responses in one place (app/web/errors.py)."""
from __future__ import annotations


class PostureError(Exception):
    """Base class for expected, user-facing failures."""

    status_code = 400


class InvalidTarget(PostureError):
    status_code = 400


class UnsafeTarget(PostureError):
    """Target resolves to a non-public address or uses a disallowed scheme."""

    status_code = 400


class TargetNotVerified(PostureError):
    """Scanning is only allowed on domains the requester proved they control."""

    status_code = 403


class ModeRequiresCredentials(PostureError):
    """An internal scan needs a credential. Refused before any request is made."""

    status_code = 400


class RateLimited(PostureError):
    status_code = 429


class FetchFailed(PostureError):
    status_code = 502


class NotFound(PostureError):
    status_code = 404
