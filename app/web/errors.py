"""Error responses and the security headers this app sends about itself."""
from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse, PlainTextResponse

from app.core.errors import PostureError

# The audit tool holds itself to the checks it reports on.
SELF_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "cross-origin-opener-policy": "same-origin",
}


async def posture_error_handler(request: Request, exc: PostureError):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": str(exc), "kind": exc.__class__.__name__}, status_code=exc.status_code)
    return PlainTextResponse(str(exc), status_code=exc.status_code)
