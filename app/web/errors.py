"""Error responses and the security headers this app sends about itself."""
from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates

from app.core.errors import PostureError

HEADINGS = {
    403: "That domain is not verified",
    404: "That report is not here",
    400: "That address cannot be audited",
    429: "Give it a few minutes",
    502: "The site did not answer",
}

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
    templates: Jinja2Templates | None = getattr(request.app.state, "templates", None)
    if templates is None:
        return PlainTextResponse(str(exc), status_code=exc.status_code)
    return templates.TemplateResponse(
        request,
        "error.html",
        {
            "settings": request.app.state.services.settings,
            "status": exc.status_code,
            "heading": HEADINGS.get(exc.status_code, "Something went wrong"),
            "message": str(exc),
            "has_demo": bool(request.app.state.services.settings.demo_targets),
        },
        status_code=exc.status_code,
    )
