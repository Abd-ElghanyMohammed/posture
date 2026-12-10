"""Application entry point.

    uvicorn app.main:app --reload

The factory keeps the app importable for tests and makes the wiring explicit:
settings -> services -> routes.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.config import settings as default_settings
from app.core.errors import PostureError
from app.web.deps import build_services
from app.web.errors import SELF_HEADERS, posture_error_handler
from app.web.format import register_filters
from app.web.routes import api, auth, pages

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"


def create_app(settings=default_settings) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.services = build_services(settings)
        yield
        await app.state.services.fetcher.aclose()

    app = FastAPI(
        title=f"{settings.app_name} - {settings.tagline}",
        description="Passive security audit for sites you have proven you own.",
        version="1.0.0",
        lifespan=lifespan,
    )

    templates = Jinja2Templates(directory=str(WEB_DIR / "templates"))
    register_filters(templates.env)
    app.state.templates = templates

    app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")
    app.include_router(pages.router)
    built = Path(__file__).resolve().parent / "web" / "static" / "app"
    if built.exists():
        app.mount("/app", StaticFiles(directory=str(built), html=True), name="app")
    app.include_router(auth.router)
    app.include_router(api.router)
    app.add_exception_handler(PostureError, posture_error_handler)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in SELF_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.scheme == "https":
            response.headers.setdefault("strict-transport-security", "max-age=31536000; includeSubDomains")
        return response

    return app


app = create_app()
