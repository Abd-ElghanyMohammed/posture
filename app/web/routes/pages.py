"""Server-rendered pages: the landing page and the report."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response

from app.core.errors import NotFound
from app.export.pdf import build_pdf
from app.models.report import Target
from app.models.theme import PRESETS, theme_css
from app.web.deps import Services, get_services
from app.web.format import SEVERITIES

router = APIRouter()

# The Vite build lands here; until it exists the Jinja page is served.
BUILT_APP = Path(__file__).resolve().parents[1] / "static" / "app"


def _templates(request: Request):
    return request.app.state.templates


@router.get("/", response_class=HTMLResponse)
async def index(request: Request, services: Services = Depends(get_services)):
    built = BUILT_APP / "index.html"
    if built.exists():
        return FileResponse(built)
    verified = services.domains.all_verified()
    demo_hosts = {Target.parse(entry).host for entry, _note in services.settings.demo_entries}
    return _templates(request).TemplateResponse(
        request,
        "index.html",
        {
            "settings": services.settings,
            "verified_domains": [record.host for record in verified],
            "has_demo": bool(demo_hosts),
            "demo_host": next(iter(sorted(demo_hosts)), ""),
            "prefill": request.query_params.get("target", ""),
            "themes": PRESETS,
        },
    )


@router.get("/demo")
async def demo(theme: str = "", services: Services = Depends(get_services)):
    """Run (or reuse) the audit of the operator's own site and open the report.

    ?theme=forest shows the same findings under another skin, which is how the
    templates can be compared without running five scans.
    """
    for entry, _note in services.settings.demo_entries:
        target = Target.parse(entry)
        outcome = await services.audit.run(target)
        if theme:
            outcome.report.theme = {"id": theme}
        settings = services.settings
        token = outcome.report.share_token(settings.signing_key, settings.report_link_seconds)
        return RedirectResponse(f"/report?t={token}", status_code=303)
    raise NotFound("No demo target is configured on this deployment.")


def _resolve(report_id: str, services: Services):
    report = services.reports.get(report_id)
    if report is None:
        raise NotFound("That report does not exist, or it has expired.")
    return report


@router.get("/report.css")
async def report_css(t: str, services: Services = Depends(get_services)):
    """The theme as a same-origin stylesheet.

    The page's CSP forbids inline styles, so a palette cannot ride in a style
    attribute or a <style> block. Every colour below has already been validated
    as a hex value by the theme model, so nothing else can reach this file.
    """
    css = theme_css(_resolve(t, services).theme_obj)
    return Response(
        content=css,
        media_type="text/css",
        headers={"cache-control": "no-store"},
    )


@router.get("/report.pdf")
async def report_pdf_query(t: str = "", services: Services = Depends(get_services)):
    report = _resolve(t, services)
    return _pdf_response(report, services)


@router.get("/report", response_class=HTMLResponse)
async def report_page_query(t: str, request: Request, services: Services = Depends(get_services)):
    report = _resolve(t, services)
    return _render(request, services, report)


def _pdf_response(report, services: Services) -> Response:
    payload = build_pdf(report, services.settings)
    filename = f"security-audit-{report.target.host}-{report.scanned_at:%Y%m%d}.pdf"
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={"content-disposition": f'inline; filename="{filename}"'},
    )


def _render(request: Request, services: Services, report):
    return _templates(request).TemplateResponse(
        request,
        "report.html",
        {
            "settings": services.settings,
            "report": report,
            "facts": report.facts,
            "severities": SEVERITIES,
            "counts": report.counts,
            "grouped": report.by_category(),
            "total": len(report.findings),
        },
    )


@router.get("/report/{report_id}.pdf")
async def report_pdf(report_id: str, services: Services = Depends(get_services)):
    return _pdf_response(_resolve(report_id, services), services)


@router.get("/report/{report_id}", response_class=HTMLResponse)
async def report_page(report_id: str, request: Request, services: Services = Depends(get_services)):
    return _render(request, services, _resolve(report_id, services))


@router.get("/healthz")
async def healthz(services: Services = Depends(get_services)):
    return {"status": "ok", "app": services.settings.app_name}
