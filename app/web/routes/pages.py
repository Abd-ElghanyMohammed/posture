"""Server-rendered pages: the landing page and the report."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from app.core.errors import NotFound
from app.export.pdf import build_pdf
from app.models.report import Target
from app.web.deps import Services, get_services
from app.web.format import SEVERITIES

router = APIRouter()


def _templates(request: Request):
    return request.app.state.templates


@router.get("/", response_class=HTMLResponse)
async def index(request: Request, services: Services = Depends(get_services)):
    verified = services.domains.all_verified()
    demo_hosts = {Target.parse(entry).host for entry in services.settings.demo_targets if entry}
    return _templates(request).TemplateResponse(
        request,
        "index.html",
        {
            "settings": services.settings,
            "verified_domains": [record.host for record in verified],
            "has_demo": bool(demo_hosts),
            "demo_host": next(iter(sorted(demo_hosts)), ""),
            "prefill": request.query_params.get("target", ""),
        },
    )


@router.get("/demo")
async def demo(services: Services = Depends(get_services)):
    """Run (or reuse) the audit of the operator's own site and open the report."""
    for entry in services.settings.demo_targets:
        target = Target.parse(entry)
        outcome = await services.audit.run(target)
        return RedirectResponse(f"/report/{outcome.report.id}", status_code=303)
    raise NotFound("No demo target is configured on this deployment.")


@router.get("/report/{report_id}.pdf")
async def report_pdf(report_id: str, services: Services = Depends(get_services)):
    report = services.reports.get(report_id)
    if report is None:
        raise NotFound("That report does not exist, or it has expired.")
    payload = build_pdf(report, services.settings)
    filename = f"security-audit-{report.target.host}-{report.scanned_at:%Y%m%d}.pdf"
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={"content-disposition": f'inline; filename="{filename}"'},
    )


@router.get("/report/{report_id}", response_class=HTMLResponse)
async def report_page(report_id: str, request: Request, services: Services = Depends(get_services)):
    report = services.reports.get(report_id)
    if report is None:
        raise NotFound("That report does not exist, or it has expired.")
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


@router.get("/healthz")
async def healthz(services: Services = Depends(get_services)):
    return {"status": "ok", "app": services.settings.app_name}
