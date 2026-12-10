"""JSON API: create a challenge, verify it, run an audit, read a report."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.core.errors import NotFound
from app.models.report import Target
from app.web.deps import Services, get_services

router = APIRouter(prefix="/api")


class TargetBody(BaseModel):
    url: str = Field(..., description="Site to audit, e.g. https://example.com/")


class AuditBody(TargetBody):
    force: bool = False


@router.post("/targets")
async def create_target(body: TargetBody, services: Services = Depends(get_services)):
    target = Target.parse(body.url)
    instructions = services.verifications.instructions(target.key)
    return {"target": target.url, "host": target.host, **instructions}


@router.post("/targets/verify")
async def verify_target(body: TargetBody, services: Services = Depends(get_services)):
    target = Target.parse(body.url)
    result = await services.verifications.verify(target)
    return {
        "host": result.host,
        "verified": result.verified,
        "method": result.method,
        "attempts": [
            {"method": a.method, "checked": a.checked, "passed": a.passed, "detail": a.detail}
            for a in result.attempts
        ],
    }


@router.post("/audits")
async def create_audit(body: AuditBody, services: Services = Depends(get_services)):
    target = Target.parse(body.url)
    outcome = await services.audit.run(target, force=body.force)
    report = outcome.report
    return {
        "report_id": report.id,
        "report_url": f"/report/{report.id}",
        "pdf_url": f"/report/{report.id}.pdf",
        "cached": outcome.cached,
        "score": report.score,
        "grade": report.grade,
        "counts": report.counts,
        "findings": len(report.findings),
    }


@router.get("/reports/{report_id}")
async def get_report(report_id: str, services: Services = Depends(get_services)):
    report = services.reports.get(report_id)
    if report is None:
        raise NotFound("That report does not exist, or it has expired.")
    return report.to_dict()


@router.get("/domains")
async def list_domains(services: Services = Depends(get_services)):
    return {
        "domains": [
            {"host": record.host, "method": record.method, "verified_at": record.verified_at}
            for record in services.domains.all_verified()
        ]
    }
