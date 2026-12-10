"""JSON API: create a challenge, verify it, run an audit, read a report."""
from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.core.errors import InvalidTarget, NotFound, PostureError
from app.models.theme import from_payload as build_theme
from app.services.credentials import Credentials
from app.models.report import Target
from app.web.deps import Services, get_services
from app.web.routes.auth import current_user

router = APIRouter(prefix="/api")


class TargetBody(BaseModel):
    url: str = Field(..., description="Site to audit, e.g. https://example.com/")


class CredentialBody(BaseModel):
    kind: str = Field("cookie", description="'cookie' or 'bearer'")
    value: str = Field(..., description="The session cookie or token. Used for one scan and never stored.")


class AuditBody(TargetBody):
    force: bool = False
    mode: str = Field("external", description="'external' (as a stranger sees it) or 'internal' (as a signed-in user)")
    credentials: CredentialBody | None = None
    stack: str = Field("", description="What the site runs, comma separated. Used to read findings against the stack.")
    theme: dict | None = Field(None, description="Report skin: a preset id or a custom definition. Never changes findings.")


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


@router.get("/audits/stream")
async def stream_audit(url: str, services: Services = Depends(get_services)):
    """Run the audit and report each scanner as it finishes.

    Server-sent events, so the page can name the checks while they run instead
    of showing an opaque spinner. The findings themselves arrive once, at the
    end, in the same shape the non-streaming endpoint returns.
    """
    target = Target.parse(url)
    queue: asyncio.Queue = asyncio.Queue()

    def on_stage(name: str, status: str) -> None:
        queue.put_nowait((name, status))

    async def events():
        task = asyncio.create_task(services.audit.run(target, on_stage=on_stage))
        while not (task.done() and queue.empty()):
            try:
                name, status = await asyncio.wait_for(queue.get(), timeout=0.2)
            except asyncio.TimeoutError:
                if task.done() and queue.empty():
                    break
                yield ": keep-alive\n\n"
                continue
            yield f"event: stage\ndata: {json.dumps({'scanner': name, 'status': status})}\n\n"

        try:
            outcome = task.result()
        except PostureError as exc:
            payload = {"error": str(exc), "kind": exc.__class__.__name__}
            yield f"event: error\ndata: {json.dumps(payload)}\n\n"
            return
        except Exception as exc:  # noqa: BLE001 - report, never hang the page
            payload = {"error": f"{exc.__class__.__name__}: {exc}", "kind": "Unexpected"}
            yield f"event: error\ndata: {json.dumps(payload)}\n\n"
            return

        yield f"event: result\ndata: {json.dumps(_audit_payload(outcome, services.settings))}\n\n"

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"cache-control": "no-store", "x-accel-buffering": "no"},
    )


@router.post("/audits")
async def create_audit(body: AuditBody, request: Request, services: Services = Depends(get_services)):
    target = Target.parse(body.url)
    credentials = None
    if body.credentials is not None:
        try:
            credentials = Credentials(kind=body.credentials.kind, value=body.credentials.value)
        except ValueError as exc:
            raise InvalidTarget(str(exc)) from exc
    theme = None
    if body.theme:
        theme = build_theme(body.theme)
        problems = theme.problems()
        if problems:
            raise InvalidTarget("That theme cannot be read: " + " ".join(problems))
    user = current_user(request, services)
    outcome = await services.audit.run(
        target,
        force=body.force,
        owner_id=user.id if user else "",
        mode=body.mode,
        credentials=credentials,
        declared_stack=tuple(part.strip() for part in body.stack.split(",") if part.strip()),
        theme=theme.to_dict() if theme else None,
    )
    return _audit_payload(outcome, services.settings)


def _audit_payload(outcome, settings) -> dict:
    report = outcome.report
    token = report.share_token(settings.signing_key, settings.report_link_seconds)
    return {
        "report_id": report.id,
        "report_url": f"/report?t={token}",
        "pdf_url": f"/report.pdf?t={token}",
        "cached": outcome.cached,
        "score": report.score,
        "grade": report.grade,
        "counts": report.counts,
        "mode": report.mode,
        "theme": report.theme.get("id") if report.theme else None,
        "findings": len(report.findings),
        "items": [
            {
                "id": finding.id,
                "title": finding.title,
                "severity": finding.severity.value,
                "category": finding.category.value,
            }
            for finding in report.findings
        ],
    }


@router.get("/reports")
async def my_reports(request: Request, services: Services = Depends(get_services)):
    """This account's own reports, newest first. Never anyone else's."""
    user = current_user(request, services)
    if user is None:
        raise NotFound("Sign in to see your reports.")
    return {
        "reports": [
            {
                "report_id": report.id,
                "host": report.target.host,
                "url": report.target.url,
                "score": report.score,
                "grade": report.grade,
                "scanned_at": report.scanned_at.isoformat(),
                "findings": len(report.findings),
                "report_url": f"/report?t={report.share_token(services.settings.signing_key, services.settings.report_link_seconds)}",
            }
            for report in services.reports.list_for_owner(user.id)
        ]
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
