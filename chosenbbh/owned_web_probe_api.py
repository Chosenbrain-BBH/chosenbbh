"""Owner-only routes for authorized targets and controlled probe jobs."""

from __future__ import annotations

from fastapi import Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .accounts import AccessDenied
from .authorized_targets import AuthorizedTargets
from .owned_web_probe_jobs import OwnedWebProbeJobs
from .owned_web_reports import build as build_report, markdown as markdown_report
from .owned_web_schedules import OwnedWebSchedules


class _StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PrivateTargetInput(_StrictInput):
    label: str = Field(min_length=1, max_length=120)
    origin: str = Field(min_length=1, max_length=2048)
    authorization_reference: str = Field(min_length=1, max_length=2048)


class ProbeJobInput(_StrictInput):
    target_id: str = Field(min_length=36, max_length=36)


class ProbeScheduleInput(_StrictInput):
    target_id: str = Field(min_length=36, max_length=36)
    interval_seconds: int = Field(ge=3600, le=2592000)


def install_routes(app, engine, actor):
    queue = OwnedWebProbeJobs(engine)
    registry = AuthorizedTargets(engine)
    schedules = OwnedWebSchedules(engine)

    @app.post("/authorized-targets/private", status_code=201)
    def create_private_target(data: PrivateTargetInput, user=Depends(actor)):
        try:
            return registry.create_private(user, **data.model_dump())
        except AccessDenied:
            raise
        except ValueError as error:
            raise HTTPException(422, str(error)) from error

    @app.get("/authorized-targets")
    def list_authorized_targets(user=Depends(actor)):
        return registry.list(user)

    @app.post("/owned-web-schedules", status_code=201)
    def create_owned_web_schedule(data: ProbeScheduleInput,
                                  user=Depends(actor)):
        return schedules.create(user, data.target_id, data.interval_seconds)

    @app.get("/owned-web-schedules")
    def list_owned_web_schedules(user=Depends(actor)):
        return schedules.list(user)

    @app.post("/owned-web-schedules/{schedule_id}/disable", status_code=204)
    def disable_owned_web_schedule(schedule_id: str, user=Depends(actor)):
        schedules.disable(user, schedule_id)

    @app.post("/authorized-targets/{target_id}/revoke", status_code=204)
    def revoke_authorized_target(target_id: str, user=Depends(actor)):
        registry.revoke(user, target_id)

    @app.post("/authorized-targets/{target_id}/renew")
    def renew_authorized_target(target_id: str, user=Depends(actor)):
        return registry.renew(user, target_id)

    @app.post("/owned-web-probe-jobs", status_code=202)
    def enqueue_owned_web_probe(data: ProbeJobInput, user=Depends(actor)):
        return {"job_id": queue.enqueue(user, data.target_id)}

    @app.get("/owned-web-probe-jobs")
    def list_owned_web_probes(user=Depends(actor)):
        return queue.list(user)

    @app.get("/owned-web-probe-jobs/{job_id}")
    def get_owned_web_probe(job_id: str, user=Depends(actor)):
        return queue.get(user, job_id)

    @app.get("/owned-web-probe-jobs/{job_id}/report")
    def get_owned_web_probe_report(job_id: str, user=Depends(actor)):
        try:
            return build_report(queue.get(user, job_id))
        except ValueError as error:
            raise HTTPException(409, str(error)) from error

    @app.get("/owned-web-probe-jobs/{job_id}/report.md")
    def download_owned_web_probe_report(job_id: str, user=Depends(actor)):
        try:
            report = build_report(queue.get(user, job_id))
        except ValueError as error:
            raise HTTPException(409, str(error)) from error
        return Response(markdown_report(report), media_type="text/markdown",
            headers={"Content-Disposition":
                     f'attachment; filename="chosenbbh-report-{job_id}.md"',
                     "Cache-Control": "no-store",
                     "X-Content-Type-Options": "nosniff"})
