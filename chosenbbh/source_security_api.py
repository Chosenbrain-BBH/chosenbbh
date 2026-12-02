"""Authenticated routes for authorized offline source-security work."""

from fastapi import Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from .accounts import AccessDenied
from .source_projects import SourceProjects
from .source_security_jobs import SourceSecurityJobs, SourceSecurityQueueBusy
from .source_security_reports import build as build_report, markdown as markdown_report


class _StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceProjectInput(_StrictInput):
    label: str = Field(min_length=1, max_length=120)
    relative_path: str = Field(min_length=1, max_length=500)
    authorization_reference: str = Field(min_length=1, max_length=2048)


class SourceJobInput(_StrictInput):
    project_id: str = Field(min_length=36, max_length=36)


def install_routes(app, engine, actor):
    registry = SourceProjects(engine)
    queue = SourceSecurityJobs(engine)

    @app.post("/source-projects", status_code=201)
    def create_source_project(data: SourceProjectInput, user=Depends(actor)):
        try:
            return registry.create(user, **data.model_dump())
        except AccessDenied:
            raise
        except ValueError as error:
            raise HTTPException(422, str(error)) from error

    @app.get("/source-projects")
    def list_source_projects(user=Depends(actor)):
        return registry.list(user)

    @app.post("/source-projects/{project_id}/revoke", status_code=204)
    def revoke_source_project(project_id: str, user=Depends(actor)):
        registry.revoke(user, project_id)

    @app.post("/source-security-jobs", status_code=202)
    def enqueue_source_security_job(data: SourceJobInput, user=Depends(actor)):
        try:
            return {"job_id": queue.enqueue(user, data.project_id)}
        except SourceSecurityQueueBusy as error:
            raise HTTPException(409, str(error)) from error

    @app.get("/source-security-jobs")
    def list_source_security_jobs(user=Depends(actor)):
        return queue.list(user)

    @app.get("/source-security-jobs/{job_id}")
    def get_source_security_job(job_id: str, user=Depends(actor)):
        return queue.get(user, job_id)

    @app.get("/source-security-jobs/{job_id}/report")
    def get_source_security_report(job_id: str, user=Depends(actor)):
        try:
            return build_report(queue.get(user, job_id))
        except ValueError as error:
            raise HTTPException(409, str(error)) from error

    @app.get("/source-security-jobs/{job_id}/report.md")
    def download_source_security_report(job_id: str, user=Depends(actor)):
        try:
            report = build_report(queue.get(user, job_id))
        except ValueError as error:
            raise HTTPException(409, str(error)) from error
        return Response(markdown_report(report), media_type="text/markdown",
            headers={"Content-Disposition":
                     f'attachment; filename="chosenbbh-source-report-{job_id}.md"',
                     "Cache-Control": "no-store",
                     "X-Content-Type-Options": "nosniff"})
