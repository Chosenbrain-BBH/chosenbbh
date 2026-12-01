"""Durable, owner-authorized source folders under the server research root."""

from __future__ import annotations

import time
import uuid

from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from .accounts import AccessDenied
from .database import (source_projects as projects,
    source_security_jobs as jobs,
    source_security_recheck_jobs as rechecks, users)
from .source_security_scan import normalize_relative_path
from .team_notifications import record as notify_team
from .teams import team_owner_id


class SourceProjects:
    def __init__(self, engine):
        self.engine = engine

    @staticmethod
    def _owner(conn, actor: dict) -> None:
        if (not isinstance(actor, dict) or actor.get("role") != "owner"
                or type(actor.get("id")) is not str
                or not conn.execute(select(users.c.id).where(
                    users.c.id == actor["id"], users.c.role == "owner",
                    users.c.active.is_(True))).first()):
            raise AccessDenied("Active owner required")

    def create(self, actor: dict, *, label: str, relative_path: str,
               authorization_reference: str) -> dict:
        if type(label) is not str or not 1 <= len(label.strip()) <= 120:
            raise ValueError("Source project name must contain 1 to 120 characters")
        if (type(authorization_reference) is not str
                or not 1 <= len(authorization_reference.strip()) <= 2048):
            raise ValueError("Record why this source may be analyzed")
        relative = normalize_relative_path(relative_path)
        identifier = str(uuid.uuid4())
        try:
            with self.engine.begin() as conn:
                self._owner(conn, actor)
                conn.execute(insert(projects).values(
                    id=identifier, owner_id=actor["id"], label=label.strip(),
                    relative_path=relative,
                    authorization_reference=authorization_reference.strip(),
                    active=True, created_at=int(time.time()), revoked_at=None))
                notify_team(conn, actor["id"], kind="source_project_authorized",
                    title="Source project authorized",
                    body=f"{label.strip()} is available for offline security checks.",
                    reference=identifier)
        except IntegrityError as error:
            raise ValueError("That source folder is already registered") from error
        return self.get(actor, identifier)

    def list(self, actor: dict) -> list[dict]:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            rows = conn.execute(select(projects).where(
                projects.c.owner_id == owner_id).order_by(
                projects.c.created_at.desc(), projects.c.id.desc())
            ).mappings().all()
        return [self._public(row) for row in rows]

    def get(self, actor: dict, identifier: str) -> dict:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            row = conn.execute(select(projects).where(
                projects.c.id == identifier,
                projects.c.owner_id == owner_id)).mappings().first()
        if row is None:
            raise AccessDenied("Source project unavailable")
        return self._public(row)

    def revoke(self, actor: dict, identifier: str) -> None:
        with self.engine.begin() as conn:
            self._owner(conn, actor)
            now = int(time.time())
            changed = conn.execute(update(projects).where(
                projects.c.id == identifier,
                projects.c.owner_id == actor["id"],
                projects.c.active.is_(True)).values(
                active=False, revoked_at=now)).rowcount
            if changed == 1:
                project_jobs = select(jobs.c.id).where(
                    jobs.c.project_id == identifier)
                conn.execute(update(rechecks).where(
                    rechecks.c.scan_job_id.in_(project_jobs),
                    rechecks.c.state.in_(("queued", "running"))).values(
                    state="cancelled", result=None,
                    error_code="authorization_missing", finished_at=now,
                    lease_token=None, lease_until=None))
                conn.execute(update(jobs).where(
                    jobs.c.project_id == identifier,
                    jobs.c.state.in_(("queued", "running"))).values(
                    state="cancelled", result=None,
                    error_code="authorization_missing", finished_at=now,
                    lease_token=None, lease_until=None))
                notify_team(conn, actor["id"], kind="source_project_revoked",
                    title="Source project access revoked",
                    body="Running and queued source checks were cancelled.",
                    reference=identifier)
        if changed != 1:
            raise AccessDenied("Active source project unavailable")

    @staticmethod
    def _public(row) -> dict:
        return {key: row[key] for key in (
            "id", "label", "relative_path", "authorization_reference",
            "active", "created_at", "revoked_at")}
