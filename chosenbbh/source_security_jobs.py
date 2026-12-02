"""Durable queue for offline source security checks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import time
import uuid

from sqlalchemy import exists, func, insert, select, update

from .accounts import AccessDenied
from .database import (source_projects as projects,
    source_security_jobs as jobs, source_security_recheck_jobs as rechecks,
    system_controls, users)
from .source_security_scan import scan
from .team_notifications import record as notify_team
from .teams import team_owner_id


MAX_ACTIVE_JOBS_PER_OWNER = 1
MAX_JOBS_PER_OWNER_PER_HOUR = 12


class SourceSecurityQueueBusy(ValueError):
    pass


def configured_research_root() -> Path:
    return Path(os.environ.get("CHOSENBBH_RESEARCH_ROOT", "/research"))


def configured_manifest_key() -> str:
    key = os.environ.get("CHOSENBBH_SOURCE_MANIFEST_KEY", "")
    if len(key.encode("utf-8")) < 32:
        raise RuntimeError("Source manifest authentication key is not configured")
    return key


class SourceSecurityJobs:
    def __init__(self, engine, research_root: Path | None = None,
                 manifest_key: str | None = None):
        self.engine = engine
        self.research_root = research_root or configured_research_root()
        self.manifest_key = manifest_key

    @staticmethod
    def _owner(conn, actor: dict) -> None:
        if (not isinstance(actor, dict) or actor.get("role") != "owner"
                or type(actor.get("id")) is not str
                or not conn.execute(select(users.c.id).where(
                    users.c.id == actor["id"], users.c.role == "owner",
                    users.c.active.is_(True)).with_for_update()).first()):
            raise AccessDenied("Active owner required")

    def enqueue(self, actor: dict, project_id: str) -> str:
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            self._owner(conn, actor)
            project = conn.execute(select(projects.c.id).where(
                projects.c.id == project_id,
                projects.c.owner_id == actor["id"],
                projects.c.active.is_(True))).first()
            if project is None:
                raise AccessDenied("Active source project unavailable")
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
                system_controls.c.id == "global")).scalar_one_or_none()
            if stopped is not False:
                raise AccessDenied("Source security checks are stopped")
            active = conn.execute(select(jobs.c.id, jobs.c.project_id).where(
                jobs.c.owner_id == actor["id"],
                jobs.c.state.in_(("queued", "running"))).order_by(
                    jobs.c.created_at, jobs.c.id).limit(
                        MAX_ACTIVE_JOBS_PER_OWNER)).mappings().first()
            if active is not None:
                if active["project_id"] == project_id:
                    return active["id"]
                raise SourceSecurityQueueBusy(
                    "One source security job is already pending for this owner")
            recent = conn.execute(select(func.count()).select_from(jobs).where(
                jobs.c.owner_id == actor["id"],
                jobs.c.created_at >= int(time.time()) - 3600)).scalar_one()
            if recent >= MAX_JOBS_PER_OWNER_PER_HOUR:
                raise SourceSecurityQueueBusy(
                    "Source security hourly job limit reached")
            conn.execute(insert(jobs).values(
                id=identifier, owner_id=actor["id"], project_id=project_id,
                state="queued", attempts=0, created_at=int(time.time())))
            notify_team(conn, actor["id"], kind="source_scan_queued",
                title="Source security check queued",
                body="Offline code, dependency, secret and configuration checks are queued.",
                reference=identifier)
        return identifier

    def list(self, actor: dict, limit: int = 50) -> list[dict]:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            rows = conn.execute(select(jobs, projects.c.label,
                projects.c.relative_path,
                rechecks.c.state.label("recheck_state"),
                rechecks.c.result.label("recheck_result"),
                rechecks.c.error_code.label("recheck_error_code")).join(
                projects, projects.c.id == jobs.c.project_id).outerjoin(
                rechecks, rechecks.c.scan_job_id == jobs.c.id).where(
                jobs.c.owner_id == owner_id).order_by(
                jobs.c.created_at.desc(), jobs.c.id.desc()).limit(limit)
            ).mappings().all()
        return [{**self._public(row), "recheck": ({
            "state": row["recheck_state"],
            "result": self._public_recheck_result(row["recheck_result"]),
            "error_code": row["recheck_error_code"],
        } if row["recheck_state"] is not None else None)} for row in rows]

    def get(self, actor: dict, identifier: str) -> dict:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            row = conn.execute(select(jobs, projects.c.label,
                projects.c.relative_path).join(
                projects, projects.c.id == jobs.c.project_id).where(
                jobs.c.id == identifier,
                jobs.c.owner_id == owner_id)).mappings().first()
            proof = conn.execute(select(rechecks).where(
                rechecks.c.scan_job_id == identifier)).mappings().first()
        if row is None:
            raise AccessDenied("Source security job unavailable")
        return {**self._public(row), "recheck": ({
            "state": proof["state"],
            "result": self._public_recheck_result(proof["result"]),
            "error_code": proof["error_code"],
        } if proof else None)}

    @staticmethod
    def _public_recheck_result(result):
        if not isinstance(result, dict):
            return result
        hidden = {"original_source_manifest_sha256",
                  "current_source_manifest_sha256"}
        return {key: value for key, value in result.items() if key not in hidden}

    @staticmethod
    def _public(row) -> dict:
        public = {key: row[key] for key in (
            "id", "project_id", "label", "relative_path", "state", "attempts",
            "created_at", "started_at", "finished_at", "result", "error_code")}
        result = public.get("result")
        if isinstance(result, dict) and "source_manifest_sha256" in result:
            public["result"] = {key: value for key, value in result.items()
                                if key != "source_manifest_sha256"}
        return public

    def run_once(self) -> bool:
        now = int(time.time())
        token = secrets.token_hex(24)
        with self.engine.begin() as conn:
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
                system_controls.c.id == "global")).scalar_one_or_none()
            if stopped is not False:
                return False
            conn.execute(update(jobs).where(
                jobs.c.state == "running", jobs.c.lease_until <= now,
                jobs.c.attempts < 2).values(
                    state="queued", lease_token=None, lease_until=None,
                    error_code="lease_expired"))
            conn.execute(update(jobs).where(
                jobs.c.state == "running", jobs.c.lease_until <= now,
                jobs.c.attempts >= 2).values(
                    state="failed", lease_token=None, lease_until=None,
                    finished_at=now, error_code="attempt_limit"))
            completed = jobs.alias("completed_source_jobs")
            last_finished_for_owner = select(
                func.max(completed.c.finished_at)).where(
                    completed.c.owner_id == jobs.c.owner_id,
                    completed.c.finished_at.is_not(None)).correlate(
                        jobs).scalar_subquery()
            row = conn.execute(select(jobs, projects.c.relative_path,
                projects.c.active.label("project_active")).join(
                projects, projects.c.id == jobs.c.project_id).where(
                jobs.c.state == "queued", jobs.c.attempts < 2).order_by(
                func.coalesce(last_finished_for_owner, 0),
                jobs.c.created_at, jobs.c.id).with_for_update(
                skip_locked=True).limit(1)).mappings().first()
            if row is None:
                return False
            identifier = row["id"]
            if not row["project_active"]:
                conn.execute(update(jobs).where(jobs.c.id == identifier).values(
                    state="failed", finished_at=now,
                    error_code="authorization_missing"))
                notify_team(conn, row["owner_id"], kind="source_scan_failed",
                    title="Source security check stopped",
                    body="The source project authorization is no longer active.",
                    reference=identifier)
                return True
            changed = conn.execute(update(jobs).where(
                jobs.c.id == identifier, jobs.c.state == "queued").values(
                state="running", attempts=row["attempts"] + 1,
                started_at=now, lease_token=token, lease_until=now + 900,
                error_code=None)).rowcount
            if changed != 1:
                return False

        def still_authorized():
            with self.engine.connect() as check:
                return (check.execute(select(jobs.c.id).join(
                    projects, projects.c.id == jobs.c.project_id).where(
                    jobs.c.id == identifier, jobs.c.state == "running",
                    jobs.c.lease_token == token,
                    jobs.c.lease_until > int(time.time()),
                    projects.c.active.is_(True),
                    exists(select(system_controls.c.id).where(
                        system_controls.c.id == "global",
                        system_controls.c.emergency_stopped.is_(False))))
                    ).first() is not None)

        try:
            result = scan(self.research_root, row["relative_path"],
                          authorization_check=still_authorized,
                          manifest_key=(self.manifest_key
                              or configured_manifest_key()))
            if len(json.dumps(result).encode("utf-8")) > 8_000_000:
                raise ValueError("Source result exceeds storage limit")
            state, error = "succeeded", None
        except PermissionError:
            result, state, error = None, "cancelled", "authorization_revoked"
        except Exception:
            result, state, error = None, "failed", "source_scan_failed"
        with self.engine.begin() as conn:
            changed = conn.execute(update(jobs).where(
                jobs.c.id == identifier, jobs.c.state == "running",
                jobs.c.lease_token == token,
                jobs.c.lease_until > int(time.time()),
                exists(select(projects.c.id).where(
                    projects.c.id == jobs.c.project_id,
                    projects.c.active.is_(True))),
                exists(select(system_controls.c.id).where(
                    system_controls.c.id == "global",
                    system_controls.c.emergency_stopped.is_(False)))).values(
                state=state, result=result, error_code=error,
                finished_at=int(time.time()), lease_token=None,
                lease_until=None)).rowcount
            if changed != 1:
                stopped = conn.execute(select(
                    system_controls.c.emergency_stopped).where(
                    system_controls.c.id == "global")).scalar_one_or_none()
                active = conn.execute(select(projects.c.id).where(
                    projects.c.id == row["project_id"],
                    projects.c.active.is_(True))).first()
                cancellation_error = ("emergency_stop" if stopped is not False
                    else "authorization_missing" if active is None
                    else "lease_expired")
                conn.execute(update(jobs).where(
                    jobs.c.id == identifier, jobs.c.state == "running",
                    jobs.c.lease_token == token).values(
                    state="cancelled", result=None,
                    error_code=cancellation_error,
                    finished_at=int(time.time()), lease_token=None,
                    lease_until=None))
            if (changed == 1 and state == "succeeded"
                    and not conn.execute(select(rechecks.c.scan_job_id).where(
                        rechecks.c.scan_job_id == identifier)).first()):
                conn.execute(insert(rechecks).values(
                    scan_job_id=identifier, state="queued", attempts=0,
                    created_at=int(time.time())))
            if changed == 1:
                count = (len(result.get("findings", []))
                         if isinstance(result, dict)
                         and isinstance(result.get("findings"), list) else 0)
                notify_team(conn, row["owner_id"],
                    kind="source_scan_completed" if state == "succeeded"
                         else "source_scan_failed",
                    title="Source security check completed" if state == "succeeded"
                          else "Source security check failed",
                    body=(f"{count} candidate signal{'s' if count != 1 else ''} saved; independent rerun is queued."
                          if state == "succeeded"
                          else "The offline source worker ended without a saved result."),
                    reference=identifier)
        return True
