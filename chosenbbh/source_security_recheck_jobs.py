"""Durable separate-worker reruns for source-security signals."""

from __future__ import annotations

import json
from pathlib import Path
import secrets
import time

from sqlalchemy import exists, select, update

from .database import (source_projects as projects,
    source_security_jobs as scans, source_security_recheck_jobs as jobs,
    system_controls)
from .source_security_jobs import configured_manifest_key, configured_research_root
from .source_security_recheck import recheck
from .team_notifications import record as notify_team


class SourceSecurityRecheckJobs:
    def __init__(self, engine, research_root: Path | None = None,
                 manifest_key: str | None = None):
        self.engine = engine
        self.research_root = research_root or configured_research_root()
        self.manifest_key = manifest_key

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
            row = conn.execute(select(jobs.c.scan_job_id, jobs.c.attempts,
                scans.c.result, scans.c.owner_id, scans.c.project_id,
                projects.c.relative_path,
                projects.c.active.label("project_active")).join(
                scans, scans.c.id == jobs.c.scan_job_id).join(
                projects, projects.c.id == scans.c.project_id).where(
                jobs.c.state == "queued", scans.c.state == "succeeded",
                jobs.c.attempts < 2).order_by(
                jobs.c.created_at, jobs.c.scan_job_id).with_for_update(
                skip_locked=True).limit(1)).mappings().first()
            if row is None:
                return False
            identifier = row["scan_job_id"]
            if not row["project_active"]:
                conn.execute(update(jobs).where(
                    jobs.c.scan_job_id == identifier).values(
                    state="failed", finished_at=now,
                    error_code="authorization_missing"))
                notify_team(conn, row["owner_id"], kind="source_proof_failed",
                    title="Source proof stopped",
                    body="The source project authorization is no longer active.",
                    reference=identifier)
                return True
            changed = conn.execute(update(jobs).where(
                jobs.c.scan_job_id == identifier,
                jobs.c.state == "queued").values(
                state="running", attempts=row["attempts"] + 1,
                lease_token=token, lease_until=now + 900,
                error_code=None)).rowcount
            if changed != 1:
                return False

        def still_authorized():
            with self.engine.connect() as check:
                return (check.execute(select(jobs.c.scan_job_id).join(
                    scans, scans.c.id == jobs.c.scan_job_id).join(
                    projects, projects.c.id == scans.c.project_id).where(
                    jobs.c.scan_job_id == identifier,
                    jobs.c.state == "running", jobs.c.lease_token == token,
                    jobs.c.lease_until > int(time.time()),
                    projects.c.active.is_(True),
                    exists(select(system_controls.c.id).where(
                        system_controls.c.id == "global",
                        system_controls.c.emergency_stopped.is_(False))))
                    ).first() is not None)

        try:
            result = recheck(self.research_root, row["relative_path"],
                row["result"], authorization_check=still_authorized,
                manifest_key=(self.manifest_key or configured_manifest_key()))
            if len(json.dumps(result).encode("utf-8")) > 4_000_000:
                raise ValueError("Source proof result exceeds storage limit")
            state, error = "succeeded", None
        except PermissionError:
            result, state, error = None, "cancelled", "authorization_revoked"
        except Exception:
            result, state, error = None, "failed", "source_recheck_failed"
        with self.engine.begin() as conn:
            changed = conn.execute(update(jobs).where(
                jobs.c.scan_job_id == identifier, jobs.c.state == "running",
                jobs.c.lease_token == token,
                jobs.c.lease_until > int(time.time()),
                exists(select(scans.c.id).join(
                    projects, projects.c.id == scans.c.project_id).where(
                    scans.c.id == jobs.c.scan_job_id,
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
                    jobs.c.scan_job_id == identifier,
                    jobs.c.state == "running",
                    jobs.c.lease_token == token).values(
                    state="cancelled", result=None,
                    error_code=cancellation_error,
                    finished_at=int(time.time()), lease_token=None,
                    lease_until=None))
            if changed == 1:
                observations = (result.get("observations", [])
                    if isinstance(result, dict) else [])
                reproduced = sum(1 for item in observations
                    if isinstance(item, dict)
                    and item.get("state") == "reproduced_signal")
                notify_team(conn, row["owner_id"],
                    kind="source_proof_completed" if state == "succeeded"
                         else "source_proof_failed",
                    title="Source proof completed" if state == "succeeded"
                          else "Source proof failed",
                    body=(f"{reproduced} signal{'s' if reproduced != 1 else ''} reproduced by the separate worker."
                          if state == "succeeded"
                          else "The independent source worker ended without a saved result."),
                    reference=identifier)
        return True
