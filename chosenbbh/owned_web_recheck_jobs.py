"""Durable private-fixture reproduction jobs, separate from the scanner process."""

import json
import secrets
import time

from sqlalchemy import select, update

from .authorized_targets import _private_origin
from .database import (authorized_targets as targets,
    target_authorization_expiries as expiries,
    owned_web_probe_jobs as scans, owned_web_recheck_jobs as jobs,
    system_controls)
from .owned_web_recheck import recheck
from .team_notifications import record as notify_team


RECHECK_LEASE_SECONDS = 300


class OwnedWebRecheckJobs:
    def __init__(self, engine):
        self.engine = engine

    def run_once(self) -> bool:
        now = int(time.time())
        token = secrets.token_hex(24)
        with self.engine.begin() as conn:
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
                system_controls.c.id == "global")).scalar_one_or_none()
            if stopped is not False:
                return False
            conn.execute(update(jobs).where(jobs.c.state == "running",
                jobs.c.lease_until <= now, jobs.c.attempts < 2).values(
                state="queued", lease_token=None, lease_until=None,
                error_code="lease_expired"))
            conn.execute(update(jobs).where(jobs.c.state == "running",
                jobs.c.lease_until <= now, jobs.c.attempts >= 2).values(
                state="failed", finished_at=now, lease_token=None,
                lease_until=None, error_code="attempt_limit"))
            row = conn.execute(select(jobs.c.scan_job_id, jobs.c.attempts,
                scans.c.result, scans.c.origin, scans.c.owner_id).join(
                scans, scans.c.id == jobs.c.scan_job_id).where(
                jobs.c.state == "queued", scans.c.state == "succeeded",
                jobs.c.attempts < 2)
                .order_by(jobs.c.created_at, jobs.c.scan_job_id)
                .with_for_update(skip_locked=True).limit(1)).mappings().first()
            if row is None:
                return False
            identifier = row["scan_job_id"]
            origin = row["origin"]
            authorized = conn.execute(select(targets.c.id).join(
                expiries, expiries.c.target_id == targets.c.id).where(
                targets.c.owner_id == row["owner_id"],
                targets.c.origin == origin,
                targets.c.active.is_(True),
                targets.c.execution_supported.is_(True),
                targets.c.authorization_state == "owner_attested",
                expiries.c.expires_at > now
            )).first() is not None
            try:
                authorized = authorized and _private_origin(origin) == origin
            except ValueError:
                authorized = False
            if not authorized:
                conn.execute(update(jobs).where(
                    jobs.c.scan_job_id == identifier,
                    jobs.c.state == "queued").values(state="failed",
                    finished_at=now, error_code="authorization_missing"))
                notify_team(conn, row["owner_id"], kind="proof_failed",
                    title="Independent proof stopped",
                    body="The target no longer has active authorization.",
                    reference=identifier)
                return True
            changed = conn.execute(update(jobs).where(jobs.c.scan_job_id == identifier,
                jobs.c.state == "queued").values(state="running",
                attempts=row["attempts"] + 1, lease_token=token,
                lease_until=now + RECHECK_LEASE_SECONDS,
                error_code=None)).rowcount
            if changed != 1:
                return False
        try:
            def still_authorized():
                with self.engine.connect() as check:
                    target_is_active = check.execute(select(targets.c.id).join(
                        expiries, expiries.c.target_id == targets.c.id).where(
                        targets.c.owner_id == row['owner_id'],
                        targets.c.origin == origin,
                        targets.c.active.is_(True),
                        targets.c.execution_supported.is_(True),
                        targets.c.authorization_state == 'owner_attested',
                        expiries.c.expires_at > int(time.time()))).first() is not None
                    stop_is_clear = check.execute(select(system_controls.c.id).where(
                        system_controls.c.id == 'global',
                        system_controls.c.emergency_stopped.is_(False))).first() is not None
                    lease_is_live = check.execute(select(jobs.c.scan_job_id).where(
                        jobs.c.scan_job_id == identifier, jobs.c.state == 'running',
                        jobs.c.lease_token == token,
                        jobs.c.lease_until > int(time.time()))).first() is not None
                    return target_is_active and stop_is_clear and lease_is_live
            result = recheck(origin, row["result"], allowed_origin=origin,
                             authorization_check=still_authorized)
            if len(json.dumps(result).encode("utf-8")) > 64_000:
                raise ValueError("Recheck result exceeds storage limit")
            state, error = "succeeded", None
        except Exception:
            result, state, error = None, "failed", "recheck_failed"
        with self.engine.begin() as conn:
            finished_at = int(time.time())
            active = conn.execute(select(targets.c.id).join(
                expiries, expiries.c.target_id == targets.c.id).where(
                targets.c.owner_id == row['owner_id'],
                targets.c.origin == origin, targets.c.active.is_(True),
                targets.c.execution_supported.is_(True),
                targets.c.authorization_state == 'owner_attested',
                expiries.c.expires_at > finished_at)).first()
            if active is None:
                result, state, error = None, 'cancelled', 'authorization_revoked'
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
                system_controls.c.id == 'global')).scalar_one_or_none()
            if stopped is not False:
                result, state, error = None, 'cancelled', 'emergency_stop'
            changed = conn.execute(update(jobs).where(jobs.c.scan_job_id == identifier,
                jobs.c.state == "running", jobs.c.lease_token == token,
                jobs.c.lease_until > finished_at).values(
                state=state, result=result, error_code=error,
                finished_at=finished_at, lease_token=None, lease_until=None)).rowcount
            if changed == 1:
                observations = (result.get("observations", [])
                    if isinstance(result, dict) else [])
                reproduced = sum(1 for item in observations
                    if isinstance(item, dict)
                    and item.get("state") == "reproduced_signal")
                notify_team(conn, row["owner_id"],
                    kind="proof_completed" if state == "succeeded" else "proof_failed",
                    title="Independent proof completed" if state == "succeeded"
                          else "Independent proof failed",
                    body=(f"{reproduced} signal{'s' if reproduced != 1 else ''} reproduced; "
                          "human scope and impact review is still required."
                          if state == "succeeded"
                          else "The proof worker ended without a saved result."),
                    reference=identifier)
        return True
