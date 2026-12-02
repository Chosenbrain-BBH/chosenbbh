"""Owner-only, finite website probe jobs for a configured private fixture."""

from __future__ import annotations

import json
import secrets
import time
import uuid

from sqlalchemy import insert, select, update

from .accounts import AccessDenied
from .authorized_targets import _private_origin
from .database import (authorized_targets as targets,
    target_authorization_expiries as expiries,
    owned_web_probe_jobs as jobs, owned_web_recheck_jobs as rechecks,
    system_controls, users)
from .owned_web_probe import scan
from .owned_web_nuclei import enabled as nuclei_enabled, scan as scan_nuclei
from .team_notifications import record as notify_team


PROBE_LEASE_SECONDS = 360
from .teams import team_owner_id

class OwnedWebProbeJobs:
    def __init__(self, engine):
        self.engine = engine

    @staticmethod
    def _owner(conn, actor):
        if (not isinstance(actor, dict) or type(actor.get("id")) is not str
                or actor.get("role") != "owner"
                or not conn.execute(select(users.c.id).where(
                    users.c.id == actor["id"], users.c.role == "owner",
                    users.c.active.is_(True))).first()):
            raise AccessDenied("Active owner required")

    def enqueue(self, actor: dict, target_id: str) -> str:
        identifier = str(uuid.uuid4())
        now = int(time.time())
        with self.engine.begin() as conn:
            self._owner(conn, actor)
            target = conn.execute(select(targets).join(
                expiries, expiries.c.target_id == targets.c.id).where(
                targets.c.id == target_id,
                targets.c.owner_id == actor["id"],
                targets.c.active.is_(True),
                targets.c.execution_supported.is_(True),
                targets.c.authorization_state == "owner_attested",
                expiries.c.expires_at > now
            )).mappings().first()
            if target is None:
                raise AccessDenied("Executable authorized target unavailable")
            origin = target["origin"]
            try:
                if _private_origin(origin) != origin:
                    raise ValueError("non-canonical target")
            except ValueError as error:
                raise AccessDenied("Executable authorized target unavailable") from error
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
                system_controls.c.id == "global")).scalar_one_or_none()
            if stopped is not False:
                raise AccessDenied("Web probe is stopped")
            conn.execute(insert(jobs).values(id=identifier, owner_id=actor["id"],
                origin=origin, state="queued", attempts=0, created_at=now,
                request_budget=40))
            notify_team(conn, actor["id"], kind="scan_queued",
                title="Security check queued",
                body=f"A bounded check is queued for {origin}.",
                reference=identifier)
        return identifier

    def list(self, actor: dict, limit: int = 20) -> list[dict]:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            rows = conn.execute(select(jobs,
                rechecks.c.state.label("recheck_state"),
                rechecks.c.result.label("recheck_result"),
                rechecks.c.error_code.label("recheck_error_code"))
                .outerjoin(rechecks, rechecks.c.scan_job_id == jobs.c.id)
                .where(jobs.c.owner_id == owner_id)
                .order_by(jobs.c.created_at.desc(), jobs.c.id.desc())
                .limit(limit)).mappings().all()
        return [{**self._public(row), "recheck": ({
            "state": row["recheck_state"], "result": row["recheck_result"],
            "error_code": row["recheck_error_code"]
        } if row["recheck_state"] is not None else None)} for row in rows]

    def get(self, actor: dict, identifier: str) -> dict:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            row = conn.execute(select(jobs).where(jobs.c.id == identifier,
                jobs.c.owner_id == owner_id)).mappings().first()
            proof = conn.execute(select(rechecks).where(
                rechecks.c.scan_job_id == identifier)).mappings().first()
        if row is None:
            raise AccessDenied("Web probe job unavailable")
        return {**self._public(row), "recheck": ({"state": proof["state"],
            "result": proof["result"], "error_code": proof["error_code"]}
            if proof else None)}

    @staticmethod
    def _public(row) -> dict:
        return {key: row[key] for key in ("id", "origin", "state", "attempts",
            "created_at", "started_at", "finished_at", "request_budget",
            "result", "error_code")}

    def run_once(self) -> bool:
        now = int(time.time())
        token = secrets.token_hex(24)
        with self.engine.begin() as conn:
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
                system_controls.c.id == "global")).scalar_one_or_none()
            if stopped is not False:
                return False
            conn.execute(update(jobs).where(jobs.c.state == "running",
                jobs.c.lease_until <= now).values(
                state="failed", lease_token=None, lease_until=None,
                finished_at=now, error_code="uncertain_network_activity"))
            row = conn.execute(select(jobs).where(jobs.c.state == "queued",
                jobs.c.attempts < 2)
                .order_by(jobs.c.created_at, jobs.c.id).with_for_update(skip_locked=True)
                .limit(1)).mappings().first()
            if row is None:
                return False
            identifier = row["id"]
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
                conn.execute(update(jobs).where(jobs.c.id == identifier,
                    jobs.c.state == "queued").values(state="failed",
                    finished_at=now, error_code="authorization_missing"))
                notify_team(conn, row["owner_id"], kind="scan_failed",
                    title="Security check stopped",
                    body="The target no longer has active authorization.",
                    reference=identifier)
                return True
            changed = conn.execute(update(jobs).where(jobs.c.id == identifier,
                jobs.c.state == "queued").values(state="running", attempts=row["attempts"] + 1,
                started_at=now, lease_token=token,
                lease_until=now + PROBE_LEASE_SECONDS,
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
                    lease_is_live = check.execute(select(jobs.c.id).where(
                        jobs.c.id == identifier, jobs.c.state == 'running',
                        jobs.c.lease_token == token,
                        jobs.c.lease_until > int(time.time()))).first() is not None
                    return target_is_active and stop_is_clear and lease_is_live
            use_nuclei = nuclei_enabled()
            built_in_budget = row["request_budget"] - (1 if use_nuclei else 0)
            if built_in_budget < 1:
                raise ValueError("Probe budget is too small for enabled tools")
            result = scan(origin, allowed_origin=origin,
                          max_requests=built_in_budget,
                          authorization_check=still_authorized)
            result["tool_results"] = ([scan_nuclei(
                origin, allowed_origin=origin,
                authorization_check=still_authorized)] if use_nuclei else [])
            built_in_requests = result.get("requests")
            tool_request_counts = [item.get("request_count")
                for item in result["tool_results"] if isinstance(item, dict)]
            if (type(built_in_requests) is not int
                    or not 0 <= built_in_requests <= built_in_budget
                    or any(type(value) is not int or value < 0
                           for value in tool_request_counts)):
                raise ValueError("Probe tools returned invalid request accounting")
            total_requests = built_in_requests + sum(tool_request_counts)
            if total_requests > row["request_budget"]:
                raise ValueError("Probe tools exceeded the request budget")
            result["requests"] = total_requests
            result["budget"] = row["request_budget"]
            if len(json.dumps(result).encode("utf-8")) > 256_000:
                raise ValueError("Probe result exceeds storage limit")
            state, error = "succeeded", None
        except Exception:
            result, state, error = None, "failed", "probe_failed"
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
            changed = conn.execute(update(jobs).where(jobs.c.id == identifier,
                jobs.c.state == "running", jobs.c.lease_token == token,
                jobs.c.lease_until > finished_at).values(
                state=state, result=result, error_code=error,
                finished_at=finished_at, lease_token=None, lease_until=None)).rowcount
            if changed == 1 and state == "succeeded" and not conn.execute(
                    select(rechecks.c.scan_job_id).where(rechecks.c.scan_job_id == identifier)).first():
                conn.execute(insert(rechecks).values(scan_job_id=identifier,
                    state="queued", attempts=0, created_at=finished_at))
            if changed == 1:
                count = (len(result.get("findings", []))
                         if isinstance(result, dict)
                         and isinstance(result.get("findings"), list) else 0)
                notify_team(conn, row["owner_id"],
                    kind="scan_completed" if state == "succeeded" else "scan_failed",
                    title="Security check completed" if state == "succeeded"
                          else "Security check failed",
                    body=(f"{count} candidate signal{'s' if count != 1 else ''} recorded; "
                          "independent proof is queued." if state == "succeeded"
                          else "The bounded check ended without a saved result."),
                    reference=identifier)
        return True
