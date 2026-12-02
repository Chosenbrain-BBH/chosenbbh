"""Durable monitoring schedules for exact, currently authorized private targets."""

from __future__ import annotations

import time
import uuid

from sqlalchemy import insert, select, update

from .accounts import AccessDenied, audit
from .database import (authorized_targets as targets,
    target_authorization_expiries as expiries,
    owned_web_probe_jobs as jobs, owned_web_probe_schedules as schedules,
    system_controls, users)
from .team_notifications import record as notify_team
from .teams import team_owner_id


class OwnedWebSchedules:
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

    @staticmethod
    def _interval(value):
        if type(value) is not int or not 3600 <= value <= 30 * 86400:
            raise ValueError("Monitoring interval must be between one hour and 30 days")
        return value

    def create(self, actor: dict, target_id: str, interval_seconds: int) -> dict:
        interval = self._interval(interval_seconds)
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
            existing = conn.execute(select(schedules.c.id).where(
                schedules.c.owner_id == actor["id"],
                schedules.c.target_id == target_id).with_for_update()).scalar_one_or_none()
            if existing is None:
                identifier = str(uuid.uuid4())
                conn.execute(insert(schedules).values(
                    id=identifier, owner_id=actor["id"], target_id=target_id,
                    interval_seconds=interval, enabled=True,
                    next_run_at=now + interval, last_queued_at=None,
                    created_at=now))
                event = "owned_web_monitoring_enabled"
            else:
                identifier = existing
                conn.execute(update(schedules).where(
                    schedules.c.id == identifier,
                    schedules.c.owner_id == actor["id"]).values(
                        interval_seconds=interval, enabled=True,
                        next_run_at=now + interval))
                event = "owned_web_monitoring_updated"
            audit(conn, actor["id"], event, identifier)
            notify_team(conn, actor["id"], kind=event,
                title="Monitoring enabled" if event.endswith("enabled")
                      else "Monitoring schedule updated",
                body=f"{target['label']} will run every {interval} seconds.",
                reference=identifier)
        return self.get(actor, identifier)

    def get(self, actor: dict, identifier: str) -> dict:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            row = conn.execute(select(schedules, targets.c.label, targets.c.origin,
                expiries.c.expires_at.label("target_expires_at"),
                targets.c.active.label("target_active")).join(
                    targets, targets.c.id == schedules.c.target_id).join(
                    expiries, expiries.c.target_id == targets.c.id).where(
                    schedules.c.id == identifier,
                    schedules.c.owner_id == owner_id)).mappings().first()
        if row is None:
            raise AccessDenied("Monitoring schedule unavailable")
        return self._public(row)

    def list(self, actor: dict) -> list[dict]:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            rows = conn.execute(select(schedules, targets.c.label, targets.c.origin,
                expiries.c.expires_at.label("target_expires_at"),
                targets.c.active.label("target_active")).join(
                    targets, targets.c.id == schedules.c.target_id).join(
                    expiries, expiries.c.target_id == targets.c.id).where(
                    schedules.c.owner_id == owner_id)
                .order_by(schedules.c.created_at.desc(), schedules.c.id.desc())
                .limit(100)).mappings().all()
        return [self._public(row) for row in rows]

    def disable(self, actor: dict, identifier: str) -> None:
        with self.engine.begin() as conn:
            self._owner(conn, actor)
            changed = conn.execute(update(schedules).where(
                schedules.c.id == identifier,
                schedules.c.owner_id == actor["id"],
                schedules.c.enabled.is_(True)).values(enabled=False)).rowcount
            if changed != 1:
                raise AccessDenied("Active monitoring schedule unavailable")
            audit(conn, actor["id"], "owned_web_monitoring_disabled", identifier)
            notify_team(conn, actor["id"], kind="monitoring_disabled",
                title="Monitoring disabled",
                body="No future checks will be scheduled until monitoring is enabled again.",
                reference=identifier)

    def tick(self, *, now: int | None = None) -> int:
        current = int(time.time()) if now is None else now
        if type(current) is not int or current < 0:
            raise ValueError("Current time is invalid")
        created = 0
        with self.engine.begin() as conn:
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
                system_controls.c.id == "global")).scalar_one_or_none()
            if stopped is not False:
                return 0
            due = conn.execute(select(schedules, targets.c.origin,
                expiries.c.expires_at.label("target_expires_at"),
                targets.c.active.label("target_active"),
                targets.c.execution_supported,
                targets.c.authorization_state,
                users.c.active.label("owner_active"),
                users.c.role.label("owner_role")).join(
                    targets, targets.c.id == schedules.c.target_id).join(
                    expiries, expiries.c.target_id == targets.c.id).join(
                    users, users.c.id == schedules.c.owner_id).where(
                    schedules.c.enabled.is_(True),
                    schedules.c.next_run_at <= current)
                .order_by(schedules.c.next_run_at, schedules.c.id)
                .with_for_update(skip_locked=True).limit(100)).mappings().all()
            for schedule in due:
                valid = (schedule["target_active"]
                    and schedule["execution_supported"]
                    and schedule["authorization_state"] == "owner_attested"
                    and schedule["target_expires_at"] > current
                    and schedule["owner_active"]
                    and schedule["owner_role"] == "owner")
                if not valid:
                    conn.execute(update(schedules).where(
                        schedules.c.id == schedule["id"]).values(enabled=False))
                    audit(conn, schedule["owner_id"],
                          "owned_web_monitoring_disabled", schedule["id"])
                    notify_team(conn, schedule["owner_id"],
                        kind="monitoring_disabled",
                        title="Monitoring disabled",
                        body="Authorization or the owner account is no longer active.",
                        reference=schedule["id"])
                    continue
                claimed = conn.execute(update(schedules).where(
                    schedules.c.id == schedule["id"],
                    schedules.c.enabled.is_(True),
                    schedules.c.next_run_at == schedule["next_run_at"]).values(
                        next_run_at=current + schedule["interval_seconds"]))
                if claimed.rowcount != 1:
                    continue
                pending = conn.execute(select(jobs.c.id).where(
                    jobs.c.owner_id == schedule["owner_id"],
                    jobs.c.origin == schedule["origin"],
                    jobs.c.state.in_(("queued", "running"))).limit(1)).first()
                if pending:
                    continue
                identifier = str(uuid.uuid4())
                conn.execute(insert(jobs).values(
                    id=identifier, owner_id=schedule["owner_id"],
                    origin=schedule["origin"], state="queued", attempts=0,
                    created_at=current, request_budget=40))
                conn.execute(update(schedules).where(
                    schedules.c.id == schedule["id"]).values(
                        last_queued_at=current))
                audit(conn, schedule["owner_id"],
                      "owned_web_monitoring_job_queued", identifier)
                notify_team(conn, schedule["owner_id"],
                    kind="monitoring_job_queued",
                    title="Scheduled check queued",
                    body=f"A monitored check is queued for {schedule['origin']}.",
                    reference=identifier)
                created += 1
        return created

    @staticmethod
    def _public(row) -> dict:
        return {key: row[key] for key in (
            "id", "target_id", "label", "origin", "interval_seconds",
            "enabled", "next_run_at", "last_queued_at", "created_at",
            "target_active", "target_expires_at")}
