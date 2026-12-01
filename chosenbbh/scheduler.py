"""Persistent recurring work, restricted to owner-approved local source grants."""
from .shutdown import shutdown_main
import argparse
import json
import logging
import os
import time
import uuid

from sqlalchemy import select, update, exists
from sqlalchemy.exc import OperationalError

from .accounts import AccessDenied, audit
from .database import (make_engine, users, repository_authorizations as authorizations,
                       research_schedules as schedules, research_jobs as jobs, operation_controls)
from .jobs import ResearchQueue, JobStopped
from .migrations import require_current
from .activity import ProcessActivity
from .persistence import conflict_insert


class ResearchScheduler:
    def __init__(self, engine):
        self.engine = engine
        self.queue = ResearchQueue(engine)

    def approve_schedule(self, approver_id, authorization_id, interval_seconds=86400):
        if type(interval_seconds) is not int or not 3600 <= interval_seconds <= 30 * 86400:
            raise ValueError("Schedule intervals must be between one hour and 30 days")
        now = int(time.time())
        with self.engine.begin() as conn:
            approver = conn.execute(select(users).where(users.c.id == approver_id,
                users.c.active.is_(True), users.c.role == "owner")).first()
            authorization = conn.execute(select(authorizations).where(authorizations.c.id == authorization_id,
                authorizations.c.approved_by == approver_id, authorizations.c.active.is_(True),
                authorizations.c.expires_at > now)).mappings().first()
            recipient = conn.execute(select(users.c.id).where(
                users.c.id == authorization['owner_id'], users.c.active.is_(True),
                users.c.role.in_(['owner','researcher']))).first() if authorization else None
            if not approver or not authorization or not recipient:
                raise AccessDenied("Recurring research requires the authorizing owner's approval")
            identifier = conn.execute(conflict_insert(conn, schedules).values(
                id=str(uuid.uuid4()), owner_id=authorization["owner_id"],
                authorization_id=authorization_id, approved_by=approver_id,
                interval_seconds=interval_seconds, enabled=True, next_run_at=now, created_at=now)
                .on_conflict_do_update(index_elements=[schedules.c.authorization_id],
                    set_={"interval_seconds": interval_seconds, "enabled": True, "next_run_at": now})
                .returning(schedules.c.id)).scalar_one()
            audit(conn, approver_id, "research_schedule_approved", identifier)
        return identifier

    def tick(self):
        now = int(time.time())
        created = 0
        with self.engine.begin() as conn:
            due = conn.execute(select(schedules).where(schedules.c.enabled.is_(True),
                schedules.c.next_run_at <= now, exists(select(operation_controls.c.owner_id).where(
                    operation_controls.c.owner_id == schedules.c.owner_id, operation_controls.c.paused.is_(False))))
                .order_by(schedules.c.next_run_at).limit(100)).mappings().all()
            for schedule in due:
                try:
                    self.queue._allowed(conn, {"owner_id": schedule["owner_id"],
                        "authorization_id": schedule["authorization_id"]}, now)
                except JobStopped as exc:
                    if str(exc) == "authorization_unavailable":
                        conn.execute(update(schedules).where(schedules.c.id == schedule["id"]).values(enabled=False))
                        audit(conn, schedule["owner_id"], "research_schedule_disabled", schedule["id"])
                    # Pause and emergency stop retain due work without spawning a backlog.
                    continue
                claimed = conn.execute(update(schedules).where(schedules.c.id == schedule["id"],
                    schedules.c.enabled.is_(True), schedules.c.next_run_at == schedule["next_run_at"]).values(
                        next_run_at=now + schedule["interval_seconds"]))
                if claimed.rowcount != 1:
                    continue
                prefix = "schedule:" + schedule["id"] + ":"
                pending = conn.execute(select(jobs.c.id).where(jobs.c.owner_id == schedule["owner_id"],
                    jobs.c.authorization_id == schedule["authorization_id"],
                    jobs.c.state.in_(["queued", "running", "committing", "paused", "blocked"]))).first()
                if pending:
                    continue
                identifier = str(uuid.uuid4())
                queued = conn.execute(self.queue._insert(jobs).values(id=identifier, owner_id=schedule["owner_id"],
                    authorization_id=schedule["authorization_id"], dedupe_key=prefix + str(schedule["next_run_at"]),
                    state="queued", attempts=0, available_at=now, created_at=now)
                    .on_conflict_do_nothing(index_elements=[jobs.c.owner_id, jobs.c.dedupe_key])
                    .returning(jobs.c.id)).scalar_one_or_none()
                if queued is not None:
                    audit(conn, schedule["owner_id"], "scheduled_job_queued", identifier)
                    created += 1
        return created

    def list_schedules(self, actor):
        if actor.get("role") == "reviewer":
            return []
        with self.engine.connect() as conn:
            return [dict(row) for row in conn.execute(select(schedules).where(
                schedules.c.owner_id == actor["id"])).mappings()]

    def disable(self, actor, identifier):
        with self.engine.begin() as conn:
            if conn.execute(update(users).where(users.c.id == actor['id'],
                    users.c.active.is_(True), users.c.role == actor.get('role'),
                    users.c.role.in_(['owner', 'researcher'])).values(active=True)).rowcount != 1:
                raise AccessDenied('Schedule control requires an active research account')
            row = conn.execute(update(schedules).where(schedules.c.id == identifier,
                schedules.c.owner_id == actor["id"]).values(enabled=False))
            if row.rowcount != 1:
                raise AccessDenied("Schedule unavailable")
            audit(conn, actor["id"], "research_schedule_disabled", identifier)


@shutdown_main
def main(shutdown):
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--configuration", action="store_true", help="Dispatch approved configuration schedules only")
    args = parser.parse_args()
    url = os.environ.get("CHOSENBBH_DATABASE_URL")
    if not url or (url.startswith("sqlite:") and os.environ.get("CHOSENBBH_ENV") != "development"):
        parser.error("Configure a database; SQLite requires explicit development mode")
    engine = make_engine(url)
    activity = ProcessActivity(engine, 'configuration_scheduler' if args.configuration else 'scheduler')
    try:
        require_current(engine)
        logging.basicConfig(level=logging.INFO, format="%(message)s")
        if args.configuration:
            from .configuration_scheduler import ConfigurationScheduler
            scheduler = ConfigurationScheduler(engine)
        else:
            scheduler = ResearchScheduler(engine)
            from .owned_web_schedules import OwnedWebSchedules
            owned_web_scheduler = OwnedWebSchedules(engine)
        while not shutdown.requested:
            try:
                activity.pulse()
                count = scheduler.tick()
                if not args.configuration:
                    count += owned_web_scheduler.tick()
                activity.pulse()
                logging.info(json.dumps({"event": "scheduler_tick", "jobs_created": count}))
            except OperationalError:
                logging.warning(json.dumps({"event": "scheduler_database_unavailable"}))
                if args.once:
                    raise
            if args.once:
                break
            shutdown.wait(5)
    finally:
        activity.stop()
        engine.dispose()


if __name__ == "__main__":
    main()
