"""Recurring explicit configuration-only approvals; never creates read authority."""
import time
import uuid
from sqlalchemy import select, update
from .accounts import AccessDenied, audit
from .configuration_jobs import ConfigurationQueue
from .database import configuration_schedules as schedules, configuration_jobs as jobs
from .jobs import JobStopped
from .migrations import require_current
from .persistence import conflict_insert


class ConfigurationScheduler:
    def __init__(self, engine):
        self.engine = engine
        self.queue = ConfigurationQueue(engine)

    def approve_schedule(self, approver_id, authorization_id, interval_seconds=86400):
        require_current(self.engine)
        if type(interval_seconds) is not int or not 3600 <= interval_seconds <= 30 * 86400:
            raise ValueError('Configuration interval must be one hour to 30 days')
        now = int(time.time())
        with self.engine.begin() as conn:
            from .database import configuration_authorizations
            authorization = conn.execute(select(configuration_authorizations).where(
                configuration_authorizations.c.id == authorization_id,
                configuration_authorizations.c.approved_by == approver_id)).mappings().first()
            if authorization is None:
                raise AccessDenied('Original configuration approver required')
            self.queue._allowed(conn, authorization['owner_id'], authorization_id)
            identifier = conn.execute(conflict_insert(conn, schedules).values(
                id=str(uuid.uuid4()), owner_id=authorization['owner_id'], authorization_id=authorization_id,
                approved_by=approver_id, interval_seconds=interval_seconds, enabled=True,
                next_run_at=now, created_at=now).on_conflict_do_update(
                    index_elements=[schedules.c.authorization_id],
                    set_={'interval_seconds': interval_seconds, 'enabled': True, 'next_run_at': now})
                .returning(schedules.c.id)).scalar_one()
            audit(conn, approver_id, 'configuration_schedule_approved', identifier)
            return identifier

    def tick(self):
        require_current(self.engine)
        now = int(time.time())
        created = 0
        with self.engine.begin() as conn:
            due = conn.execute(select(schedules).where(schedules.c.enabled.is_(True), schedules.c.next_run_at <= now)
                .order_by(schedules.c.next_run_at, schedules.c.id).limit(100)).mappings().all()
            for schedule in due:
                try:
                    # Scheduler has no capture mount; only workers inspect files.
                    self.queue._gate(conn, schedule, require_filesystem=False)
                except JobStopped as error:
                    if str(error) == 'authorization_unavailable':
                        conn.execute(update(schedules).where(schedules.c.id == schedule['id']).values(enabled=False))
                        audit(conn, schedule['owner_id'], 'configuration_schedule_disabled', schedule['id'])
                    continue
                claimed = conn.execute(update(schedules).where(schedules.c.id == schedule['id'],
                    schedules.c.enabled.is_(True), schedules.c.next_run_at == schedule['next_run_at'])
                    .values(next_run_at=now + schedule['interval_seconds']))
                if claimed.rowcount != 1:
                    continue
                pending = conn.execute(select(jobs.c.id).where(jobs.c.authorization_id == schedule['authorization_id'],
                    jobs.c.owner_id == schedule['owner_id'],
                    jobs.c.state.in_(['queued', 'running', 'committing', 'paused', 'blocked']))).first()
                if pending:
                    continue
                identifier = conn.execute(conflict_insert(conn, jobs).values(
                    id=str(uuid.uuid4()), owner_id=schedule['owner_id'], authorization_id=schedule['authorization_id'],
                    dedupe_key='configuration-schedule:' + schedule['id'] + ':' + str(schedule['next_run_at']),
                    state='queued', attempts=0, available_at=now, created_at=now)
                    .on_conflict_do_nothing(index_elements=[jobs.c.owner_id, jobs.c.dedupe_key])
                    .returning(jobs.c.id)).scalar_one_or_none()
                if identifier is not None:
                    audit(conn, schedule['owner_id'], 'configuration_scheduled_job_queued', identifier)
                    created += 1
        return created

    def list_schedules(self, actor):
        with self.engine.connect() as conn:
            self.queue._actor(conn, actor)
            return [dict(row) for row in conn.execute(select(schedules).where(
                schedules.c.owner_id == actor['id']).order_by(schedules.c.created_at.desc()).limit(100)).mappings()]

    def disable(self, actor, identifier):
        require_current(self.engine)
        with self.engine.begin() as conn:
            self.queue._actor(conn, actor)
            changed = conn.execute(update(schedules).where(schedules.c.id == identifier,
                schedules.c.owner_id == actor['id']).values(enabled=False))
            if changed.rowcount != 1:
                raise AccessDenied('Owned configuration schedule required')
            audit(conn, actor['id'], 'configuration_schedule_disabled', identifier)
