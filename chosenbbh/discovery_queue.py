"""Durable separately approved platform-read schedules; uncertain attempts never replay."""
import hashlib
import base64
import hmac
import secrets
import time
import uuid

from sqlalchemy import select, update, insert, case, and_, or_
from sqlalchemy.exc import DBAPIError

from .inventory_retention import InventoryCleanupPending
from .accounts import AccessDenied, audit
from .database import (users, operation_controls, system_controls, records,
    discovery_approvals as approvals, discovery_runs as runs,
    discovery_schedules as schedules, discovery_jobs as jobs,
    opportunity_catalogs as catalogs, opportunity_catalog_heads as heads,
    opportunity_programs as programs, opportunity_snapshots as snapshots)
from .discovery_access import DiscoveryAccess, NAMED_PROGRAM_PROFILE, INVENTORY_PROFILE, REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE, FINANCIAL_PROFILE, INTIGRITI_PROFILE, BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE, _digest, _key, _now_ms
from .migrations import require_current
from .opportunities import Opportunities
from .persistence import conflict_insert, approval_transaction
from .intigriti_discovery import DiscoveryRequest as IntigritiRequest
from .bugcrowd_policy import PolicyRequest
from .yeswehack_discovery import DiscoveryRequest as YesWeHackRequest


def _bounded_approval_ids(approval_ids):
    if approval_ids is not None:
        if (type(approval_ids) not in (list, tuple) or len(approval_ids) > 100
                or any(type(value) is not str for value in approval_ids)):
            raise ValueError('Bounded canonical approval references required')
        try:
            if any(str(uuid.UUID(value)) != value for value in approval_ids):
                raise ValueError()
        except (ValueError, AttributeError):
            raise ValueError('Bounded canonical approval references required') from None


def _policy_programs(value):
    if type(value) is not list or not 1 <= len(value) <= 20:
        raise ValueError('One to twenty reviewed Intigriti program IDs required')
    canonical = [IntigritiRequest('program', item).program_id for item in value]
    if canonical != value or len(set(canonical)) != len(canonical):
        raise ValueError('Distinct canonical Intigriti program IDs required')
    return canonical


def _bugcrowd_programs(value):
    if type(value) is not list or not 1 <= len(value) <= 20:
        raise ValueError('One to twenty reviewed Bugcrowd program IDs required')
    canonical = [PolicyRequest('program', item).identity for item in value]
    if canonical != value or canonical != sorted(set(canonical)):
        raise ValueError('Sorted distinct canonical Bugcrowd program IDs required')
    return canonical


def _yeswehack_programs(value):
    if type(value) is not list or not 1 <= len(value) <= 20:
        raise ValueError('One to twenty reviewed YesWeHack slugs required')
    canonical = [YesWeHackRequest('program', item).program_id for item in value]
    if canonical != value or canonical != sorted(set(canonical)):
        raise ValueError('Sorted distinct canonical YesWeHack slugs required')
    return canonical


def _yeswehack_key(slug):
    return _policy_key(str(uuid.uuid5(uuid.NAMESPACE_URL, YesWeHackRequest('program', slug).url)))


def _policy_key(identity):
    # Reversible 22-character UUID representation fits the existing job column;
    # reviewed schedule and retained policy keep the full canonical GUID.
    return base64.urlsafe_b64encode(uuid.UUID(identity).bytes).decode().rstrip('=')


def _policy_id(key):
    try:
        identity = str(uuid.UUID(bytes=base64.b64decode(key+'==', altchars=b'-_', validate=True)))
        if _policy_key(identity) != key:
            raise ValueError()
        return identity
    except (ValueError, TypeError):
        raise AccessDenied('Policy job identity differs') from None


class DiscoveryQueue:
    def __init__(self, engine):
        self.engine = engine
        self.access = DiscoveryAccess(engine)

    def _serialize(self, conn, row):
        # Same lock order as discovery permission/publication, including when
        # disabled accounts or stop prevent new work but cleanup must proceed.
        conn.execute(update(system_controls).where(system_controls.c.id == 'global')
            .values(emergency_stopped=system_controls.c.emergency_stopped))
        conn.execute(update(operation_controls).where(operation_controls.c.owner_id == row['owner_id'])
            .values(paused=operation_controls.c.paused))
        for identifier in sorted({row['owner_id'], row['approved_by']}):
            conn.execute(update(users).where(users.c.id == identifier).values(active=users.c.active))
        conn.execute(update(approvals).where(approvals.c.id == row['approval_id']).values(active=approvals.c.active))
        conn.execute(update(schedules).where(schedules.c.id == row['id']).values(enabled=schedules.c.enabled))

    def _allowed(self, conn, row, *, lock, _transport=False):
        if _transport and lock:raise AccessDenied('Transport check cannot replace transactional job validation')
        if lock:
            self._serialize(conn, row)
            row = conn.execute(select(schedules).where(schedules.c.id == row['id'])).mappings().one()
        approval = self.access._allowed(conn, row['owner_id'], row['approval_id'], lock=False,_transport=_transport)
        value = row['configuration']
        profile = approval['configuration']['profile']
        fields = {'version', 'approval_binding_sha256', 'interval_seconds', 'policy_reference'}
        named = profile == NAMED_PROGRAM_PROFILE
        if named:
            fields.update(('hackerone_program_id', 'program_review_sha256'))
        yeswehack_policy = isinstance(value, dict) and value.get('version') == 9
        if yeswehack_policy:
            fields.add('yeswehack_program_ids')
            try:
                _yeswehack_programs(value.get('yeswehack_program_ids'))
            except ValueError:
                raise AccessDenied('YesWeHack policy schedule programs unavailable') from None
        bugcrowd_policy = isinstance(value, dict) and value.get('version') == 7
        policy = isinstance(value, dict) and value.get('version') == 5
        if policy:
            fields.add('intigriti_program_ids')
            try:
                _policy_programs(value.get('intigriti_program_ids'))
            except ValueError:
                raise AccessDenied('Policy schedule program binding unavailable') from None
        if bugcrowd_policy:
            fields.add('bugcrowd_program_ids')
            try:
                _bugcrowd_programs(value.get('bugcrowd_program_ids'))
            except ValueError:
                raise AccessDenied('Bugcrowd policy schedule programs unavailable') from None
        if profile == INVENTORY_PROFILE:
            fields.add('max_programs_per_cycle')
        if (not row['enabled'] or not isinstance(value, dict)
                or set(value) != fields
                or named and (value.get('hackerone_program_id') != approval['configuration']['program_review_proposal']['platform_id']
                    or value.get('program_review_sha256') != approval['configuration']['program_review_sha256'])
                or yeswehack_policy and (profile != YESWEHACK_PROFILE
                    or approval['configuration']['policy_text_retention_approved'] is not True
                    or any(item not in approval['configuration']['program_ids'] for item in value['yeswehack_program_ids']))
                or policy and profile != INTIGRITI_PROFILE
                or (profile == BUGCROWD_POLICY_PROFILE) != bugcrowd_policy
                or bugcrowd_policy and (profile != BUGCROWD_POLICY_PROFILE
                    or any(item not in approval['configuration']['program_ids'] for item in value['bugcrowd_program_ids']))
                or type(value['version']) is not int or value['version'] != (10 if named else 9 if yeswehack_policy else 8 if profile == YESWEHACK_PROFILE else 7 if bugcrowd_policy else 5 if policy else 6 if profile == BUGCROWD_PROFILE else 4 if profile == INTIGRITI_PROFILE else 3 if profile == FINANCIAL_PROFILE else 11 if profile == YESWEHACK_APPS_REPORT_PROFILE else 2 if profile == REPORT_PROFILE else 1)
                or type(value['interval_seconds']) is not int or not 3600 <= value['interval_seconds'] <= 30 * 86400
                or (profile == INVENTORY_PROFILE and (type(value['max_programs_per_cycle']) is not int
                    or not 0 <= value['max_programs_per_cycle'] <= 20))
                or not isinstance(value['policy_reference'], str) or not 1 <= len(value['policy_reference']) <= 2000
                or '\x00' in value['policy_reference']
                or profile not in (NAMED_PROGRAM_PROFILE, INVENTORY_PROFILE, REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE, FINANCIAL_PROFILE, INTIGRITI_PROFILE, BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE)
                or approval['approved_by'] != row['approved_by']
                or approval['binding_sha256'] != value['approval_binding_sha256']
                or _digest({'owner_id':row['owner_id'], 'approved_by':row['approved_by'],
                    'approval_id':row['approval_id'], 'configuration':value}) != row['binding_sha256']):
            raise AccessDenied('Discovery schedule binding unavailable')
        return dict(row), approval

    def approve(self, approver_id, owner_id, approval_id, *, interval_seconds, max_programs_per_cycle=None,
                policy_reference, request_key, intigriti_program_ids=None, bugcrowd_program_ids=None,
                yeswehack_program_ids=None, hackerone_program_id=None, _connection=None):
        require_current(self.engine)
        _key(request_key)
        yeswehack_selected = _yeswehack_programs(yeswehack_program_ids) if yeswehack_program_ids is not None else None
        bugcrowd_selected = _bugcrowd_programs(bugcrowd_program_ids) if bugcrowd_program_ids is not None else None
        selected = _policy_programs(intigriti_program_ids) if intigriti_program_ids is not None else None
        if (type(interval_seconds) is not int or not 3600 <= interval_seconds <= 30 * 86400
                or not isinstance(policy_reference, str) or not 1 <= len(policy_reference) <= 2000
                or '\x00' in policy_reference):
            raise ValueError('Bounded reviewed discovery schedule required')
        with approval_transaction(self.engine, _connection) as conn:
            approval = self.access._allowed(conn, owner_id, approval_id, lock=True)
            profile = approval['configuration']['profile']
            if approval['approved_by'] != approver_id or profile not in (NAMED_PROGRAM_PROFILE, INVENTORY_PROFILE, REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE, FINANCIAL_PROFILE, INTIGRITI_PROFILE, BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE):
                raise AccessDenied('Recurring reads require their original approving owner')
            if ((profile == NAMED_PROGRAM_PROFILE) != (hackerone_program_id is not None)
                    or profile == NAMED_PROGRAM_PROFILE and hackerone_program_id != approval['configuration']['program_review_proposal']['platform_id']):
                raise AccessDenied('Named HackerOne schedule requires its separately reviewed program')
            if (bugcrowd_selected is not None and profile != BUGCROWD_POLICY_PROFILE
                    or profile == BUGCROWD_POLICY_PROFILE and (bugcrowd_selected is None
                        or any(item not in approval['configuration']['program_ids'] for item in bugcrowd_selected))):
                raise AccessDenied('Policy schedule requires separately reviewed named Bugcrowd programs')
            if yeswehack_selected is not None and (profile != YESWEHACK_PROFILE
                    or approval['configuration']['policy_text_retention_approved'] is not True
                    or any(item not in approval['configuration']['program_ids'] for item in yeswehack_selected)):
                raise AccessDenied('Named YesWeHack policy schedule consent required')
            if selected is not None and profile != INTIGRITI_PROFILE:
                raise AccessDenied('Policy schedules require separate Intigriti consent')
            if ((profile == INVENTORY_PROFILE and (type(max_programs_per_cycle) is not int
                    or not 0 <= max_programs_per_cycle <= 20))
                    or (profile != INVENTORY_PROFILE and max_programs_per_cycle is not None)):
                raise ValueError('Schedule fields must match the separately reviewed read profile')
            value = {'version':8 if profile == YESWEHACK_PROFILE else 6 if profile == BUGCROWD_PROFILE else 4 if profile == INTIGRITI_PROFILE else 3 if profile == FINANCIAL_PROFILE else 11 if profile == YESWEHACK_APPS_REPORT_PROFILE else 2 if profile == REPORT_PROFILE else 1, 'approval_binding_sha256':approval['binding_sha256'],
                'interval_seconds':interval_seconds,
                'policy_reference':policy_reference}
            if profile == NAMED_PROGRAM_PROFILE:
                value.update(version=10, hackerone_program_id=hackerone_program_id,
                    program_review_sha256=approval['configuration']['program_review_sha256'])
            if profile == INVENTORY_PROFILE:
                value['max_programs_per_cycle'] = max_programs_per_cycle
            if bugcrowd_selected is not None:
                value.update(version=7, bugcrowd_program_ids=bugcrowd_selected)
            if yeswehack_selected is not None:
                value.update(version=9, yeswehack_program_ids=yeswehack_selected)
            if selected is not None:
                value.update(version=5, intigriti_program_ids=selected)
            binding = _digest({'owner_id':owner_id, 'approved_by':approver_id,
                'approval_id':approval_id, 'configuration':value})
            existing = conn.execute(select(schedules).where(schedules.c.owner_id == owner_id,
                schedules.c.request_key == request_key)).mappings().first()
            if existing:
                if existing['binding_sha256'] != binding:
                    raise AccessDenied('Schedule replay cannot change reviewed terms')
                self._allowed(conn, existing, lock=False)
                return existing['id']
            active = conn.execute(select(approvals.c.configuration, schedules.c.configuration).join(schedules,
                schedules.c.approval_id == approvals.c.id).where(schedules.c.owner_id == owner_id,
                    schedules.c.enabled.is_(True))).all()
            if any(item.get('profile') == profile and (profile != FINANCIAL_PROFILE
                    or item.get('financial_resource') == approval['configuration']['financial_resource'])
                    and (profile != INTIGRITI_PROFILE or (schedule_config.get('version') == 5) == (selected is not None))
                    for item, schedule_config in active):
                raise AccessDenied('Only one enabled schedule per tenant and read profile is permitted')
            identifier, now = str(uuid.uuid4()), _now_ms(conn) // 1000
            conn.execute(insert(schedules).values(id=identifier, owner_id=owner_id,
                approved_by=approver_id, approval_id=approval_id, request_key=request_key,
                configuration=value, binding_sha256=binding, enabled=True, next_run_at=now,
                created_at=now))
            audit(conn, approver_id, 'discovery_schedule_approved', identifier)
            return identifier

    def rebind_yeswehack_apps_schedule(self, approver_id, owner_id, schedule_id, *,
            expected_schedule_sha256, reviewed_approval_sha256):
        """Explicit renewal handoff, preserving timing and completed job history."""
        from .discovery_access import _sha
        require_current(self.engine)
        _sha(expected_schedule_sha256); _sha(reviewed_approval_sha256)
        with approval_transaction(self.engine, None) as conn:
            row = conn.execute(select(schedules).where(schedules.c.id == schedule_id,
                schedules.c.owner_id == owner_id)).mappings().first()
            if not row:
                raise AccessDenied('Owned Apps schedule required')
            self._serialize(conn, row)
            row = conn.execute(select(schedules).where(schedules.c.id == schedule_id)).mappings().one()
            approval = self.access._allowed(conn, owner_id, row['approval_id'], lock=True)
            value = dict(row['configuration'])
            if (row['approved_by'] != approver_id or approval['approved_by'] != approver_id
                    or approval['configuration']['profile'] != YESWEHACK_APPS_REPORT_PROFILE
                    or row['binding_sha256'] != expected_schedule_sha256
                    or approval['binding_sha256'] != reviewed_approval_sha256
                    or value.get('version') != 11
                    or value.get('approval_binding_sha256') == reviewed_approval_sha256
                    or _digest({'owner_id': owner_id, 'approved_by': approver_id,
                        'approval_id': row['approval_id'], 'configuration': value}) != row['binding_sha256']):
                raise AccessDenied('Exact stale schedule and renewed Apps approval review required')
            if conn.execute(select(jobs.c.id).where(jobs.c.schedule_id == schedule_id,
                    jobs.c.state == 'running')).first():
                raise AccessDenied('Running collection must finish before rebinding')
            others = conn.execute(select(approvals.c.configuration).join(schedules,
                schedules.c.approval_id == approvals.c.id).where(schedules.c.owner_id == owner_id,
                    schedules.c.id != schedule_id, schedules.c.enabled.is_(True))).scalars().all()
            if any(item.get('profile') == YESWEHACK_APPS_REPORT_PROFILE for item in others):
                raise AccessDenied('Another Apps schedule is already enabled')
            value['approval_binding_sha256'] = reviewed_approval_sha256
            binding = _digest({'owner_id': owner_id, 'approved_by': approver_id,
                'approval_id': row['approval_id'], 'configuration': value})
            candidate = dict(row, configuration=value, binding_sha256=binding, enabled=True)
            self._allowed(conn, candidate, lock=False)
            conn.execute(update(jobs).where(jobs.c.schedule_id == schedule_id,
                jobs.c.state == 'queued').values(state='blocked_requires_review',
                    finished_at=_now_ms(conn) // 1000))
            conn.execute(update(schedules).where(schedules.c.id == schedule_id).values(
                configuration=value, binding_sha256=binding, enabled=True))
            audit(conn, approver_id, 'yeswehack_apps_schedule_rebound', schedule_id)
            return {'schedule_id': schedule_id, 'binding_sha256': binding,
                    'next_run_at': row['next_run_at'], 'reader_configuration_update_required': True}

    def _halt(self, conn, schedule, identifier, state):
        conn.execute(update(schedules).where(schedules.c.id == schedule['id']).values(enabled=False))
        conn.execute(update(jobs).where(jobs.c.schedule_id == schedule['id'], jobs.c.state == 'queued')
            .values(state='blocked_requires_review', finished_at=_now_ms(conn) // 1000))
        if identifier is not None:
            conn.execute(update(jobs).where(jobs.c.id == identifier, jobs.c.state == 'running')
                .values(state=state, finished_at=_now_ms(conn) // 1000))
        # Stable one-action identity per stopped schedule, including repeated
        # expiry/restore cleanup; no raw errors, credentials or remote policy.
        configuration = conn.execute(select(approvals.c.configuration).where(
            approvals.c.id == schedule['approval_id'])).scalar_one()
        platform = configuration.get('platform') if isinstance(configuration, dict) else None
        program_reference = platform+'-discovery' if platform in ('hackerone', 'intigriti', 'bugcrowd', 'yeswehack') else 'discovery'
        action_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'chosenbbh:discovery-review:' + schedule['id']))
        conn.execute(conflict_insert(conn, records).values(id=action_id, owner_id=schedule['owner_id'],
            program_id=program_reference, kind='action', created_at=_now_ms(conn) // 1000,
            payload={'action_type':'discovery_review', 'status':'open', 'schedule_id':schedule['id'],
                'reason':'discovery_requires_review',
                'review_kind':'named_program' if isinstance(configuration, dict) and configuration.get('profile') == NAMED_PROGRAM_PROFILE else 'discovery',
                'automatic_replay_permitted':False,
                'testing_authorized':False, 'submission_authorized':False})
            .on_conflict_do_nothing(index_elements=[records.c.id]))
        audit(conn, schedule['owner_id'], 'discovery_schedule_held_for_review', schedule['id'])

    def reconcile(self, *, approval_ids=None):
        _bounded_approval_ids(approval_ids)
        with self.engine.begin() as conn:
            now = _now_ms(conn) // 1000
            expired = conn.execute(select(jobs).join(schedules, schedules.c.id == jobs.c.schedule_id).where(
                True if approval_ids is None else schedules.c.approval_id.in_(approval_ids), jobs.c.state == 'running',
                jobs.c.lease_until <= now).order_by(jobs.c.lease_until).limit(100)).mappings().all()
            for task in expired:
                schedule = conn.execute(select(schedules).where(schedules.c.id == task['schedule_id'])).mappings().one()
                self._serialize(conn, schedule)
                if conn.execute(select(jobs.c.id).where(jobs.c.id == task['id'], jobs.c.state == 'running',
                        jobs.c.lease_until <= _now_ms(conn) // 1000)).first():
                    self._halt(conn, schedule, task['id'], 'interrupted_requires_review')

    def _admit(self, body):
        # Retry admission only: a running statement retains its existing driver
        # timeout. No provider work or caller-owned transaction enters here.
        retry_until = time.monotonic() + 3
        for attempt in range(3):
            retry_error = None
            with self.engine.connect() as conn:
                with conn.begin() as transaction:
                    try:
                        result = body(conn)
                    except DBAPIError as error:
                        if (conn.dialect.name != 'postgresql' or conn.dialect.driver != 'psycopg'
                                or not isinstance(error.orig, conn.dialect.dbapi.errors.LockNotAvailable)
                                or error.orig.sqlstate != '55P03' or error.connection_invalidated
                                or conn.invalidated or conn.closed):
                            raise
                        transaction.rollback()
                        if conn.invalidated or conn.closed or conn.in_transaction():
                            raise
                        retry_error = error
            # Commit and connection exit must both succeed before returning a
            # count/token. Their ambiguous failures are outside the retry catch.
            if retry_error is None:
                return result
            if attempt == 2 or time.monotonic() + .05 >= retry_until:
                raise retry_error
            time.sleep(.05)
            if time.monotonic() >= retry_until:
                raise retry_error

    def tick(self, *, approval_ids=None):
        _bounded_approval_ids(approval_ids)
        approval_ids = None if approval_ids is None else tuple(approval_ids)
        self.reconcile(approval_ids=approval_ids)
        return self._admit(lambda conn: self._tick(conn, approval_ids))

    def _tick(self, conn, approval_ids):
        # Count and due selection restart only after the prior body rolled back.
        count = 0
        now = _now_ms(conn) // 1000
        due = conn.execute(select(schedules).where(schedules.c.enabled.is_(True),
            schedules.c.next_run_at <= now,
            True if approval_ids is None else schedules.c.approval_id.in_(approval_ids))
            .order_by(schedules.c.next_run_at, schedules.c.id).limit(100)).mappings().all()
        for candidate in due:
            self._serialize(conn, candidate)
            row = conn.execute(select(schedules).where(schedules.c.id == candidate['id'])).mappings().one()
            if not row['enabled'] or row['next_run_at'] > now:
                continue
            if not self._operating(conn, row['owner_id']):
                continue
            try:
                row, approval = self._allowed(conn, row, lock=False)
            except InventoryCleanupPending:
                if row['configuration'].get('version') != 1:
                    self._halt(conn, row, None, 'blocked_requires_review')
                continue
            except AccessDenied:
                self._halt(conn, row, None, 'blocked_requires_review')
                continue
            if conn.execute(select(jobs.c.id).where(jobs.c.owner_id == row['owner_id'],
                    jobs.c.state.in_(['queued', 'running']))).first():
                continue
            cycle = str(uuid.uuid4())
            if row['configuration']['version'] == 10:
                proposal = approval['configuration']['program_review_proposal']
                conn.execute(insert(jobs).values(id=str(uuid.uuid4()), schedule_id=row['id'],
                    owner_id=row['owner_id'], cycle_key=cycle, resource='named_program',
                    platform_id=proposal['platform_id'], catalog_id=proposal['catalog_id'], state='queued', created_at=now))
                conn.execute(update(schedules).where(schedules.c.id == row['id']).values(
                    next_run_at=now + row['configuration']['interval_seconds']))
                audit(conn, row['owner_id'], 'discovery_read_job_queued', cycle)
                count += 1
                continue
            if row['configuration']['version'] == 9:
                for slug in row['configuration']['yeswehack_program_ids']:
                    conn.execute(insert(jobs).values(id=str(uuid.uuid4()), schedule_id=row['id'],
                        owner_id=row['owner_id'], cycle_key=cycle, resource='yeswehack_policy',
                        platform_id=_yeswehack_key(slug), state='queued', created_at=now))
                conn.execute(update(schedules).where(schedules.c.id == row['id']).values(
                    next_run_at=now + row['configuration']['interval_seconds']))
                audit(conn, row['owner_id'], 'discovery_read_job_queued', cycle)
                count += len(row['configuration']['yeswehack_program_ids'])
                continue
            if row['configuration']['version'] in (5, 7):
                bugcrowd_policy = row['configuration']['version'] == 7
                selected_programs = row['configuration']['bugcrowd_program_ids' if bugcrowd_policy else 'intigriti_program_ids']
                for program_id in selected_programs:
                    conn.execute(insert(jobs).values(id=str(uuid.uuid4()), schedule_id=row['id'],
                        owner_id=row['owner_id'], cycle_key=cycle, resource='bugcrowd_policy' if bugcrowd_policy else 'intigriti_policy',
                        platform_id=_policy_key(program_id), state='queued', created_at=now))
                conn.execute(update(schedules).where(schedules.c.id == row['id']).values(
                    next_run_at=now + row['configuration']['interval_seconds']))
                audit(conn, row['owner_id'], 'discovery_read_job_queued', cycle)
                count += len(selected_programs)
                continue
            conn.execute(insert(jobs).values(id=str(uuid.uuid4()), schedule_id=row['id'], owner_id=row['owner_id'],
                cycle_key=cycle, resource=(approval['configuration']['financial_resource']
                    if approval['configuration']['profile'] == FINANCIAL_PROFILE
                    else 'yeswehack_catalog' if approval['configuration']['profile'] == YESWEHACK_PROFILE else 'bugcrowd_catalog' if approval['configuration']['profile'] == BUGCROWD_PROFILE else 'reports' if approval['configuration']['profile'] in (REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE) else 'intigriti_catalog' if approval['configuration']['profile'] == INTIGRITI_PROFILE else 'catalog'),
                platform_id='', state='queued', created_at=now))
            conn.execute(update(schedules).where(schedules.c.id == row['id'])
                .values(next_run_at=now + row['configuration']['interval_seconds']))
            audit(conn, row['owner_id'], 'discovery_read_job_queued', cycle)
            count += 1
        return count

    def _operating(self, conn, owner_id):
        return (conn.execute(select(system_controls.c.id).where(system_controls.c.id == 'global',
                system_controls.c.emergency_stopped.is_(False))).first()
            and conn.execute(select(operation_controls.c.owner_id).where(operation_controls.c.owner_id == owner_id,
                operation_controls.c.paused.is_(False))).first())

    def claim(self, configured):
        approval_ids = tuple(configured.bindings)
        self.reconcile(approval_ids=approval_ids)
        return self._admit(lambda conn: self._claim(conn, configured, approval_ids))

    def _claim(self, conn, configured, approval_ids):
        candidates = conn.execute(select(jobs).join(schedules, schedules.c.id == jobs.c.schedule_id).where(
            jobs.c.state == 'queued', schedules.c.enabled.is_(True),
            schedules.c.approval_id.in_(approval_ids))
            .order_by(jobs.c.created_at, jobs.c.id).limit(100)).mappings().all()
        for candidate in candidates:
            row = conn.execute(select(schedules).where(schedules.c.id == candidate['schedule_id'])).mappings().one()
            self._serialize(conn, row)
            if not self._operating(conn, row['owner_id']):
                continue
            try:
                row, approval = self._allowed(conn, row, lock=False)
                binding = configured.bindings[row['approval_id']]
                if binding.owner_id != row['owner_id'] or binding.binding_sha256 != approval['binding_sha256']:
                    raise AccessDenied('Configured schedule tenant differs')
                if approval['configuration']['profile'] == NAMED_PROGRAM_PROFILE:
                    proposal = approval['configuration']['program_review_proposal']
                    if (getattr(configured, 'named_program_activation_approved', False) is not True
                            or candidate['resource'] != 'named_program'
                            or candidate['platform_id'] != proposal['platform_id']
                            or candidate['catalog_id'] != proposal['catalog_id']
                            or candidate['snapshot_id'] is not None):
                        raise AccessDenied('Named HackerOne schedule activation or job binding unavailable')
                if (approval['configuration']['profile'] == YESWEHACK_APPS_REPORT_PROFILE
                        and getattr(configured, 'yeswehack_apps_activation_approved', False) is not True):
                    raise AccessDenied('Apps report schedule activation is not configured')
                if (approval['configuration']['profile'] == FINANCIAL_PROFILE
                        and getattr(configured, 'financial_activation_approved', False) is not True):
                    raise AccessDenied('Financial schedule activation is not configured')
                if (approval['configuration']['profile'] == YESWEHACK_PROFILE
                        and getattr(configured, 'yeswehack_activation_approved', False) is not True):
                    raise AccessDenied('YesWeHack schedule activation is not configured')
                if (approval['configuration']['profile'] == BUGCROWD_PROFILE
                        and getattr(configured, 'bugcrowd_activation_approved', False) is not True):
                    raise AccessDenied('Bugcrowd schedule activation is not configured')
                if (approval['configuration']['profile'] == INTIGRITI_PROFILE
                        and getattr(configured, 'intigriti_activation_approved', False) is not True):
                    raise AccessDenied('Intigriti schedule activation is not configured')
                if approval['configuration']['profile'] == BUGCROWD_POLICY_PROFILE:
                    if getattr(configured, 'bugcrowd_policy_activation_approved', False) is not True:
                        raise AccessDenied('Bugcrowd policy schedule is not activated')
                    allowed = getattr(configured, 'bugcrowd_policy_programs', {}).get(row['approval_id'], ())
                    if any(program not in allowed for program in row['configuration']['bugcrowd_program_ids']):
                        raise AccessDenied('Recurring Bugcrowd policy programs are not configured')
                if row['configuration']['version'] == 9:
                    allowed = getattr(configured, 'yeswehack_policy_programs', {}).get(row['approval_id'], ())
                    if (getattr(configured, 'yeswehack_policy_activation_approved', False) is not True
                            or any(slug not in allowed for slug in row['configuration']['yeswehack_program_ids'])):
                        raise AccessDenied('Recurring YesWeHack details are not configured')
                if row['configuration']['version'] == 5:
                    allowed = getattr(configured, 'intigriti_policy_programs', {}).get(row['approval_id'], ())
                    if any(program not in allowed for program in row['configuration']['intigriti_program_ids']):
                        raise AccessDenied('Recurring policy programs are not configured')
            except InventoryCleanupPending:
                if row['configuration'].get('version') != 1:
                    self._halt(conn, row, None, 'blocked_requires_review')
                continue
            except AccessDenied:
                self._halt(conn, row, None, 'blocked_requires_review')
                continue
            if conn.execute(select(jobs.c.id).where(jobs.c.owner_id == row['owner_id'], jobs.c.state == 'running')).first():
                continue
            token = secrets.token_hex(32)
            claimed = conn.execute(update(jobs).where(jobs.c.id == candidate['id'], jobs.c.state == 'queued')
                .values(state='running', token_digest=hashlib.sha256(token.encode()).hexdigest(),
                    lease_until=min(approval['expires_at'], _now_ms(conn) // 1000 + 900))).rowcount
            if claimed == 1:
                result = dict(candidate, approval_id=row['approval_id'], token=token)
                if row['configuration']['version'] == 9:
                    matching = [slug for slug in row['configuration']['yeswehack_program_ids'] if _yeswehack_key(slug) == candidate['platform_id']]
                    if len(matching) != 1:
                        self._halt(conn, row, candidate['id'], 'blocked_requires_review')
                        continue
                    result['yeswehack_program_id'] = matching[0]
                audit(conn, row['owner_id'], 'discovery_job_started_once', candidate['id'])
                return result
        return None

    def _job(self, conn, identifier, token, *, lock, _transport=False):
        task = conn.execute(select(jobs).where(jobs.c.id == identifier)).mappings().first()
        if not task or not isinstance(token, str) or not hmac.compare_digest(
                task['token_digest'] or '', hashlib.sha256(token.encode()).hexdigest()):
            raise AccessDenied('Discovery job claim unavailable')
        schedule = conn.execute(select(schedules).where(schedules.c.id == task['schedule_id'])).mappings().one()
        schedule, approval = self._allowed(conn, schedule, lock=lock,_transport=_transport)
        if lock:
            conn.execute(update(jobs).where(jobs.c.id == identifier).values(state=jobs.c.state))
            task = conn.execute(select(jobs).where(jobs.c.id == identifier)).mappings().one()
        if task['owner_id'] != schedule['owner_id'] or task['state'] != 'running' or task['lease_until'] <= _now_ms(conn) // 1000:
            raise AccessDenied('Discovery job is expired or terminal')
        if approval['configuration']['profile'] == NAMED_PROGRAM_PROFILE:
            proposal = approval['configuration']['program_review_proposal']
            if (task['resource'] != 'named_program' or task['platform_id'] != proposal['platform_id']
                    or task['catalog_id'] != proposal['catalog_id'] or task['snapshot_id'] is not None):
                raise AccessDenied('Named HackerOne job differs from approved evidence')
            return dict(task), schedule, approval
        if approval['configuration']['profile'] in (REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE, FINANCIAL_PROFILE, INTIGRITI_PROFILE, BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE):
            if schedule['configuration']['version'] == 9:
                if (task['resource'] != 'yeswehack_policy'
                        or task['platform_id'] not in [_yeswehack_key(slug) for slug in schedule['configuration']['yeswehack_program_ids']]
                        or task['catalog_id'] is not None or task['snapshot_id'] is not None):
                    raise AccessDenied('Invalid named YesWeHack policy job')
                return dict(task), schedule, approval
            bugcrowd_policy = schedule['configuration']['version'] == 7
            policy = schedule['configuration']['version'] in (5, 7)
            policy_programs = schedule['configuration'].get('bugcrowd_program_ids' if bugcrowd_policy else 'intigriti_program_ids', [])
            expected = ('bugcrowd_policy' if bugcrowd_policy else 'reports' if approval['configuration']['profile'] in (REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE)
                else 'yeswehack_catalog' if approval['configuration']['profile'] == YESWEHACK_PROFILE else 'bugcrowd_catalog' if approval['configuration']['profile'] == BUGCROWD_PROFILE else ('intigriti_policy' if policy else 'intigriti_catalog') if approval['configuration']['profile'] == INTIGRITI_PROFILE else approval['configuration']['financial_resource'])
            if (task['resource'] != expected or (task['platform_id'] not in [_policy_key(p) for p in policy_programs] if policy else task['platform_id'] != '')
                    or task['catalog_id'] is not None or task['snapshot_id'] is not None):
                raise AccessDenied('Invalid fixed known-report job resource')
            return dict(task), schedule, approval
        if task['resource'] == 'program':
            if conn.execute(select(heads.c.catalog_id).where(heads.c.owner_id == task['owner_id'])).scalar_one_or_none() != task['catalog_id']:
                raise AccessDenied('Scheduled program catalog changed')
        elif task['resource'] != 'catalog' or task['platform_id'] != '':
            raise AccessDenied('Invalid fixed discovery job resource')
        return dict(task), schedule, approval

    def check(self, identifier, token):
        with self.engine.connect() as conn:
            self._job(conn, identifier, token, lock=False)

    def _check_transport(self,identifier,token):
        with self.engine.connect() as conn:
            self._job(conn,identifier,token,lock=False,_transport=True)

    def complete(self, conn, identifier, token, inventory_id):
        task, schedule, approval = self._job(conn, identifier, token, lock=True)
        if approval['configuration']['profile'] in (REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE, FINANCIAL_PROFILE, INTIGRITI_PROFILE, BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE):
            run = conn.execute(select(runs).where(runs.c.id == inventory_id)).mappings().one()
            if (run['request_key'] != 'scheduled-discovery:' + identifier or run['state'] != 'completed'
                    or run['owner_id'] != task['owner_id'] or run['approval_id'] != schedule['approval_id']):
                raise AccessDenied('Scheduled report read lost its one-use run binding')
            if approval['configuration']['profile'] == FINANCIAL_PROFILE:
                from .database import financial_collections
                row = conn.execute(select(financial_collections).where(financial_collections.c.run_id == inventory_id,
                    financial_collections.c.owner_id == task['owner_id'],
                    financial_collections.c.approval_id == schedule['approval_id'],
                    financial_collections.c.redacted_at.is_(None),
                    financial_collections.c.expires_at > _now_ms(conn) // 1000)).mappings().first()
                if not row or row['payload']['resource'] != task['resource']:
                    raise AccessDenied('Scheduled financial collection is unavailable or mismatched')
            if approval['configuration']['profile'] == BUGCROWD_POLICY_PROFILE:
                from .database import bugcrowd_policies
                from .bugcrowd_policies import _verify_receipts as verify_policy
                row = conn.execute(select(bugcrowd_policies).where(bugcrowd_policies.c.run_id == inventory_id,
                    bugcrowd_policies.c.owner_id == task['owner_id'],
                    bugcrowd_policies.c.approval_id == schedule['approval_id'],
                    bugcrowd_policies.c.redacted_at.is_(None),
                    bugcrowd_policies.c.expires_at > _now_ms(conn) // 1000)).mappings().first()
                if (not row or _digest(row['payload']) != row['payload_sha256']
                        or _policy_key(row['payload']['program']['id']) != task['platform_id']):
                    raise AccessDenied('Scheduled Bugcrowd policy unavailable or mismatched')
                verify_policy(conn, task['owner_id'], inventory_id, row['payload'])
            if approval['configuration']['profile'] == BUGCROWD_PROFILE:
                from .database import bugcrowd_catalogs
                from .bugcrowd_catalogs import _verify_receipts as verify_bugcrowd
                row = conn.execute(select(bugcrowd_catalogs).where(bugcrowd_catalogs.c.run_id == inventory_id,
                    bugcrowd_catalogs.c.owner_id == task['owner_id'],
                    bugcrowd_catalogs.c.approval_id == schedule['approval_id'],
                    bugcrowd_catalogs.c.redacted_at.is_(None),
                    bugcrowd_catalogs.c.expires_at > _now_ms(conn) // 1000)).mappings().first()
                if not row or _digest(row['payload']) != row['payload_sha256']:
                    raise AccessDenied('Scheduled Bugcrowd catalog unavailable or changed')
                verify_bugcrowd(conn, task['owner_id'], inventory_id, row['payload'])
            if approval['configuration']['profile'] == YESWEHACK_PROFILE:
                from .database import yeswehack_catalogs
                from .yeswehack_catalogs import _verify_receipts as verify_yeswehack
                row = conn.execute(select(yeswehack_catalogs).where(yeswehack_catalogs.c.run_id == inventory_id,
                    yeswehack_catalogs.c.owner_id == task['owner_id'],
                    yeswehack_catalogs.c.approval_id == schedule['approval_id'],
                    yeswehack_catalogs.c.redacted_at.is_(None),
                    yeswehack_catalogs.c.expires_at > _now_ms(conn) // 1000)).mappings().first()
                if not row or _digest(row['payload']) != row['payload_sha256']:
                    raise AccessDenied('Scheduled YesWeHack catalog unavailable or changed')
                verify_yeswehack(conn, task['owner_id'], inventory_id, row['payload'])
                if (task['resource'] == 'yeswehack_policy' and (row['payload']['resource'] != 'program'
                        or _yeswehack_key(row['payload']['objects'][0]['slug']) != task['platform_id'])
                        or task['resource'] == 'yeswehack_catalog' and row['payload']['resource'] != 'programs'):
                    raise AccessDenied('Scheduled YesWeHack result differs from named job')
            if approval['configuration']['profile'] == INTIGRITI_PROFILE:
                from .database import intigriti_catalogs
                from .intigriti_catalogs import _verify_receipts
                if task['resource'] == 'intigriti_policy':
                    from .database import intigriti_policies as intigriti_catalogs
                    from .intigriti_policies import _verify_receipts
                row = conn.execute(select(intigriti_catalogs).where(
                    intigriti_catalogs.c.run_id == inventory_id,
                    intigriti_catalogs.c.owner_id == task['owner_id'],
                    intigriti_catalogs.c.approval_id == schedule['approval_id'],
                    intigriti_catalogs.c.redacted_at.is_(None),
                    intigriti_catalogs.c.expires_at > _now_ms(conn) // 1000)).mappings().first()
                if not row or _digest(row['payload']) != row['payload_sha256']:
                    raise AccessDenied('Scheduled Intigriti catalog unavailable or changed')
                _verify_receipts(conn, task['owner_id'], inventory_id, row['payload'])
                if task['resource'] == 'intigriti_policy' and _policy_key(row['payload']['program_id']) != task['platform_id']:
                    raise AccessDenied('Scheduled policy program differs')
            conn.execute(update(jobs).where(jobs.c.id == identifier)
                .values(state='completed', finished_at=_now_ms(conn) // 1000))
            audit(conn, task['owner_id'], 'discovery_job_completed', identifier)
            return
        table = catalogs if task['resource'] == 'catalog' else snapshots
        result = conn.execute(select(table).where(table.c.id == inventory_id,
            table.c.owner_id == task['owner_id'])).mappings().one()
        run = conn.execute(select(runs).where(runs.c.id == result['run_id'])).mappings().one()
        if (run['request_key'] != 'scheduled-discovery:' + identifier or run['state'] != 'completed'
                or run['owner_id'] != task['owner_id'] or run['approval_id'] != schedule['approval_id']):
            raise AccessDenied('Scheduled inventory lost its one-use run binding')
        now = _now_ms(conn) // 1000
        if task['resource'] == 'catalog':
            if conn.execute(select(heads.c.catalog_id).where(heads.c.owner_id == task['owner_id'])).scalar_one() != inventory_id:
                raise AccessDenied('Scheduled catalog pointer differs')
            maximum = schedule['configuration']['max_programs_per_cycle']
            # Rotate through the current metadata order without increasing the
            # separately approved programme count. Closed/unknown states remain
            # collectible last; this ranking never grants target permission.
            submission = programs.c.entry['submission_state'].as_string()
            bounty = programs.c.entry['offers_bounties'].as_boolean()
            band = case((submission == 'open', case((bounty.is_(True), 0),
                (bounty.is_(None), 1), else_=2)), else_=3)
            base = select(programs).where(programs.c.owner_id == task['owner_id'], programs.c.catalog_id == inventory_id)
            anchor = None
            if maximum and schedule['last_handle'] is not None:
                anchor = conn.execute(select(band.label('band'), programs.c.handle).where(
                    programs.c.owner_id == task['owner_id'], programs.c.catalog_id == inventory_id,
                    programs.c.handle == schedule['last_handle'])).mappings().first()
            after = None if anchor is None else or_(band > anchor['band'],
                and_(band == anchor['band'], programs.c.handle > anchor['handle']))
            selected = list(conn.execute((base if after is None else base.where(after))
                .order_by(band, programs.c.handle, programs.c.platform_id).limit(maximum)).mappings()) if maximum else []
            if len(selected) < maximum and anchor is not None:
                before = or_(band < anchor['band'], and_(band == anchor['band'], programs.c.handle <= anchor['handle']))
                selected += list(conn.execute(base.where(before).order_by(band, programs.c.handle, programs.c.platform_id)
                    .limit(maximum - len(selected))).mappings())
            for entry in selected:
                Opportunities(self.engine)._program(conn, task['owner_id'], entry['platform_id'])
                conn.execute(insert(jobs).values(id=str(uuid.uuid4()), schedule_id=schedule['id'], owner_id=task['owner_id'],
                    cycle_key=task['cycle_key'], resource='program', platform_id=entry['platform_id'], state='queued',
                    catalog_id=inventory_id, created_at=now))
            if selected:
                conn.execute(update(schedules).where(schedules.c.id == schedule['id']).values(last_handle=selected[-1]['handle']))
            values = {'catalog_id':inventory_id}
        else:
            if result['platform_id'] != task['platform_id'] or result['payload']['catalog_id'] != task['catalog_id']:
                raise AccessDenied('Scheduled program result binding differs')
            values = {'snapshot_id':inventory_id}
        conn.execute(update(jobs).where(jobs.c.id == identifier).values(state='completed', finished_at=now, **values))
        audit(conn, task['owner_id'], 'discovery_job_completed', identifier)

    def hold_for_retention(self, identifier, token):
        """End this attempt permanently; only later approved cycles may continue."""
        with self.engine.begin() as conn:
            task = conn.execute(select(jobs).where(jobs.c.id == identifier)).mappings().first()
            if task and task['state'] == 'held_after_retention' and task['token_digest'] is None:
                return False  # Independent cleanup already fenced this attempt.
            if (not task or task['state'] != 'running' or not isinstance(token,str)
                    or task['token_digest'] != hashlib.sha256(token.encode()).hexdigest()):
                raise AccessDenied('Discovery job claim unavailable')
            row = conn.execute(select(schedules).where(schedules.c.id == task['schedule_id'])).mappings().one()
            self._serialize(conn,row)
            try:
                self._allowed(conn,row,lock=False)
            except InventoryCleanupPending:
                if row['configuration'].get('version') == 1:
                    conn.execute(update(jobs).where(jobs.c.id == identifier,jobs.c.state == 'running')
                        .values(state='held_after_retention',token_digest=None,lease_until=None,
                            finished_at=_now_ms(conn)//1000))
                    audit(conn,task['owner_id'],'discovery_attempt_held_for_retention',identifier)
                    return True
            except AccessDenied:
                pass
            self._halt(conn,row,identifier,'failed_requires_review')
            return False

    def fail(self, identifier, token, *, failure_category=None):
        from .discovery_failure import CATEGORIES
        if failure_category is not None and (type(failure_category) is not str or failure_category not in CATEGORIES):
            raise ValueError('Fixed discovery job failure category required')
        with self.engine.begin() as conn:
            task = conn.execute(select(jobs).where(jobs.c.id == identifier)).mappings().first()
            if task and task['state'] == 'held_after_retention' and task['token_digest'] is None:
                return False  # Cleanup already closed this attempt; never retry it.
            if not task or not isinstance(token, str) or task['token_digest'] != hashlib.sha256(token.encode()).hexdigest():
                raise AccessDenied('Discovery job claim unavailable')
            row = conn.execute(select(schedules).where(schedules.c.id == task['schedule_id'])).mappings().one()
            self._serialize(conn, row)
            if conn.execute(select(jobs.c.id).where(jobs.c.id == identifier, jobs.c.state == 'running')).first():
                self._halt(conn, row, identifier, 'failed_requires_review')
                if failure_category is not None:
                    audit(conn,task['owner_id'],'discovery_job_failure_'+failure_category,identifier)

    def history(self, actor, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded discovery job history required')
        with self.engine.connect() as conn:
            if not conn.execute(select(users.c.id).where(users.c.id == actor['id'], users.c.active.is_(True),
                    users.c.role == actor['role'], users.c.role.in_(['owner', 'researcher']))).first():
                raise AccessDenied('Owned discovery scheduling unavailable')
            schedule_rows = [dict(row) for row in conn.execute(select(schedules).where(schedules.c.owner_id == actor['id'])
                .order_by(schedules.c.created_at.desc(), schedules.c.id).limit(limit)).mappings()]
            task_rows = [{key:value for key,value in row.items() if key != 'token_digest'} for row in
                conn.execute(select(jobs).where(jobs.c.owner_id == actor['id'])
                    .order_by(jobs.c.created_at.desc(), jobs.c.id).limit(limit)).mappings()]
        return {'schedules':schedule_rows, 'jobs':task_rows, 'limit_per_collection':limit,
            'automatic_replay_permitted':False, 'testing_authorized':False, 'submission_authorized':False}

    def review_named_program(self, actor, identifier):
        """Read-only renewal evidence; never renew a grant or reactivate a job."""
        from .discovery_access import _binding, _configuration
        from .inventory_retention import check as retention_check
        require_current(self.engine)
        with self.engine.connect() as conn:
            if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                    users.c.active.is_(True), users.c.role == actor['role'],
                    users.c.role.in_(['owner', 'researcher']))).first():
                raise AccessDenied('Owned named-program schedule review unavailable')
            schedule = conn.execute(select(schedules).where(schedules.c.id == identifier,
                schedules.c.owner_id == actor['id'])).mappings().first()
            if schedule is None:
                raise AccessDenied('Owned named-program schedule review unavailable')
            approval = conn.execute(select(approvals).where(approvals.c.id == schedule['approval_id'],
                approvals.c.owner_id == actor['id'])).mappings().one()
            configuration = approval['configuration']
            value = schedule['configuration']
            try:
                _configuration(configuration)
                if (configuration['profile'] != NAMED_PROGRAM_PROFILE
                        or _binding(approval['owner_id'], approval['approved_by'], configuration,
                            approval['expires_at']) != approval['binding_sha256']
                        or not isinstance(value, dict)
                        or set(value) != {'version', 'approval_binding_sha256', 'interval_seconds',
                            'policy_reference', 'hackerone_program_id', 'program_review_sha256'}
                        or type(value['version']) is not int or value['version'] != 10
                        or schedule['approved_by'] != approval['approved_by']
                        or value['approval_binding_sha256'] != approval['binding_sha256']
                        or value['hackerone_program_id'] != configuration['program_review_proposal']['platform_id']
                        or value['program_review_sha256'] != configuration['program_review_sha256']
                        or _digest({'owner_id':schedule['owner_id'], 'approved_by':schedule['approved_by'],
                            'approval_id':schedule['approval_id'], 'configuration':value}) != schedule['binding_sha256']):
                    raise ValueError()
            except (ValueError, TypeError, KeyError):
                raise AccessDenied('Stored named-program review binding unavailable') from None
            previous = configuration['program_review_proposal']
            result = {'schedule_id':identifier, 'schedule_enabled':schedule['enabled'],
                'approval_active':approval['active'], 'approval_expires_at':approval['expires_at'],
                'program_id':previous['platform_id'], 'program_handle':previous['program_handle'],
                'previous_proposal_sha256':configuration['program_review_sha256'],
                'separate_approval_required':True, 'schedule_approval_required':True,
                'collection_authorized':False, 'automatic_replay_permitted':False,
                'testing_authorized':False, 'submission_authorized':False, 'model_sharing_authorized':False,
                'proposal':None, 'proposal_sha256':None, 'retention_deadline_ms':None}
            try:
                retention = retention_check(conn, actor['id'], required=True, collection=True)
            except AccessDenied:
                return dict(result, status='retention_review_required')
            result['retention_deadline_ms'] = retention['expires_at_ms']
            if retention['configuration']['retention_seconds'] > previous['retention_seconds']:
                return dict(result, status='retention_review_required')
            try:
                prepared = Opportunities(self.engine)._prepare_program_review(conn, actor,
                    previous['platform_id'], max_requests=previous['max_requests'],
                    retention_seconds=previous['retention_seconds'])
            except (AccessDenied, ValueError):
                return dict(result, status='catalog_review_required')
            return dict(result, status='proposal_ready', proposal=prepared['proposal'],
                proposal_sha256=prepared['proposal_sha256'], catalog_freshness=prepared['catalog_freshness'])

    def disable(self, actor, identifier):
        with self.engine.begin() as conn:
            row = conn.execute(select(schedules).where(schedules.c.id == identifier,
                schedules.c.owner_id == actor['id'])).mappings().first()
            if not row:
                raise AccessDenied('Owned discovery schedule unavailable')
            self._serialize(conn, row)
            if not conn.execute(select(users.c.id).where(users.c.id == actor['id'], users.c.active.is_(True),
                    users.c.role == actor['role'], users.c.role.in_(['owner', 'researcher']))).first():
                raise AccessDenied('Owned discovery schedule unavailable')
            conn.execute(update(schedules).where(schedules.c.id == identifier).values(enabled=False))
            conn.execute(update(jobs).where(jobs.c.schedule_id == identifier, jobs.c.state == 'queued')
                .values(state='cancelled', finished_at=_now_ms(conn) // 1000))
            audit(conn, actor['id'], 'discovery_schedule_disabled', identifier)


def run_once(engine, configured):
    configured.reconcile_bindings()
    queue = DiscoveryQueue(engine)
    task = queue.claim(configured)
    if task is None:
        return False
    try:
        configured.refresh(task['approval_id'], 'scheduled-discovery:' + task['id'],
            platform_id=None if task['resource'] in ('catalog', 'reports', 'earnings', 'payouts', 'intigriti_catalog', 'intigriti_policy', 'bugcrowd_catalog', 'bugcrowd_policy', 'yeswehack_catalog', 'yeswehack_policy') else task['platform_id'],
            **({'intigriti_program_id':_policy_id(task['platform_id'])} if task['resource'] == 'intigriti_policy' else
                {'bugcrowd_program_id':_policy_id(task['platform_id'])} if task['resource'] == 'bugcrowd_policy' else
                {'yeswehack_program_id':task['yeswehack_program_id']} if task['resource'] == 'yeswehack_policy' else {}),
            checkpoint=lambda: queue._check_transport(task['id'], task['token']),
            publish_hook=lambda conn, result: queue.complete(conn, task['id'], task['token'], result))
    except InventoryCleanupPending:
        queue.hold_for_retention(task['id'],task['token'])
    except Exception as error:
        from .discovery_failure import classify
        queue.fail(task['id'], task['token'],failure_category=classify(error))
    return True


def hold_after_restore(conn):
    rows = conn.execute(select(schedules).where(schedules.c.enabled.is_(True))).mappings().all()
    conn.execute(update(jobs).where(jobs.c.state.in_(['queued', 'running']))
        .values(state='held_after_restore', finished_at=_now_ms(conn) // 1000))
    queue = DiscoveryQueue(None)
    for row in rows:
        queue._halt(conn, row, None, 'held_after_restore')
