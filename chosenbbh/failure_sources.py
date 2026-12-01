"""Owned recurring terminal-job evidence for engineering, never root-cause truth."""
import hashlib
import json
import time
import uuid
from sqlalchemy import select
from .accounts import AccessDenied, audit
from .database import users, records, research_jobs, repository_authorizations, validation_jobs, validation_authorizations, system_controls, operation_controls
from .persistence import conflict_insert
from .retrospectives import FAILURE_CATEGORIES

VERSION = 'operational-failure-retrospective-v1'
QUEUES = {'repository_research': (research_jobs, repository_authorizations),
    'controlled_validation': (validation_jobs, validation_authorizations)}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


def _active(conn, actor):
    stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
        system_controls.c.id == 'global').with_for_update()).scalar_one_or_none()
    if stopped is not False:
        raise AccessDenied('Failure review held by operation controls')
    if actor.get('role') != 'owner' or not conn.execute(select(users.c.id).where(
            users.c.id == actor['id'], users.c.role == 'owner', users.c.active.is_(True))
            .with_for_update()).first():
        raise AccessDenied('Owned failure evidence unavailable')
    paused = conn.execute(select(operation_controls.c.paused).where(
        operation_controls.c.owner_id == actor['id']).with_for_update()).scalar_one_or_none()
    if paused is not False:
        raise AccessDenied('Failure review held by operation controls')


def _payload(conn, owner, program, queue, category, identifiers=None):
    if (type(program) is not str or not 1 <= len(program) <= 200 or not program.strip()
            or type(queue) is not str or queue not in QUEUES
            or type(category) is not str or category not in FAILURE_CATEGORIES):
        raise ValueError('Known bounded failure cohort required')
    jobs, approvals = QUEUES[queue]
    query = select(jobs.c.id, jobs.c.authorization_id, jobs.c.attempts, jobs.c.created_at,
        jobs.c.lease_token, jobs.c.lease_until, jobs.c.result_record_id).join(
        approvals, jobs.c.authorization_id == approvals.c.id).where(
        jobs.c.owner_id == owner, approvals.c.owner_id == owner,
        approvals.c.program_id == program, jobs.c.state == 'failed', jobs.c.error_code == category)
    if identifiers is not None:
        if (type(identifiers) is not list or not 2 <= len(identifiers) <= 50
                or any(type(v) is not str for v in identifiers)
                or identifiers != sorted(set(identifiers))):
            raise ValueError('Exact bounded failure source identities required')
        query = query.where(jobs.c.id.in_(identifiers))
    rows = list(conn.execute(query.order_by(jobs.c.created_at.desc(), jobs.c.id).limit(51)).mappings())
    if not 2 <= len(rows) <= 50 or identifiers is not None and {r['id'] for r in rows} != set(identifiers):
        raise AccessDenied('Recurring failure cohort incomplete or oversized')
    projected = []
    for row in rows:
        if (type(row['attempts']) is not int or not 0 <= row['attempts'] <= 3
                or type(row['created_at']) is not int or not 0 <= row['created_at'] <= int(time.time())
                or row['lease_token'] is not None or row['lease_until'] is not None
                or row['result_record_id'] is not None):
            raise ValueError('Terminal failure evidence differs')
        try:
            if str(uuid.UUID(row['id'])) != row['id']:
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ValueError('Canonical job identity required') from None
        projected.append({'job_id': row['id'], 'authorization_id': row['authorization_id'],
            'attempts': row['attempts'], 'created_at': row['created_at'], 'state': 'failed'})
    return {'type': 'operational_failure_retrospective', 'version': VERSION,
        'owner_id': owner, 'program_id': program, 'queue': queue, 'failure_category': category,
        'jobs': sorted(projected, key=lambda r: r['job_id']), 'distinct_failed_jobs': len(projected),
        'basis': 'stored_terminal_job_codes_not_verified_root_causes',
        'missing_evidence': ['verified_root_cause', 'independent_regression_reproduction',
            'measured_candidate_benefit'],
        'root_cause_verified': False, 'training_truth': False,
        'automatic_execution_authorized': False, 'production_change_authorized': False}


def verify_source(conn, actor, source, *, program_id=None, expected_sha256=None):
    """Re-read the pinned original jobs; newer failures do not rewrite this source."""
    payload = source['payload']
    try:
        identifiers = [r['job_id'] for r in payload['jobs']]
        expected = _payload(conn, actor['id'], source['program_id'], payload['queue'],
            payload['failure_category'], identifiers)
        identifier = str(uuid.uuid5(uuid.NAMESPACE_URL, VERSION + ':' + _digest(expected)))
        if (source['id'] != identifier or source['owner_id'] != actor['id']
                or source['kind'] != 'evolution' or payload != expected
                or program_id is not None and source['program_id'] != program_id
                or expected_sha256 is not None and _digest(payload) != expected_sha256):
            raise ValueError()
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError('Operational failure source integrity differs') from None
    return source


class FailureSources:
    def __init__(self, engine):
        self.engine = engine

    def detect(self, actor, program_id):
        """Bounded automatic recurrence detection; no provider dispatch."""
        if type(program_id) is not str or not 1 <= len(program_id) <= 200 or not program_id.strip():
            raise ValueError('Bounded program required')
        cohorts, coverage = [], {}
        with self.engine.begin() as conn:
            _active(conn, actor)
            for queue, (jobs, approvals) in QUEUES.items():
                rows = list(conn.execute(select(jobs.c.error_code).join(approvals,
                    jobs.c.authorization_id == approvals.c.id).where(
                    jobs.c.owner_id == actor['id'], approvals.c.owner_id == actor['id'],
                    approvals.c.program_id == program_id, jobs.c.state == 'failed',
                    jobs.c.error_code.in_(sorted(FAILURE_CATEGORIES)))
                    .order_by(jobs.c.created_at.desc(), jobs.c.id).limit(101)).scalars())
                coverage[queue] = len(rows) > 100
                counts = {code: rows[:100].count(code) for code in set(rows[:100])}
                cohorts.extend((queue, code) for code in sorted(counts) if counts[code] >= 2)
        identifiers, held = [], []
        for queue, category in cohorts:
            try:
                identifiers.append(self.prepare(actor, program_id, queue, category)['id'])
            except (AccessDenied, ValueError):
                # Changed, invalid or oversized cohorts remain unavailable; never
                # use a partial source or expose exception/provider text.
                held.append({'queue': queue, 'failure_category': category})
        return {'version': VERSION, 'source_ids': identifiers,
            'history_truncated': coverage, 'held_cohorts': held,
            'root_cause_verified': False, 'automatic_execution_authorized': False,
            'production_change_authorized': False}

    def prepare(self, actor, program_id, queue, category):
        """Persist bounded metadata only; no model call, execution or permission."""
        from .migrations import require_current
        require_current(self.engine)
        with self.engine.begin() as conn:
            _active(conn, actor)
            payload = _payload(conn, actor['id'], program_id, queue, category)
            identifier = str(uuid.uuid5(uuid.NAMESPACE_URL, VERSION + ':' + _digest(payload)))
            created = conn.execute(conflict_insert(conn, records).values(id=identifier,
                owner_id=actor['id'], program_id=program_id, kind='evolution', payload=payload,
                created_at=int(time.time())).on_conflict_do_nothing(index_elements=[records.c.id])
                .returning(records.c.id)).scalar_one_or_none()
            row = conn.execute(select(records).where(records.c.id == identifier)).mappings().one()
            verify_source(conn, actor, row)
            if created:
                audit(conn, actor['id'], 'operational_failure_source_prepared', identifier)
            return dict(row)
