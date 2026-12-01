"""Owner-approved one-shot policy collection; no credential or network access."""
from datetime import datetime, timezone

from sqlalchemy import select, func

from .accounts import AccessDenied
from .database import (users, discovery_schedules, discovery_jobs, discovery_approvals,
    discovery_requests, discovery_runs, opportunity_snapshots)
from .discovery_access import DiscoveryAccess, NAMED_PROGRAM_PROFILE, _digest, _key, _sha, _now_ms, _binding, _configuration
from .discovery_queue import DiscoveryQueue
from .opportunities import Opportunities


def collection_status(engine, actor, schedule_id):
    """Private one-shot execution metadata only; no policy reads or dispatch."""
    DiscoveryQueue(engine).review_named_program(actor, schedule_id)
    with engine.connect() as conn:
        # Multiple metadata reads must observe one publication state. Otherwise
        # a running job read before commit can be paired with its completed run.
        if conn.dialect.name == 'postgresql':
            conn = conn.execution_options(isolation_level='REPEATABLE READ')
        elif conn.dialect.name == 'sqlite':
            conn.exec_driver_sql('BEGIN')
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.active.is_(True), users.c.role == actor['role'],
                users.c.role.in_(['owner', 'researcher']))).first():
            raise AccessDenied('Owned collection status unavailable')
        schedule = conn.execute(select(discovery_schedules).where(
            discovery_schedules.c.id == schedule_id,
            discovery_schedules.c.owner_id == actor['id'])).mappings().one()
        grant = conn.execute(select(discovery_approvals).where(
            discovery_approvals.c.id == schedule['approval_id'],
            discovery_approvals.c.owner_id == actor['id'])).mappings().one()
        if grant['configuration'].get('max_runs_per_approval') != 1:
            raise AccessDenied('Bounded one-shot collection required')
        jobs = conn.execute(select(discovery_jobs).where(
            discovery_jobs.c.schedule_id == schedule_id,
            discovery_jobs.c.owner_id == actor['id']).limit(2)).mappings().all()
        runs = conn.execute(select(discovery_runs).where(
            discovery_runs.c.approval_id == grant['id'],
            discovery_runs.c.owner_id == actor['id']).limit(2)).mappings().all()
        state = 'waiting'
        snapshot_id = None
        if len(jobs) > 1 or len(runs) > 1:
            state = 'review_required'
        elif jobs and jobs[0]['state'] == 'completed':
            task = jobs[0]
            if (runs and runs[0]['state'] == 'completed'
                    and runs[0]['request_key'] == 'scheduled-discovery:' + task['id']):
                snapshot_id = conn.execute(select(opportunity_snapshots.c.id).where(
                    opportunity_snapshots.c.id == task['snapshot_id'],
                    opportunity_snapshots.c.run_id == runs[0]['id'],
                    opportunity_snapshots.c.owner_id == actor['id'])).scalar_one_or_none()
            state = 'collected' if snapshot_id else 'review_required'
        elif jobs and jobs[0]['state'] not in ('queued', 'running'):
            state = 'review_required'
        elif runs and runs[0]['state'] != 'running':
            state = 'review_required'
        elif not grant['active'] or not schedule['enabled']:
            state = 'stopped'
        elif grant['expires_at'] <= _now_ms(conn) // 1000:
            state = 'expired'
        elif jobs:
            state = 'collecting' if jobs[0]['state'] == 'running' else 'queued'
    return {'schedule_id':schedule_id, 'approval_id':grant['id'], 'state':state,
        'snapshot_id':snapshot_id, 'approval_expires_at':grant['expires_at'],
        'automatic_replay_permitted':False, 'testing_authorized':False,
        'submission_authorized':False, 'model_sharing_authorized':False}


def approve(engine, actor, schedule_id, *, proposal_sha256, expires_at, request_key,
            policy_text_retention_approved, audit_metadata_retention_approved,
            schedule_approved):
    """Register both consents atomically; protected worker activation is separate."""
    _key(request_key)
    _sha(proposal_sha256)
    if (actor['role'] != 'owner' or type(expires_at) is not int
            or policy_text_retention_approved is not True
            or audit_metadata_retention_approved is not True or schedule_approved is not True):
        raise AccessDenied('Explicit approving owner and both retention/schedule consents required')
    queue = DiscoveryQueue(engine)
    review = queue.review_named_program(actor, schedule_id)
    if review['status'] != 'proposal_ready' or review['proposal_sha256'] != proposal_sha256:
        raise AccessDenied('Current exact program proposal required')
    proposal = review['proposal']
    if not 3 <= proposal['max_requests'] <= 10:
        raise AccessDenied('In-app program review is bounded to ten requests')
    key = 'app-program-review-' + _digest({'schedule_id': schedule_id, 'request_key': request_key})
    with engine.begin() as conn:
        source = conn.execute(select(discovery_schedules).where(
            discovery_schedules.c.id == schedule_id,
            discovery_schedules.c.owner_id == actor['id'])).mappings().first()
        if source is None:
            raise AccessDenied('Original owned schedule unavailable')
        queue._serialize(conn, source)
        source = conn.execute(select(discovery_schedules).where(
            discovery_schedules.c.id == schedule_id)).mappings().first()
        if source is None:
            raise AccessDenied('Original owned schedule unavailable')
        original = conn.execute(select(discovery_approvals).where(
            discovery_approvals.c.id == source['approval_id'])).mappings().first()
        if original is None:
            raise AccessDenied('Original owned approval unavailable')
        _configuration(original['configuration'])
        value = source['configuration']
        if (source['owner_id'] != actor['id'] or source['approved_by'] != actor['id']
                or original['owner_id'] != actor['id'] or original['approved_by'] != actor['id']
                or original['configuration']['profile'] != NAMED_PROGRAM_PROFILE
                or original['configuration']['program_review_sha256'] != review['previous_proposal_sha256']
                or not isinstance(value, dict)
                or set(value) != {'version', 'approval_binding_sha256', 'interval_seconds',
                    'policy_reference', 'hackerone_program_id', 'program_review_sha256'}
                or type(value['version']) is not int or value['version'] != 10
                or value['approval_binding_sha256'] != original['binding_sha256']
                or value['program_review_sha256'] != review['previous_proposal_sha256']
                or value['hackerone_program_id'] != proposal['platform_id']
                or _binding(original['owner_id'], original['approved_by'], original['configuration'],
                    original['expires_at']) != original['binding_sha256']
                or _digest({'owner_id':source['owner_id'], 'approved_by':source['approved_by'],
                    'approval_id':source['approval_id'], 'configuration':source['configuration']}) != source['binding_sha256']):
            raise AccessDenied('Original owned schedule binding changed')
        if (source['enabled'] or conn.execute(select(discovery_jobs.c.id).where(
                discovery_jobs.c.schedule_id == schedule_id,
                discovery_jobs.c.state.in_(['queued', 'running']))).first()
                or not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                    users.c.active.is_(True), users.c.role == 'owner')).first()):
            raise AccessDenied('Stopped owned schedule without outstanding jobs required')
        now = _now_ms(conn) // 1000
        if not now < expires_at <= min(now + 600, review['retention_deadline_ms'] // 1000):
            raise AccessDenied('Approval must expire within ten minutes and existing retention')
        Opportunities(engine)._validate_program_review_proposal(conn, actor, proposal, proposal_sha256)
        previous = conn.execute(select(discovery_approvals.c.configuration).where(
            discovery_approvals.c.owner_id == actor['id'],
            discovery_approvals.c.request_key == key)).scalar_one_or_none()
        # Count outstanding reservations too; no refund for failed/uncertain reads.
        used = conn.execute(select(func.count()).select_from(discovery_requests).where(
            discovery_requests.c.owner_id == actor['id'],
            discovery_requests.c.reserved_at_ms >= (now // 86400) * 86400000)).scalar_one()
        daily = previous['daily_request_limit'] if previous is not None else used + proposal['max_requests']
        grant = DiscoveryAccess(engine).approve(actor['id'], actor['id'],
            account_reference=proposal['account_reference'], credential_sha256=proposal['credential_sha256'],
            credential_identifier_sha256=proposal['credential_identifier_sha256'],
            policy_reference='Owner approved bounded program review via private app',
            expires_at=datetime.fromtimestamp(expires_at, timezone.utc), daily_request_limit=daily,
            max_requests_per_run=proposal['max_requests'], request_key=key, profile=NAMED_PROGRAM_PROFILE,
            program_review_proposal=proposal, program_review_sha256=proposal_sha256,
            policy_text_retention_approved=True, audit_metadata_retention_approved=True,
            max_runs_per_approval=1, _connection=conn)
        new_schedule = queue.approve(actor['id'], actor['id'], grant, interval_seconds=3600,
            hackerone_program_id=proposal['platform_id'], policy_reference='Owner approved one bounded collection',
            request_key=key, _connection=conn)
    return {'approval_id': grant, 'schedule_id': new_schedule, 'expires_at': expires_at,
        'max_requests': proposal['max_requests'], 'max_runs': 1, 'status': 'registered',
        'protected_worker_binding_required': True, 'collection_started': False,
        'testing_authorized': False, 'submission_authorized': False, 'model_sharing_authorized': False}
