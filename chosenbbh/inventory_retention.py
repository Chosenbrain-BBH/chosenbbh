"""Owner-approved inventory expiry and bounded redaction, never silent deletion.

An inventory cohort loses read access no later than its oldest durable evidence plus its
approved lifetime. Reads stop immediately; stored JSON redaction is batched.
Independent research evidence, operator labels and backups need separate policy.
"""
import uuid
from sqlalchemy import select, update, insert, delete, func
from .accounts import AccessDenied, audit
from .database import (users, system_controls, operation_controls,
    inventory_retention_policies as policies, inventory_retention_state as states,
    inventory_retention_events as events, discovery_pages, opportunity_catalogs,
    opportunity_snapshots, opportunity_programs, opportunity_catalog_heads,
    opportunity_reviews, validation_scope_bindings, validation_authorizations,
    discovery_runs, discovery_jobs, discovery_approvals, discovery_schedules)
from .discovery_access import _digest, _key, _now_ms, INVENTORY_PROFILE, NAMED_PROGRAM_PROFILE
from .migrations import require_current
from .persistence import conflict_insert, approval_transaction

REDACTED = 'inventory-retention-redacted-v1'
TABLES = (discovery_pages, opportunity_catalogs, opportunity_snapshots,
    opportunity_reviews, validation_scope_bindings)
BATCH_SIZE = 100


def _lock(conn, owner_id):
    conn.execute(update(system_controls).where(system_controls.c.id == 'global')
        .values(emergency_stopped=system_controls.c.emergency_stopped))
    conn.execute(update(operation_controls).where(operation_controls.c.owner_id == owner_id)
        .values(paused=operation_controls.c.paused))


class InventoryCleanupPending(AccessDenied):
    """Read/collection denied while a valid cohort awaits redaction."""


def check(conn, owner_id, *, required=False, collection=False):
    state = conn.execute(select(states).where(states.c.owner_id == owner_id)).mappings().first()
    if state is None:
        if required:
            raise AccessDenied('Owner-reviewed inventory retention policy required')
        return None  # Historical offline fixtures/data have no silently assigned policy.
    policy = conn.execute(select(policies).where(policies.c.id == state['policy_id'],
        policies.c.owner_id == owner_id)).mappings().one()
    if (not policy['active'] or _digest(policy['configuration']) != policy['binding_sha256']
            or policy['configuration'].get('owner_id') != owner_id
            or policy['configuration'].get('approved_by') != policy['approved_by']
            or policy['configuration'].get('version') != 'inventory-retention-policy-v1'):
        raise AccessDenied('Inventory retention permission expired, held or unavailable')
    if collection:
        if not conn.execute(select(users.c.id).where(users.c.id == policy['approved_by'],
                users.c.active.is_(True), users.c.role == 'owner')).first():
            raise AccessDenied('Inventory retention approver unavailable')
    if state['redacting'] or (state['expires_at_ms'] is not None and state['expires_at_ms'] <= _now_ms(conn)):
        raise InventoryCleanupPending('Inventory retention cleanup pending; collection denied')
    return dict(state, configuration=policy['configuration'])


def capture(conn, owner_id):
    state = check(conn, owner_id, required=True, collection=True)
    if state is not None and state['expires_at_ms'] is None:
        conn.execute(update(states).where(states.c.owner_id == owner_id).values(
            expires_at_ms=_now_ms(conn) + state['configuration']['retention_seconds'] * 1000))


class InventoryRetention:
    def __init__(self, engine):
        self.engine = engine

    def approve(self, approver_id, owner_id, *, retention_seconds, policy_reference,
            historical_inventory_redaction_approved, request_key, _connection=None):
        require_current(self.engine); _key(request_key)
        if (type(retention_seconds) is not int or not 3600 <= retention_seconds <= 30 * 86400
                or historical_inventory_redaction_approved is not True
                or not isinstance(policy_reference, str) or not 1 <= len(policy_reference.strip()) <= 2000
                or '\x00' in policy_reference):
            raise ValueError('Explicit bounded inventory and historical redaction approval required')
        configuration = {'version':'inventory-retention-policy-v1', 'retention_seconds':retention_seconds,
            'policy_reference':policy_reference.strip(), 'historical_inventory_redaction_approved':True,
            'owner_id':owner_id, 'approved_by':approver_id}
        digest = _digest(configuration); identifier = str(uuid.uuid4())
        with approval_transaction(self.engine, _connection) as conn:
            _lock(conn, owner_id)
            for account, roles in sorted({owner_id:('owner','researcher'), approver_id:('owner',)}.items()):
                if conn.execute(update(users).where(users.c.id == account, users.c.active.is_(True),
                        users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                    raise AccessDenied('Active approving owner and research account required')
            prior = conn.execute(select(policies).where(policies.c.owner_id == owner_id,
                policies.c.request_key == request_key)).mappings().first()
            if prior:
                if prior['binding_sha256'] != digest or _digest(prior['configuration']) != digest:
                    raise AccessDenied('Retention policy replay differs')
                return prior['id']  # Never changes the current head or reactivates a held policy.
            state = conn.execute(select(states).where(states.c.owner_id == owner_id)).mappings().first()
            anchors = [conn.execute(select(func.min(table.c.created_at_ms)).where(
                table.c.owner_id == owner_id, table.c.payload['version'].as_string().is_distinct_from(REDACTED)))
                .scalar_one() for table in TABLES if 'created_at_ms' in table.c]
            anchors = [value for value in anchors if value is not None]
            oldest = min(anchors) if anchors else None
            deadline = None if oldest is None else oldest + retention_seconds * 1000
            if deadline is None and conn.execute(select(validation_scope_bindings.c.authorization_id).where(
                    validation_scope_bindings.c.owner_id == owner_id,
                    validation_scope_bindings.c.payload['version'].as_string().is_distinct_from(REDACTED)).limit(1)).first():
                deadline = _now_ms(conn)  # Unknown-age orphan copies are not granted a new lifetime.
            if state and state['expires_at_ms'] is not None:
                deadline = state['expires_at_ms'] if deadline is None else min(deadline,state['expires_at_ms'])
            conn.execute(insert(policies).values(id=identifier, owner_id=owner_id, approved_by=approver_id,
                request_key=request_key, configuration=configuration, binding_sha256=digest,
                active=True, created_at_ms=_now_ms(conn)))
            conn.execute(conflict_insert(conn, states).values(owner_id=owner_id, policy_id=identifier,
                expires_at_ms=deadline, redacting=False, redaction_counts={}).on_conflict_do_update(
                    index_elements=[states.c.owner_id], set_={'policy_id':identifier, 'expires_at_ms':deadline}))
            audit(conn, approver_id, 'inventory_retention_approved', identifier)
        return identifier

    def revoke(self, approver_id, identifier):
        with self.engine.begin() as conn:
            row=conn.execute(select(policies).where(policies.c.id == identifier)).mappings().first()
            if row is None:
                raise AccessDenied('Retention policy unavailable')
            _lock(conn,row['owner_id'])
            owner = conn.execute(update(users).where(users.c.id == approver_id,
                users.c.active.is_(True), users.c.role == 'owner').values(active=True))
            if owner.rowcount != 1 or conn.execute(update(policies).where(policies.c.id == identifier,
                    policies.c.approved_by == approver_id).values(active=False)).rowcount != 1:
                raise AccessDenied('Retention revocation requires its active original owner')
            audit(conn, approver_id, 'inventory_retention_revoked', identifier)

    def sweep(self, owner_id):
        require_current(self.engine)
        with self.engine.begin() as conn:
            _lock(conn, owner_id)
            state = conn.execute(select(states).where(states.c.owner_id == owner_id)).mappings().first()
            now = _now_ms(conn)
            if not state or state['expires_at_ms'] is None or state['expires_at_ms'] > now:
                return {'redacted':0, 'completed':False}
            counts = dict(state['redaction_counts']); budget = BATCH_SIZE
            if not state['redacting']:
                conn.execute(delete(opportunity_catalog_heads).where(opportunity_catalog_heads.c.owner_id == owner_id))
                conn.execute(delete(opportunity_programs).where(opportunity_programs.c.owner_id == owner_id))
                conn.execute(update(opportunity_reviews).where(opportunity_reviews.c.owner_id == owner_id).values(active=False))
                conn.execute(update(validation_authorizations).where(validation_authorizations.c.owner_id == owner_id,
                    validation_authorizations.c.id.in_(select(validation_scope_bindings.c.authorization_id)))
                    .values(active=False))
                inventory_approvals = select(discovery_approvals.c.id).where(
                    discovery_approvals.c.owner_id == owner_id,
                    discovery_approvals.c.configuration['profile'].as_string().in_(
                        [INVENTORY_PROFILE, NAMED_PROGRAM_PROFILE]))
                inventory_schedules = select(discovery_schedules.c.id).where(
                    discovery_schedules.c.owner_id == owner_id,
                    discovery_schedules.c.approval_id.in_(inventory_approvals))
                conn.execute(update(discovery_runs).where(discovery_runs.c.owner_id == owner_id,
                    discovery_runs.c.approval_id.in_(inventory_approvals),
                    discovery_runs.c.state == 'running').values(state='held_after_retention', finished_at=now//1000))
                conn.execute(update(discovery_jobs).where(discovery_jobs.c.owner_id == owner_id,
                    discovery_jobs.c.schedule_id.in_(inventory_schedules),
                    discovery_jobs.c.state.in_(['queued','running'])).values(state='held_after_retention',
                        token_digest=None, lease_until=None, finished_at=now//1000))
            redacted = 0
            for table in TABLES:
                primary = list(table.primary_key.columns)[0]
                rows = conn.execute(select(primary, table.c.payload_sha256).where(table.c.owner_id == owner_id,
                    table.c.payload['version'].as_string().is_distinct_from(REDACTED)).limit(budget)).all() if budget else []
                for identifier, original in rows:
                    payload = {'version':REDACTED, 'prior_payload_sha256':original,
                        'redacted_at_ms':now, 'retention_policy_id':state['policy_id'],
                        'testing_authorized':False, 'submission_authorized':False}
                    conn.execute(update(table).where(primary == identifier, table.c.owner_id == owner_id)
                        .values(payload=payload, payload_sha256=_digest(payload)))
                counts[table.name] = counts.get(table.name,0) + len(rows)
                redacted += len(rows); budget -= len(rows)
            remaining = any(conn.execute(select(list(table.primary_key.columns)[0]).where(
                table.c.owner_id == owner_id, table.c.payload['version'].as_string().is_distinct_from(REDACTED)).limit(1)).first()
                for table in TABLES)
            if not remaining:
                conn.execute(insert(events).values(id=str(uuid.uuid4()), owner_id=owner_id,
                    policy_id=state['policy_id'], expired_at_ms=state['expires_at_ms'], completed_at_ms=now, counts=counts))
                conn.execute(update(states).where(states.c.owner_id == owner_id).values(
                    expires_at_ms=None, redacting=False, redaction_counts={}))
                audit(conn, owner_id, 'inventory_retention_redaction_completed', state['policy_id'])
            else:
                conn.execute(update(states).where(states.c.owner_id == owner_id).values(redacting=True,redaction_counts=counts))
            return {'redacted':redacted,'completed':not remaining}

    def sweep_due(self, *, owner_ids=None):
        if owner_ids is not None and (type(owner_ids) not in (list,tuple) or len(owner_ids)>100
                or any(type(v) is not str or str(uuid.UUID(v))!=v for v in owner_ids)):
            raise ValueError('Bounded canonical retention-owner selection required')
        with self.engine.connect() as conn:
            owners = list(conn.execute(select(states.c.owner_id).where(states.c.expires_at_ms <= _now_ms(conn),
                    True if owner_ids is None else states.c.owner_id.in_(owner_ids))
                .order_by(states.c.expires_at_ms,states.c.owner_id).limit(20)).scalars())
        return [self.sweep(owner) for owner in owners]

    def history(self, actor):
        from .opportunities import Opportunities
        with self.engine.connect() as conn:
            Opportunities(self.engine)._actor(conn, actor)
            return {'policies':[dict(row) for row in conn.execute(select(policies).where(
                    policies.c.owner_id == actor['id']).order_by(policies.c.created_at_ms.desc()).limit(50)).mappings()],
                'state':None if (state := conn.execute(select(states).where(states.c.owner_id == actor['id'])).mappings().first()) is None else dict(state),
                'redactions':[dict(row) for row in conn.execute(select(events).where(events.c.owner_id == actor['id'])
                    .order_by(events.c.completed_at_ms.desc()).limit(50)).mappings()], 'testing_authorized':False}


def hold_after_restore(conn):
    conn.execute(update(policies).values(active=False))
