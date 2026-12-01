"""Private reviewed advisory retention; no collection, correlation or testing grant."""
from datetime import datetime, timezone
import hashlib
import json
import time
import uuid
from sqlalchemy import select, update
from .accounts import AccessDenied, audit
from .advisory_metadata import normalize, digest, MAX_BYTES
from .database import security_advisory_snapshots as snapshots, users, system_controls
from .migrations import require_current
from .persistence import conflict_insert


def binding(row):
    return digest({key: row[key] for key in ('owner_id', 'approved_by', 'program_id', 'request_key',
        'policy_reference', 'expires_at', 'input_sha256', 'payload_sha256')})


def _actor(conn, actor):
    if (actor.get('role') not in ('owner', 'researcher') or not conn.execute(select(users.c.id).where(
            users.c.id == actor.get('id'), users.c.active.is_(True), users.c.role == actor.get('role'))).first()):
        raise AccessDenied('Private advisory snapshots unavailable')


def _project(row):
    if binding(row) != row['binding_sha256']:
        raise AccessDenied('Private advisory snapshot binding unavailable')
    if row['redacted_at'] is None:
        if not isinstance(row['payload'], dict) or digest(row['payload']) != row['payload_sha256']:
            raise AccessDenied('Private advisory snapshot integrity unavailable')
    elif row['payload'] is not None or row['active']:
        raise AccessDenied('Private advisory redaction unavailable')
    projected = {key: row[key] for key in ('id', 'owner_id', 'program_id', 'policy_reference', 'input_sha256',
        'payload_sha256', 'binding_sha256', 'payload', 'active', 'created_at', 'expires_at', 'redacted_at')}
    expired = row['expires_at'] <= int(time.time())
    projected['retention_state'] = ('redacted' if row['redacted_at'] is not None else
        'redaction_pending' if expired else 'retained')
    if expired:
        projected.update(payload=None, active=False)
    return projected


class AdvisorySnapshots:
    def __init__(self, engine):
        self.engine = engine

    def approve(self, approver_id, *, owner_id, program_id, request_key, policy_reference,
            expires_at, public_source_retention_approved, data, include_npm=False):
        require_current(self.engine)
        if (public_source_retention_approved is not True or not isinstance(program_id, str)
                or any(not isinstance(identifier, str) or not 1 <= len(identifier) <= 36
                    or '\x00' in identifier for identifier in (owner_id, approver_id))
                or not 1 <= len(program_id.strip()) <= 200 or '\x00' in program_id
                or not isinstance(request_key, str) or not 1 <= len(request_key.strip()) <= 200 or '\x00' in request_key
                or not isinstance(policy_reference, str) or not 1 <= len(policy_reference.strip()) <= 2000
                or '\x00' in policy_reference or not isinstance(expires_at, datetime)
                or expires_at.tzinfo is None or expires_at.utcoffset() is None):
            raise ValueError('Exact reviewed advisory retention metadata required')
        now = int(time.time())
        expires = int(expires_at.astimezone(timezone.utc).timestamp())
        if not now < expires <= now + 30 * 86400:
            raise ValueError('Advisory retention deadline must be within thirty days')
        if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_BYTES:
            raise ValueError('Bounded JSON advisory source required')
        from .reasoning import _no_duplicate_keys
        try:
            values = json.loads(data.decode('utf-8'), object_pairs_hook=_no_duplicate_keys)
            payload = normalize(values, include_npm=include_npm)
        except (ValueError, UnicodeError, RecursionError):
            raise ValueError('Supported bounded advisory metadata required') from None
        row = {'id': str(uuid.uuid4()), 'owner_id': owner_id, 'approved_by': approver_id,
            'program_id': program_id.strip(), 'request_key': request_key, 'policy_reference': policy_reference.strip(),
            'input_sha256': hashlib.sha256(data).hexdigest(), 'payload_sha256': digest(payload),
            'payload': payload, 'active': True, 'created_at': now, 'expires_at': expires, 'redacted_at': None}
        row['binding_sha256'] = binding(row)
        with self.engine.begin() as conn:
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            accounts = {owner_id: ('owner', 'researcher'), approver_id: ('owner',)}
            for identifier, roles in sorted(accounts.items()):
                if conn.execute(update(users).where(users.c.id == identifier, users.c.active.is_(True),
                        users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                    raise AccessDenied('Active approving owner and research account required')
            created = conn.execute(conflict_insert(conn, snapshots).values(**row)
                .on_conflict_do_nothing(index_elements=[snapshots.c.owner_id, snapshots.c.request_key])
                .returning(snapshots.c.id)).scalar_one_or_none()
            stored = conn.execute(select(snapshots).where(snapshots.c.owner_id == owner_id,
                snapshots.c.request_key == request_key)).mappings().one()
            if stored['binding_sha256'] != row['binding_sha256']:
                raise ValueError('Advisory request key changed')
            _project(stored)
            if created:
                audit(conn, approver_id, 'security_advisory_snapshot_retained', stored['id'])
            return stored['id']

    def expire(self, owner_id=None, *, identifier=None, limit=100):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded advisory redaction batch required')
        now = int(time.time())
        condition = (snapshots.c.expires_at <= now) & snapshots.c.redacted_at.is_(None)
        if owner_id is not None:
            condition &= snapshots.c.owner_id == owner_id
        if identifier is not None:
            condition &= snapshots.c.id == identifier
        with self.engine.begin() as conn:
            selected = list(conn.execute(select(snapshots.c.id).where(condition)
                .order_by(snapshots.c.expires_at, snapshots.c.id).limit(limit)).scalars())
            rows = conn.execute(update(snapshots).where(condition, snapshots.c.id.in_(selected)).values(active=False, payload=None,
                redacted_at=now).returning(snapshots.c.id, snapshots.c.owner_id)).all()
            for identifier, owner in rows:
                audit(conn, owner, 'security_advisory_snapshot_redacted', identifier)
            return len(rows)

    def history(self, actor, *, program_id=None, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded advisory history required')
        with self.engine.connect() as conn:
            _actor(conn, actor)
        self.expire(actor['id'])
        with self.engine.connect() as conn:
            _actor(conn, actor)
            query = select(snapshots).where(snapshots.c.owner_id == actor['id'])
            if program_id is not None:
                query = query.where(snapshots.c.program_id == program_id)
            from .advisory_received import project_source
            return [project_source(conn,_project(row)) for row in conn.execute(query.order_by(snapshots.c.created_at.desc(),
                snapshots.c.id).limit(limit)).mappings()]

    def get(self, actor, identifier):
        with self.engine.connect() as conn:
            _actor(conn, actor)
        self.expire(actor['id'], identifier=identifier)
        with self.engine.connect() as conn:
            _actor(conn, actor)
            row = conn.execute(select(snapshots).where(snapshots.c.id == identifier,
                snapshots.c.owner_id == actor['id'])).mappings().first()
            if not row:
                raise AccessDenied('Private advisory snapshot unavailable')
            from .advisory_received import project_source
            return project_source(conn,_project(row))

    def revoke(self, approver_id, identifier):
        with self.engine.begin() as conn:
            _actor(conn, {'id': approver_id, 'role': 'owner'})
            row = conn.execute(update(snapshots).where(snapshots.c.id == identifier,
                snapshots.c.approved_by == approver_id).values(active=False)
                .returning(snapshots.c.id)).scalar_one_or_none()
            if row is None:
                raise AccessDenied('Advisory revocation unavailable')
            audit(conn, approver_id, 'security_advisory_snapshot_revoked', identifier)

    def dependency_context(self, actor, record_id, identifier):
        """Owned on-demand context; no durable copy or autonomous source grant."""
        from .database import records
        from .dependency_advisories import correlate
        require_current(self.engine)
        with self.engine.begin() as conn:
            _actor(conn, actor)
            preliminary = conn.execute(select(snapshots.c.approved_by).where(
                snapshots.c.id == identifier, snapshots.c.owner_id == actor['id'])).first()
            if not preliminary:
                raise AccessDenied('Private dependency advisory context unavailable')
            accounts = {actor['id']: (actor['role'],), preliminary.approved_by: ('owner',)}
            for user_id, roles in sorted(accounts.items()):
                if conn.execute(update(users).where(users.c.id == user_id,
                        users.c.active.is_(True), users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                    raise AccessDenied('Private dependency advisory context unavailable')
            conn.execute(update(snapshots).where(snapshots.c.id == identifier,
                snapshots.c.owner_id == actor['id']).values(active=snapshots.c.active))
            stored = conn.execute(select(snapshots).where(snapshots.c.id == identifier,
                snapshots.c.owner_id == actor['id'])).mappings().one()
            from .advisory_received import project_source
            snapshot = project_source(conn,_project(stored))
            if (stored['approved_by'] != preliminary.approved_by or not snapshot['active']
                    or snapshot['retention_state'] != 'retained'):
                raise AccessDenied('Private dependency advisory context unavailable')
            conn.execute(update(records).where(records.c.id == record_id,
                records.c.owner_id == actor['id']).values(created_at=records.c.created_at))
            record = conn.execute(select(records).where(records.c.id == record_id,
                records.c.owner_id == actor['id'], records.c.kind == 'investigation',
                records.c.program_id == snapshot['program_id'])).mappings().first()
            if not record:
                raise AccessDenied('Private dependency advisory context unavailable')
            evidence = record['payload']
            if (not isinstance(evidence, dict) or evidence.get('owner_id') != record['owner_id']
                    or evidence.get('program_id') != record['program_id']):
                raise ValueError('Investigation boundary unavailable')
            value = correlate(evidence, snapshot['payload'])
            if stored['expires_at'] <= int(time.time()):
                raise AccessDenied('Private dependency advisory context unavailable')
            return dict(value, investigation_id=record_id, snapshot_id=identifier,
                retrieval_source=snapshot['retrieval_source'],
                input_sha256=snapshot['input_sha256'], binding_sha256=snapshot['binding_sha256'],
                retention_expires_at=snapshot['expires_at'])


def hold_after_restore(conn):
    return conn.execute(update(snapshots).where(snapshots.c.active.is_(True)).values(active=False)).rowcount
