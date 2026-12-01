"""Opt-in generic action alerts with durable leases and current-source fences."""
import hashlib
import json
import secrets
import uuid

from cryptography.fernet import Fernet, MultiFernet, InvalidToken
from sqlalchemy import select, insert, update, func, or_, exists
from sqlalchemy.exc import IntegrityError

from .accounts import AccessDenied, audit
from .apns import TOKEN_PATTERN
from .control import ControlStore
from .database import (users, records, push_devices as devices, push_jobs as jobs,
    push_attempts as attempts, push_enqueue_state, system_controls, operation_controls,
    scanner_review_push_jobs as review_jobs,
    scanner_review_push_attempts as review_attempts)
from .discovery_access import _now_ms, _digest, DiscoveryAccess
from .migrations import require_current
from .persistence import conflict_insert

LEASE_SECONDS = 60
DEVICE_LIFETIME = 30 * 86400
ALERT_LIFETIME = 3600


def _uuid(value):
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise ValueError('Canonical notification identity required') from None
    return value


def token_cipher(keys):
    if (not isinstance(keys, (list, tuple)) or not 1 <= len(keys) <= 5
            or any(type(key) is not str for key in keys) or len(set(keys)) != len(keys)):
        raise ValueError('Private push encryption keys required')
    try:
        return MultiFernet([Fernet(key) for key in keys])
    except (ValueError, TypeError):
        raise ValueError('Private push encryption keys invalid') from None


def _active(conn, actor, *, lock=False):
    if type(actor) is not dict or actor.get('role') not in ('owner', 'researcher'):
        raise AccessDenied('Notification management unavailable')
    if lock:
        conn.execute(update(users).where(users.c.id == actor.get('id')).values(active=users.c.active))
    if not conn.execute(select(users.c.id).where(users.c.id == actor.get('id'),
            users.c.active.is_(True), users.c.role == actor['role'])).first():
        raise AccessDenied('Notification management unavailable')


def _release(conn, identifier):
    row = conn.execute(select(devices).where(devices.c.id == identifier)).mappings().one()
    if not row['active'] and row['token_ciphertext'] is None:
        return
    # Release the current token for an explicit account change, retaining only
    # a one-way tombstone commitment and the immutable delivery history.
    conn.execute(update(devices).where(devices.c.id == identifier).values(active=False,
        token_ciphertext=None, token_sha256=_digest(['released', identifier, row['token_sha256']])))
    conn.execute(update(jobs).where(jobs.c.device_id == identifier,
        jobs.c.state.in_(('queued', 'retry', 'leased'))).values(state='held', lease_token=None, lease_until=None))
    conn.execute(update(review_jobs).where(review_jobs.c.device_id == identifier,
        review_jobs.c.state.in_(('queued', 'retry', 'leased')))
        .values(state='held', lease_token=None, lease_until=None))
    conn.execute(update(attempts).where(attempts.c.device_id == identifier,
        attempts.c.outcome == 'reserved').values(outcome='unknown'))
    conn.execute(update(review_attempts).where(review_attempts.c.device_id == identifier,
        review_attempts.c.outcome == 'reserved').values(outcome='unknown'))


def disable_installation(conn, owner_id, installation_id):
    """Logout cleanup inside its account/session transaction; never transfers data."""
    _uuid(installation_id)
    conn.execute(update(users).where(users.c.id == owner_id).values(active=users.c.active))
    identifier = conn.execute(select(devices.c.id).where(devices.c.owner_id == owner_id,
        devices.c.installation_id == installation_id)).scalar_one_or_none()
    if identifier is not None:
        _release(conn, identifier)
        audit(conn, owner_id, 'generic_push_installation_signed_out', identifier)


class Notifications:
    def __init__(self, engine, *, keys, environment):
        require_current(engine)
        if environment not in ('sandbox', 'production'):
            raise ValueError('Notification environment required')
        self.engine, self.cipher, self.environment = engine, token_cipher(keys), environment

    def register(self, actor, *, installation_id, device_token, generic_alerts_approved, expected_active_device=None):
        _uuid(installation_id)
        if expected_active_device is not None:
            _uuid(expected_active_device)
        if (generic_alerts_approved is not True or type(device_token) is not str
                or not TOKEN_PATTERN.fullmatch(device_token) or len(device_token) % 2):
            raise ValueError('Explicit generic notification consent and Apple token required')
        fingerprint = hashlib.sha256(device_token.encode()).hexdigest()
        try:
            with self.engine.begin() as conn:
                _active(conn, actor, lock=True)
                now = _now_ms(conn) // 1000
                other = conn.execute(select(devices).where(devices.c.environment == self.environment,
                    devices.c.token_sha256 == fingerprint)).mappings().first()
                row = conn.execute(select(devices).where(devices.c.owner_id == actor['id'],
                    devices.c.installation_id == installation_id)).mappings().first()
                if expected_active_device is not None and (not row or row['id'] != expected_active_device
                        or not row['active'] or row['expires_at'] <= now or row['environment'] != self.environment):
                    raise AccessDenied('Notification renewal consent is no longer active')
                if other and (not row or other['id'] != row['id']):
                    raise AccessDenied('Device registration unavailable')
                if not row and conn.execute(select(func.count()).select_from(devices).where(
                        devices.c.owner_id == actor['id'], devices.c.active.is_(True))).scalar_one() >= 5:
                    raise AccessDenied('Device registration limit reached')
                identifier = row['id'] if row else str(uuid.uuid4())
                bound = json.dumps({'device_id': identifier, 'owner_id': actor['id'],
                    'environment': self.environment, 'token': device_token}, separators=(',', ':')).encode()
                values = dict(environment=self.environment, token_sha256=fingerprint,
                    token_ciphertext=self.cipher.encrypt(bound).decode(), active=True,
                    registered_at=now, expires_at=now + DEVICE_LIFETIME)
                if row:
                    # A changed token/environment or renewed revoked device must
                    # never revive earlier queued authority.
                    if not row['active'] or row['token_sha256'] != fingerprint or row['environment'] != self.environment:
                        conn.execute(update(jobs).where(jobs.c.device_id == identifier,
                            jobs.c.state.in_(('queued', 'retry', 'leased'))).values(state='held', lease_token=None, lease_until=None))
                        conn.execute(update(review_jobs).where(review_jobs.c.device_id == identifier,
                            review_jobs.c.state.in_(('queued', 'retry', 'leased')))
                            .values(state='held', lease_token=None, lease_until=None))
                        conn.execute(update(review_attempts).where(
                            review_attempts.c.device_id == identifier,
                            review_attempts.c.outcome == 'reserved')
                            .values(outcome='unknown'))
                    conn.execute(update(devices).where(devices.c.id == identifier).values(**values))
                else:
                    conn.execute(insert(devices).values(id=identifier, owner_id=actor['id'],
                        installation_id=installation_id, next_send_at=0, **values))
                audit(conn, actor['id'], 'generic_push_device_registered', identifier)
                return {'id': identifier, 'environment': self.environment, 'expires_at': now + DEVICE_LIFETIME,
                    'generic_alerts_only': True, 'maximum_attempts_per_alert': 3,
                    'maximum_attempts_per_device_per_day': 12, 'device_delivery_verified': False}
        except IntegrityError:
            raise AccessDenied('Device registration unavailable') from None

    def disable(self, actor, identifier):
        _uuid(identifier)
        with self.engine.begin() as conn:
            _active(conn, actor, lock=True)
            if not conn.execute(select(devices.c.id).where(devices.c.id == identifier,
                    devices.c.owner_id == actor['id'])).first():
                raise AccessDenied('Device unavailable')
            _release(conn, identifier)
            audit(conn, actor['id'], 'generic_push_device_disabled', identifier)
        return {'id': identifier, 'active': False}

    def history(self, actor):
        with self.engine.connect() as conn:
            _active(conn, actor)
            now = _now_ms(conn) // 1000
            owned = [dict(row) for row in conn.execute(select(devices.c.id, devices.c.installation_id,
                devices.c.environment, devices.c.active, devices.c.registered_at, devices.c.expires_at)
                .where(devices.c.owner_id == actor['id']).order_by(devices.c.registered_at.desc(), devices.c.id).limit(100)).mappings()]
            for row in owned:
                row['active'] = row['active'] and row['expires_at'] > now
            history = [dict(row) for row in conn.execute(select(jobs.c.id, jobs.c.device_id,
                jobs.c.state, jobs.c.attempts, jobs.c.created_at, jobs.c.expires_at).join(devices,
                devices.c.id == jobs.c.device_id).where(devices.c.owner_id == actor['id'])
                .order_by(jobs.c.created_at.desc(), jobs.c.id).limit(100)).mappings()]
            review_history = [dict(row) for row in conn.execute(select(
                review_jobs.c.id, review_jobs.c.device_id,
                review_jobs.c.state, review_jobs.c.attempts,
                review_jobs.c.created_at, review_jobs.c.expires_at).join(devices,
                devices.c.id == review_jobs.c.device_id).where(
                devices.c.owner_id == actor['id'])
                .order_by(review_jobs.c.created_at.desc(), review_jobs.c.id)
                .limit(100)).mappings()]
            history = sorted(
                [dict(row, kind='policy_action') for row in history]
                + [dict(row, kind='scanner_report_review') for row in review_history],
                key=lambda row: (-row['created_at'], row['id']))[:100]
        return {'devices': owned, 'alerts': history, 'generic_alerts_only': True, 'environment': self.environment,
            'accepted_means': 'Apple provider acceptance, not verified device display', 'device_delivery_verified': False}

    def expire(self):
        with self.engine.begin() as conn:
            now = _now_ms(conn) // 1000
            for identifier in conn.execute(select(devices.c.id).where(devices.c.active.is_(True),
                    devices.c.expires_at <= now).limit(100)).scalars():
                _release(conn, identifier)
            conn.execute(update(jobs).where(jobs.c.expires_at <= now,
                jobs.c.state.in_(('queued', 'retry', 'leased'))).values(state='held', lease_token=None, lease_until=None))
            conn.execute(update(review_jobs).where(review_jobs.c.expires_at <= now,
                review_jobs.c.state.in_(('queued', 'retry', 'leased')))
                .values(state='held', lease_token=None, lease_until=None))
            conn.execute(update(attempts).where(attempts.c.outcome == 'reserved',
                attempts.c.job_id.in_(select(jobs.c.id).where(jobs.c.state == 'held'))).values(outcome='unknown'))
            conn.execute(update(review_attempts).where(review_attempts.c.outcome == 'reserved',
                review_attempts.c.job_id.in_(select(review_jobs.c.id).where(
                    review_jobs.c.state == 'held'))).values(outcome='unknown'))

    def _source(self, actor, record):
        # Only the implemented policy tasks have a current-source/status contract.
        # Arbitrary operational records do not automatically become push events.
        if record['kind'] != 'action' or not record['program_id'].startswith(('bugcrowd-policy-review:', 'intigriti-policy-review:')):
            raise AccessDenied('Action notification unavailable')
        projected = ControlStore(self.engine)._project(actor, dict(record))['payload']
        deadline = projected.get('review_available_until')
        if (projected.get('status') != 'open' or projected.get('source_available') is not True
                or type(deadline) is not int):
            raise AccessDenied('Action notification unavailable')
        return _digest(record['payload']), deadline

    def _lock_source(self, conn, owner_id, record):
        if (record['kind'] != 'action' or type(record['payload']) is not dict
                or not record['program_id'].startswith(('bugcrowd-policy-review:', 'intigriti-policy-review:'))):
            raise AccessDenied('Current notification source unavailable')
        from .database import bugcrowd_policies, intigriti_policies
        table = bugcrowd_policies if record['program_id'].startswith('bugcrowd-policy-review:') else intigriti_policies
        approval = conn.execute(select(table.c.approval_id).where(
            table.c.run_id == record['payload'].get('source_run_id'), table.c.owner_id == owner_id)).scalar_one_or_none()
        if approval is None:
            raise AccessDenied('Current notification source unavailable')
        DiscoveryAccess(self.engine)._allowed(conn, owner_id, approval, lock=True)

    def enqueue(self, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded notification batch required')
        self.expire()
        already = exists(select(jobs.c.id).where(jobs.c.device_id == devices.c.id,
            jobs.c.record_id == records.c.id, jobs.c.source_run_id == records.c.payload['source_run_id'].as_string())
            .correlate(records, devices))
        pending_device = exists(select(devices.c.id).where(devices.c.owner_id == records.c.owner_id,
            devices.c.active.is_(True), devices.c.environment == self.environment, ~already).correlate(records))
        # Rotate through stable record IDs, including rejected candidates. A
        # permanently unavailable source must not occupy every bounded cycle.
        # Persist the traversal hint per Apple environment across worker restarts.
        # It carries no source authority; every candidate is revalidated below.
        query = (select(records, users.c.role).join(users, users.c.id == records.c.owner_id)
            .where(records.c.kind == 'action', pending_device,
                users.c.active.is_(True), users.c.role.in_(('owner', 'researcher')),
                records.c.program_id.startswith('bugcrowd-policy-review:') | records.c.program_id.startswith('intigriti-policy-review:'))
            .order_by(records.c.id).limit(limit))
        with self.engine.begin() as conn:
            conn.execute(conflict_insert(conn, push_enqueue_state).values(
                environment=self.environment, record_cursor=None).on_conflict_do_nothing(
                    index_elements=[push_enqueue_state.c.environment]))
            # Serialize selection/advancement across independent worker instances.
            conn.execute(update(push_enqueue_state).where(
                push_enqueue_state.c.environment == self.environment).values(
                    record_cursor=push_enqueue_state.c.record_cursor))
            cursor = conn.execute(select(push_enqueue_state.c.record_cursor).where(
                push_enqueue_state.c.environment == self.environment)).scalar_one()
            candidates = list(conn.execute(query.where(records.c.id > cursor)
                if cursor is not None else query).mappings())
            if not candidates and cursor is not None:
                candidates = list(conn.execute(query).mappings())
            conn.execute(update(push_enqueue_state).where(
                push_enqueue_state.c.environment == self.environment).values(
                    record_cursor=candidates[-1]['id'] if candidates else None))
        count = 0
        for record in candidates:
            actor = {'id': record['owner_id'], 'role': record['role']}
            try:
                commitment, deadline = self._source(actor, record)
            except (AccessDenied, ValueError):
                continue
            try:
                with self.engine.begin() as conn:
                    self._lock_source(conn, actor['id'], record)
                    _active(conn, actor)
                    current, deadline = self._source(actor, record)
                    if current != commitment:
                        continue
                    now = _now_ms(conn) // 1000
                    for device in conn.execute(select(devices).where(devices.c.owner_id == actor['id'],
                            devices.c.active.is_(True), devices.c.environment == self.environment,
                            devices.c.expires_at > now)).mappings():
                        expiry = min(deadline, device['expires_at'], now + ALERT_LIFETIME)
                        if expiry <= now:
                            continue
                        added = conn.execute(conflict_insert(conn, jobs).values(id=str(uuid.uuid4()),
                            device_id=device['id'], record_id=record['id'], source_sha256=commitment,
                            source_run_id=record['payload']['source_run_id'],
                            state='queued', attempts=0, available_at=now, expires_at=expiry, created_at=now)
                            .on_conflict_do_nothing(index_elements=[jobs.c.device_id, jobs.c.record_id, jobs.c.source_sha256])
                            .returning(jobs.c.id))
                        count += int(added.scalar_one_or_none() is not None)
            except AccessDenied:
                continue
        return count

    def claim(self):
        with self.engine.begin() as conn:
            # Shared ordering with registration/disable and discovery authority.
            if conn.execute(update(system_controls).where(system_controls.c.id == 'global',
                    system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount != 1:
                return None
            now = _now_ms(conn) // 1000
            conn.execute(update(jobs).where(jobs.c.state == 'leased', jobs.c.lease_until <= now,
                jobs.c.attempts >= 3).values(state='held', lease_token=None, lease_until=None))
            conn.execute(update(attempts).where(attempts.c.outcome == 'reserved',
                attempts.c.job_id.in_(select(jobs.c.id).where(jobs.c.state == 'held'))).values(outcome='unknown'))
            rows = list(conn.execute(select(jobs).join(devices, devices.c.id == jobs.c.device_id).where(
                or_(jobs.c.state.in_(('queued', 'retry')), (jobs.c.state == 'leased') & (jobs.c.lease_until <= now)),
                jobs.c.available_at <= now, jobs.c.expires_at > now, jobs.c.attempts < 3,
                devices.c.active.is_(True), devices.c.environment == self.environment,
                devices.c.expires_at > now, devices.c.next_send_at <= now)
                .order_by(jobs.c.available_at, jobs.c.id).limit(100)).mappings())
            for row in rows:
                device = conn.execute(select(devices).where(devices.c.id == row['device_id'])).mappings().one()
                conn.execute(update(users).where(users.c.id == device['owner_id']).values(active=users.c.active))
                if not conn.execute(select(users.c.id).where(users.c.id == device['owner_id'],
                        users.c.active.is_(True), users.c.role.in_(('owner', 'researcher')))).first():
                    continue
                conn.execute(update(devices).where(devices.c.id == row['device_id']).values(next_send_at=devices.c.next_send_at))
                used = (conn.execute(select(func.count()).select_from(attempts).where(
                    attempts.c.device_id == row['device_id'],
                    attempts.c.reserved_at > now - 86400)).scalar_one()
                    + conn.execute(select(func.count()).select_from(review_attempts).where(
                    review_attempts.c.device_id == row['device_id'],
                    review_attempts.c.reserved_at > now - 86400)).scalar_one())
                if used >= 12:
                    continue
                token = secrets.token_hex(32)
                conn.execute(update(attempts).where(attempts.c.job_id == row['id'],
                    attempts.c.outcome == 'reserved').values(outcome='unknown'))
                conn.execute(update(jobs).where(jobs.c.id == row['id']).values(state='leased',
                    attempts=row['attempts'] + 1, lease_token=token, lease_until=now + LEASE_SECONDS))
                conn.execute(insert(attempts).values(id=str(uuid.uuid4()), job_id=row['id'],
                    device_id=row['device_id'], number=row['attempts'] + 1, reserved_at=now, outcome='reserved'))
                conn.execute(update(devices).where(devices.c.id == row['device_id']).values(next_send_at=now + 300))
                return dict(row, state='leased', attempts=row['attempts'] + 1, lease_token=token)
        return None

    def deliver(self, claim, transport):
        if getattr(transport, 'environment', None) != self.environment:
            raise ValueError('Push transport environment differs')
        outcome = 'held'
        with self.engine.begin() as conn:
            try:
                device = conn.execute(select(devices).where(devices.c.id == claim['device_id'])).mappings().one()
                record = conn.execute(select(records).where(records.c.id == claim['record_id'],
                    records.c.owner_id == device['owner_id'])).mappings().one_or_none()
                if record is None:
                    raise AccessDenied('Owned action unavailable')
                # Lock the same current policy authority used by collection/review
                # and restore. No research data is sent by this approval.
                self._lock_source(conn, device['owner_id'], record)
                role = conn.execute(select(users.c.role).where(users.c.id == device['owner_id'])).scalar_one()
                actor = {'id': device['owner_id'], 'role': role}
                _active(conn, actor)
                conn.execute(update(devices).where(devices.c.id == device['id']).values(active=devices.c.active))
                device = conn.execute(select(devices).where(devices.c.id == device['id'])).mappings().one()
                conn.execute(update(jobs).where(jobs.c.id == claim['id']).values(state=jobs.c.state))
                job = conn.execute(select(jobs).where(jobs.c.id == claim['id'])).mappings().one()
                now = _now_ms(conn) // 1000
                if job['state'] != 'leased' or job['lease_token'] != claim['lease_token'] or job['lease_until'] <= now:
                    return False
                if not device['active'] or device['expires_at'] <= now or device['environment'] != self.environment or job['expires_at'] <= now:
                    raise AccessDenied('Notification consent expired')
                commitment, deadline = self._source(actor, record)
                if commitment != job['source_sha256'] or deadline <= now:
                    raise AccessDenied('Notification source changed')
                try:
                    secret = json.loads(self.cipher.decrypt(device['token_ciphertext'].encode()))
                except (InvalidToken, ValueError, AttributeError):
                    raise AccessDenied('Notification token unavailable') from None
                if (type(secret) is not dict or secret.get('device_id') != device['id']
                        or secret.get('owner_id') != actor['id'] or secret.get('environment') != self.environment
                        or type(secret.get('token')) is not str
                        or hashlib.sha256(secret['token'].encode()).hexdigest() != device['token_sha256']):
                    raise AccessDenied('Notification token binding differs')
                # Consent/authority locks cover this bounded provider request;
                # opt-out/review/restore commits cannot race a later dispatch.
                try:
                    outcome = transport.send(device_token=secret['token'], notification_id=job['id'])
                except Exception:
                    outcome = 'unknown'
                if outcome not in ('accepted', 'invalid_device', 'retry', 'rejected', 'unknown'):
                    outcome = 'unknown'
            except AccessDenied:
                outcome = 'held'
            changed = conn.execute(update(jobs).where(jobs.c.id == claim['id'], jobs.c.state == 'leased',
                jobs.c.lease_token == claim['lease_token']).values(
                    state='retry' if outcome in ('unknown', 'retry') and claim['attempts'] < 3 else
                        'held' if outcome == 'held' else 'accepted' if outcome == 'accepted' else 'failed',
                    available_at=_now_ms(conn) // 1000 + 300, lease_token=None, lease_until=None)).rowcount
            if changed:
                conn.execute(update(attempts).where(attempts.c.job_id == claim['id'],
                    attempts.c.number == claim['attempts']).values(outcome=outcome))
                if outcome == 'invalid_device':
                    _release(conn, claim['device_id'])
        return bool(changed)


def hold_after_restore(conn):
    for identifier in conn.execute(select(devices.c.id).where(devices.c.token_ciphertext.is_not(None))).scalars():
        _release(conn, identifier)
    conn.execute(update(jobs).where(jobs.c.state.in_(('queued', 'retry', 'leased')))
        .values(state='held', lease_token=None, lease_until=None))
    conn.execute(update(review_jobs).where(review_jobs.c.state.in_(('queued', 'retry', 'leased')))
        .values(state='held', lease_token=None, lease_until=None))
    conn.execute(update(attempts).where(attempts.c.outcome == 'reserved').values(outcome='unknown'))
    conn.execute(update(review_attempts).where(review_attempts.c.outcome == 'reserved')
        .values(outcome='unknown'))
