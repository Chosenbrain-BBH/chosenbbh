"""Immutable owner-reviewed validation plans; no credentials or execution endpoints."""
from datetime import datetime, timezone
import hashlib
import json
import time
import uuid
from sqlalchemy import select, update, insert

from .accounts import AccessDenied, audit
from .database import (users, validation_authorizations as approvals, validation_scope_bindings, intigriti_validation_scope_bindings,
    system_controls, operation_controls, bugcrowd_validation_scope_bindings, yeswehack_validation_scope_bindings, sessions)
from .migrations import require_current
from .network import AuthorizedReader
from .persistence import conflict_insert
from .policy import Authorization, PolicyDenied, canonical_origin
from .validation import METHOD
from .discovery_access import _digest, _now_ms

FIELDS = {'owner_url', 'peer_url', 'owner_account_reference', 'peer_account_reference',
    'owner_marker_sha256', 'peer_marker_sha256', 'expected_isolation_reference',
    'controlled_test_data_approved'}


def plan_metadata(plan):
    plan.require()
    return {'owner_url':plan.owner_url, 'peer_url':plan.peer_url,
        'owner_account_reference':plan.owner_account_reference,
        'peer_account_reference':plan.peer_account_reference,
        'owner_marker_sha256':hashlib.sha256(plan.owner_marker).hexdigest(),
        'peer_marker_sha256':hashlib.sha256(plan.peer_marker).hexdigest(),
        'expected_isolation_reference':plan.expected_isolation_reference,
        'controlled_test_data_approved':True}


def _validate(authorization, plan):
    if not isinstance(plan, dict) or set(plan) != FIELDS or plan['controlled_test_data_approved'] is not True:
        raise PolicyDenied('A complete controlled validation plan is required')
    for field in FIELDS - {'controlled_test_data_approved'}:
        if not isinstance(plan[field], str) or not 1 <= len(plan[field]) <= 2000:
            raise PolicyDenied('Invalid validation plan metadata')
    for field in ('owner_marker_sha256', 'peer_marker_sha256'):
        if len(plan[field]) != 64 or any(c not in '0123456789abcdef' for c in plan[field]):
            raise PolicyDenied('Synthetic markers require SHA-256 commitments')
    if (plan['owner_marker_sha256'] == plan['peer_marker_sha256']
            or plan['owner_account_reference'] == plan['peer_account_reference']
            or plan['owner_url'] == plan['peer_url']):
        raise PolicyDenied('Distinct controlled records and accounts are required')
    if authorization.approved is not True or authorization.methods != frozenset({METHOD}):
        raise PolicyDenied('Validation approval must permit only the controlled read method')
    exact_origins = {canonical_origin(plan[field]) for field in ('owner_url', 'peer_url')}
    if {canonical_origin(origin) for origin in authorization.origins} != exact_origins:
        raise PolicyDenied('Validation approval origins must match its exact URLs')
    # Constructor verifies both exact URLs/method/expiry without resolving or sending.
    AuthorizedReader(authorization, authorization.owner_id, authorization.program_id,
        exact_urls=[plan['owner_url'], plan['peer_url']], method=METHOD,
        cancellation_check=lambda: None)
    if (not isinstance(authorization.program_id, str) or not 1 <= len(authorization.program_id) <= 200
            or not isinstance(authorization.policy_reference, str) or not 1 <= len(authorization.policy_reference) <= 2000):
        raise PolicyDenied('Program and policy references are required')


def _binding(authorization, plan):
    payload = {'owner_id':authorization.owner_id, 'program_id':authorization.program_id,
        'policy_reference':authorization.policy_reference,
        'expires_at':int(authorization.expires_at.timestamp()), 'method':METHOD, 'plan':plan}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def _authorization(row):
    return Authorization(row['owner_id'], row['program_id'],
        frozenset(canonical_origin(row['plan'][field]) for field in ('owner_url', 'peer_url')),
        frozenset({METHOD}), datetime.fromtimestamp(row['expires_at'], timezone.utc),
        row['policy_reference'], row['active'])


class ValidationApprovals:
    def __init__(self, engine):
        self.engine = engine

    @staticmethod
    def _session(conn,approver_id,session_digest):
        # Trusted operator calls omit this guard. Authenticated API mutations
        # hold the session row until commit; logout cannot race a new grant.
        if session_digest is None:return
        if (type(session_digest) is not str or len(session_digest)!=64
                or any(c not in '0123456789abcdef' for c in session_digest)):
            raise AccessDenied('Approval requires a current authenticated session')
        valid=conn.execute(update(sessions).where(sessions.c.digest==session_digest,
            sessions.c.user_id==approver_id,sessions.c.revoked.is_(False),
            sessions.c.expires_at>_now_ms(conn)//1000).values(expires_at=sessions.c.expires_at))
        if valid.rowcount!=1:raise AccessDenied('Approval requires a current authenticated session')

    def approve(self, approver_id, authorization, plan, request_key, *, scope_review=None, session_digest=None):
        require_current(self.engine)
        _validate(authorization, plan)
        if not isinstance(request_key, str) or not 1 <= len(request_key) <= 200:
            raise PolicyDenied('A stable approval request key is required')
        binding = _binding(authorization, plan)
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            # Match inventory publication/review lock order before account locks.
            if scope_review is not None:
                conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                    .values(emergency_stopped=system_controls.c.emergency_stopped))
                conn.execute(update(operation_controls).where(operation_controls.c.owner_id == authorization.owner_id)
                    .values(paused=operation_controls.c.paused))
            # Lock active accounts against concurrent disable/role changes.
            accounts = {authorization.owner_id:('owner', 'researcher'), approver_id:('owner',)}
            for account_id, roles in sorted(accounts.items()):
                locked = conn.execute(update(users).where(users.c.id == account_id,
                    users.c.active.is_(True), users.c.role.in_(roles)).values(active=True))
                if locked.rowcount != 1:
                    raise AccessDenied('Validation approval requires active authorized accounts')
            self._session(conn, approver_id, session_digest)
            _validate(authorization, plan)
            scope_payload = None
            if scope_review is not None:
                from .scope_bindings import prepare
                scope_payload = dict(prepare(conn, self.engine, authorization.owner_id,
                    authorization.program_id, plan, scope_review), validation_binding_sha256=binding)
            conn.execute(conflict_insert(conn, approvals).values(id=identifier,
                owner_id=authorization.owner_id, approved_by=approver_id,
                program_id=authorization.program_id, request_key=request_key,
                policy_reference=authorization.policy_reference,
                expires_at=int(authorization.expires_at.timestamp()), active=True,
                plan=plan, binding_sha256=binding, created_at=int(time.time()))
                .on_conflict_do_nothing(index_elements=[approvals.c.owner_id, approvals.c.request_key]))
            row = conn.execute(select(approvals).where(approvals.c.owner_id == authorization.owner_id,
                approvals.c.request_key == request_key)).mappings().one()
            if row['binding_sha256'] != binding or row['approved_by'] != approver_id or not row['active']:
                raise AccessDenied('Approval request key cannot change or renew authorization')
            scope_tables={'hackerone':validation_scope_bindings,'intigriti':intigriti_validation_scope_bindings,
                'bugcrowd':bugcrowd_validation_scope_bindings,'yeswehack':yeswehack_validation_scope_bindings}
            platform=scope_review.get('platform','hackerone') if scope_review is not None else 'hackerone'
            scope_table=scope_tables[platform]
            for other_table in scope_tables.values():
                if other_table is not scope_table and conn.execute(select(other_table.c.authorization_id).where(
                        other_table.c.authorization_id==row['id'])).first():
                    raise AccessDenied('Approval replay cannot change scope platform')
            linked = conn.execute(select(scope_table).where(
                scope_table.c.authorization_id == row['id'])).mappings().first()
            if row['id'] == identifier and scope_payload is not None:
                values = dict(authorization_id=identifier, owner_id=authorization.owner_id,
                    review_id=scope_review['review_id'], payload=scope_payload, payload_sha256=_digest(scope_payload))
                if scope_table is not validation_scope_bindings:
                    values['expires_at'] = min(scope_payload['expires_at'],row['expires_at'])
                conn.execute(insert(scope_table).values(**values))
            elif (linked is None) != (scope_payload is None) or (linked and (
                    linked['payload'] != scope_payload or linked['payload_sha256'] != _digest(scope_payload))):
                raise AccessDenied('Approval replay cannot change scope provenance')
            if row['id'] == identifier:
                audit(conn, approver_id, 'validation_authorization_approved', identifier)
            from .asset_attempts import register
            register(conn, row)
            return row['id']

    def load(self, owner_id, identifier, *, runtime_plan=None):
        """Internal lookup for a future worker; not a general admin read bypass."""
        require_current(self.engine)
        with self.engine.connect() as conn:
            row = conn.execute(select(approvals).where(approvals.c.id == identifier,
                approvals.c.owner_id == owner_id, approvals.c.active.is_(True),
                approvals.c.expires_at > int(time.time()))).mappings().first()
            if not row:
                raise AccessDenied('Validation authorization unavailable')
            for account_id, roles in ((owner_id, ('owner', 'researcher')),
                    (row['approved_by'], ('owner',))):
                if not conn.execute(select(users.c.id).where(users.c.id == account_id,
                        users.c.active.is_(True), users.c.role.in_(roles))).first():
                    raise AccessDenied('Validation authorization unavailable')
            from .scope_bindings import require
            require(conn, self.engine, row)
        authorization = _authorization(row)
        _validate(authorization, row['plan'])
        if _binding(authorization, row['plan']) != row['binding_sha256']:
            raise AccessDenied('Validation authorization binding differs')
        if runtime_plan is not None and plan_metadata(runtime_plan) != row['plan']:
            raise AccessDenied('Runtime plan differs from approved validation')
        # Credential bundle reference is derived from owner/approval, never a client path.
        return {'id':row['id'], 'authorization':authorization, 'plan':dict(row['plan']),
            'credential_bundle_reference':'users/' + owner_id + '/validation/' + row['id']}

    def revoke(self, approver_id, identifier, *, session_digest=None):
        with self.engine.begin() as conn:
            owner = conn.execute(update(users).where(users.c.id == approver_id,
                users.c.active.is_(True), users.c.role == 'owner').values(active=True))
            if owner.rowcount != 1:
                raise AccessDenied('Validation revocation requires an active approving owner')
            self._session(conn, approver_id, session_digest)
            changed = conn.execute(update(approvals).where(approvals.c.id == identifier,
                approvals.c.approved_by == approver_id).values(active=False))
            if changed.rowcount != 1:
                raise AccessDenied('Validation authorization unavailable')
            audit(conn, approver_id, 'validation_authorization_revoked', identifier)
