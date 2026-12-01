"""Encrypted, expiring, approval-bound credentials; no HTTP secret readback."""
from dataclasses import dataclass, field
from datetime import datetime
import json
import hashlib
import hmac
import time
from cryptography.fernet import InvalidToken
from sqlalchemy import select, update

from .accounts import AccessDenied, audit
from .database import (users, system_controls, operation_controls, validation_authorizations as approvals,
    validation_credential_bundles as bundles)
from .key_management import mfa_cipher, mfa_keys_from_environment
from .migrations import require_current
from .persistence import conflict_insert
from .validation import AccessCheck
from .validation_approvals import ValidationApprovals, _authorization, _validate, _binding, plan_metadata


@dataclass(frozen=True)
class RuntimeCredentials:
    owner_id: str
    approval_id: str
    expires_at: int
    version_digest: str
    plan: AccessCheck = field(repr=False)
    owner_token: str = field(repr=False)
    peer_token: str = field(repr=False)


def research_keys_from_environment(environment):
    mapped = {}
    for suffix in ('KEY', 'KEYS'):
        name = 'CHOSENBBH_RESEARCH_ENCRYPTION_' + suffix
        if name in environment:
            mapped['CHOSENBBH_MFA_ENCRYPTION_' + suffix] = environment[name]
    try:
        keys = mfa_keys_from_environment(mapped)
    except RuntimeError:
        raise RuntimeError('Research credential key configuration is invalid') from None
    if not keys:
        raise RuntimeError('Research credential encryption must be securely configured')
    # Separate encryption domains; prevent accidental reuse of the live MFA key.
    mfa_values = []
    for name in ('CHOSENBBH_MFA_ENCRYPTION_KEY', 'CHOSENBBH_MFA_ENCRYPTION_KEYS'):
        value = environment.get(name)
        if isinstance(value, str):
            mfa_values.extend(key.strip() for key in value.split(','))
    if set(keys) & set(mfa_values):
        raise RuntimeError('Research credentials require encryption keys separate from MFA')
    return keys


def _tokens(owner, peer):
    if (owner == peer or any(not isinstance(value, str) or not 1 <= len(value) <= 4096
            or any(ord(c) <= 32 or ord(c) >= 127 for c in value) for value in (owner, peer))):
        raise AccessDenied('Distinct valid controlled-account credentials are required')


def _plan(row, owner_marker, peer_marker):
    data = row['plan']
    plan = AccessCheck(data['owner_url'], data['peer_url'], data['owner_account_reference'],
        data['peer_account_reference'], owner_marker, peer_marker, data['expected_isolation_reference'], True)
    if plan_metadata(plan) != data:
        raise AccessDenied('Credential markers differ from the approved plan')
    return plan


def _verify(row):
    authorization = _authorization(row)
    _validate(authorization, row['plan'])
    if _binding(authorization, row['plan']) != row['binding_sha256']:
        raise AccessDenied('Validation authorization binding differs')


class ValidationCredentials:
    def __init__(self, engine, keys):
        self.engine = engine
        self.cipher = mfa_cipher(keys)
        if self.cipher is None:
            raise RuntimeError('Research credential encryption must be securely configured')

    def provision(self, approver_id, approval_id, *, owner_token, peer_token,
                  owner_marker, peer_marker, expires_at, session_digest=None):
        require_current(self.engine)
        _tokens(owner_token, peer_token)
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
            raise AccessDenied('Credential expiry requires a timezone')
        expiry, now = int(expires_at.timestamp()), int(time.time())
        with self.engine.begin() as conn:
            candidate = conn.execute(select(approvals).where(approvals.c.id == approval_id,
                approvals.c.approved_by == approver_id)).mappings().first()
            if not candidate:
                raise AccessDenied('Validation authorization unavailable')
            # Queue publication locks controls before accounts and approvals.
            # Provisioning must follow the same order to avoid a lock cycle.
            conn.execute(conflict_insert(conn, operation_controls).values(owner_id=candidate['owner_id'],
                paused=False, daily_run_limit=10).on_conflict_do_nothing(index_elements=[operation_controls.c.owner_id]))
            conn.execute(update(operation_controls).where(operation_controls.c.owner_id == candidate['owner_id'])
                .values(daily_run_limit=operation_controls.c.daily_run_limit))
            accounts = {candidate['owner_id']:('owner', 'researcher'), approver_id:('owner',)}
            for account_id, roles in sorted(accounts.items()):
                if conn.execute(update(users).where(users.c.id == account_id, users.c.active.is_(True),
                        users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                    raise AccessDenied('Credential provisioning requires active authorized accounts')
            ValidationApprovals._session(conn, approver_id, session_digest)
            row = conn.execute(update(approvals).where(approvals.c.id == approval_id,
                approvals.c.approved_by == approver_id, approvals.c.active.is_(True),
                approvals.c.expires_at > int(time.time())).values(active=True).returning(*approvals.c)).mappings().first()
            if not row or not int(time.time()) < expiry <= row['expires_at']:
                raise AccessDenied('Credential expiry must be within active approval')
            _verify(row)
            from .scope_bindings import require
            require(conn, self.engine, row)
            _plan(row, owner_marker, peer_marker)
            payload = {'owner_id':row['owner_id'], 'approval_id':approval_id,
                'binding_sha256':row['binding_sha256'], 'expires_at':expiry,
                'owner_token':owner_token, 'peer_token':peer_token,
                'owner_marker_hex':owner_marker.hex(), 'peer_marker_hex':peer_marker.hex()}
            plaintext = json.dumps(payload).encode()
            if len(plaintext) > 16000:
                raise AccessDenied('Credential bundle exceeds supported limits')
            # Approval/account locks serialize mutations, including revocation.
            # Retry only after all current session/scope/expiry checks above.
            existing = conn.execute(select(bundles).where(
                bundles.c.authorization_id == approval_id,
                bundles.c.owner_id == row['owner_id'], bundles.c.active.is_(True),
                bundles.c.expires_at == expiry)).mappings().first()
            if existing and len(existing['secret_ciphertext']) <= 24000:
                try:
                    previous = self.cipher.decrypt(existing['secret_ciphertext'].encode())
                except InvalidToken:
                    previous = None
                if previous is not None and hmac.compare_digest(previous, plaintext):
                    return
            ciphertext = self.cipher.encrypt(plaintext).decode()
            if len(ciphertext) > 24000:
                raise AccessDenied('Credential bundle exceeds supported limits')
            conn.execute(conflict_insert(conn, bundles).values(authorization_id=approval_id,
                owner_id=row['owner_id'], secret_ciphertext=ciphertext, expires_at=expiry,
                active=True, updated_at=now).on_conflict_do_update(index_elements=[bundles.c.authorization_id],
                set_={'secret_ciphertext':ciphertext, 'expires_at':expiry, 'active':True, 'updated_at':now}))
            audit(conn, approver_id, 'validation_credentials_provisioned', approval_id)

    def load(self, owner_id, approval_id, *, expected_digest=None):
        """Worker-internal read, with live grant/account/expiry/pause/stop checks."""
        require_current(self.engine)
        now = int(time.time())
        with self.engine.connect() as conn:
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(system_controls.c.id == 'global')).scalar_one_or_none()
            controls = conn.execute(select(operation_controls).where(operation_controls.c.owner_id == owner_id)).mappings().first()
            row = conn.execute(select(approvals).where(approvals.c.id == approval_id,
                approvals.c.owner_id == owner_id, approvals.c.active.is_(True), approvals.c.expires_at > now)).mappings().first()
            secret = conn.execute(select(bundles).where(bundles.c.authorization_id == approval_id,
                bundles.c.owner_id == owner_id, bundles.c.active.is_(True), bundles.c.expires_at > now)).mappings().first()
            if stopped is not False or not controls or controls['paused'] or not row or not secret:
                raise AccessDenied('Validation credentials unavailable')
            for account_id, roles in ((owner_id, ('owner', 'researcher')), (row['approved_by'], ('owner',))):
                if not conn.execute(select(users.c.id).where(users.c.id == account_id,
                        users.c.active.is_(True), users.c.role.in_(roles))).first():
                    raise AccessDenied('Validation credentials unavailable')
            from .scope_bindings import require
            require(conn, self.engine, row)
        _verify(row)
        version = hashlib.sha256(secret['secret_ciphertext'].encode()).hexdigest()
        if expected_digest is not None and version != expected_digest:
            raise AccessDenied('Validation credentials changed during operation')
        try:
            raw = self.cipher.decrypt(secret['secret_ciphertext'].encode())
            if len(raw) > 16000:
                raise ValueError()
            payload = json.loads(raw)
            expected = {'owner_id', 'approval_id', 'binding_sha256', 'expires_at',
                'owner_token', 'peer_token', 'owner_marker_hex', 'peer_marker_hex'}
            if (not isinstance(payload, dict) or set(payload) != expected
                    or payload['owner_id'] != owner_id or payload['approval_id'] != approval_id
                    or payload['binding_sha256'] != row['binding_sha256']
                    or payload['expires_at'] != secret['expires_at'] or payload['expires_at'] > row['expires_at']):
                raise ValueError()
            _tokens(payload['owner_token'], payload['peer_token'])
            plan = _plan(row, bytes.fromhex(payload['owner_marker_hex']), bytes.fromhex(payload['peer_marker_hex']))
        except (InvalidToken, ValueError, TypeError, KeyError, UnicodeError):
            raise AccessDenied('Validation credential bundle is unusable') from None
        return RuntimeCredentials(owner_id, approval_id, payload['expires_at'], version, plan,
            payload['owner_token'], payload['peer_token'])

    def revoke(self, approver_id, approval_id, *, session_digest=None):
        with self.engine.begin() as conn:
            if conn.execute(update(users).where(users.c.id == approver_id,
                    users.c.active.is_(True), users.c.role == 'owner').values(active=True)).rowcount != 1:
                raise AccessDenied('Credential revocation requires the active approving owner')
            ValidationApprovals._session(conn, approver_id, session_digest)
            row = conn.execute(select(approvals.c.owner_id).where(approvals.c.id == approval_id,
                approvals.c.approved_by == approver_id)).first()
            if not row:
                raise AccessDenied('Validation authorization unavailable')
            if conn.execute(update(bundles).where(bundles.c.authorization_id == approval_id,
                    bundles.c.owner_id == row[0]).values(active=False)).rowcount != 1:
                raise AccessDenied('Validation credentials unavailable')
            audit(conn, approver_id, 'validation_credentials_revoked', approval_id)
