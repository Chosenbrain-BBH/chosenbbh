"""Owner-operated MFA key rotation; secret values never enter command arguments."""
from cryptography.fernet import Fernet, MultiFernet, InvalidToken
from sqlalchemy import select, update
from .accounts import AccessDenied, audit, digest
from .database import account_mfa, mfa_replacements, users, system_controls
from .migrations import require_current


def mfa_keys_from_environment(environment):
    ring = environment.get('CHOSENBBH_MFA_ENCRYPTION_KEYS')
    single = environment.get('CHOSENBBH_MFA_ENCRYPTION_KEY')
    if ring is not None and single is not None:
        raise RuntimeError('Configure one MFA key setting, not both')
    configured = ring if ring is not None else single
    if configured is None:
        return None
    if not isinstance(configured, str):
        raise RuntimeError('MFA encryption key configuration is invalid')
    keys = [key.strip() for key in configured.split(',')]
    try:
        if not 1 <= len(keys) <= 5 or (ring is None and len(keys) != 1) or len(set(keys)) != len(keys) or any(not key for key in keys):
            raise ValueError('Invalid key ring')
        for key in keys:
            Fernet(key.encode())
    except (ValueError, TypeError):
        raise RuntimeError('MFA encryption key configuration is invalid') from None
    return keys


def mfa_cipher(key):
    if not key:
        return None
    keys = key if isinstance(key, (list, tuple)) else [key]
    if not 1 <= len(keys) <= 5:
        raise ValueError('Invalid MFA key ring')
    return MultiFernet([Fernet(value.encode() if isinstance(value,str) else value) for value in keys])


def rotate_mfa_secrets(engine, approver_id, keys):
    """Rewrap all secrets atomically while keeping factors, expiry and replay state."""
    require_current(engine)
    cipher = mfa_cipher(keys)
    if cipher is None:
        raise RuntimeError('MFA keys must be securely configured')
    # Import after module initialization because MFA and accounts share helpers.
    from .mfa import MultiFactor
    verifier = MultiFactor(engine, keys)
    with engine.begin() as conn:
        owner = conn.execute(select(users.c.id).where(users.c.id == approver_id,
            users.c.active.is_(True), users.c.role == 'owner')).first()
        if not owner:
            raise AccessDenied('MFA key rotation requires an active owner')
        locked = conn.execute(update(system_controls).where(system_controls.c.id == 'global',
            system_controls.c.emergency_stopped.is_(True)).values(emergency_stopped=True))
        if locked.rowcount != 1:
            raise AccessDenied('MFA key rotation requires the global emergency stop')
        # Serialize with login/enrollment/replacement without altering account state.
        conn.execute(update(users).values(active=users.c.active))
        rows = conn.execute(select(account_mfa).order_by(account_mfa.c.enabled.desc(), account_mfa.c.user_id)).mappings().all()
        replacements = {row['user_id']:row for row in conn.execute(select(mfa_replacements)).mappings()}
        if set(replacements) - {row['user_id'] for row in rows}:
            raise RuntimeError('MFA replacement state is inconsistent')
        rotated = 0
        for row in rows:
            verifier._secret(row)  # Account binding must survive re-encryption.
            try:
                encrypted = cipher.rotate(row['secret_ciphertext'].encode()).decode()
                pending = replacements.get(row['user_id'])
                if pending:
                    if pending['original_ciphertext_sha256'] != digest(row['secret_ciphertext']):
                        raise RuntimeError('MFA replacement state is inconsistent')
                    verifier._secret(pending)
                    pending_encrypted = cipher.rotate(pending['secret_ciphertext'].encode()).decode()
                    conn.execute(update(mfa_replacements).where(mfa_replacements.c.user_id == row['user_id']).values(
                        secret_ciphertext=pending_encrypted, original_ciphertext_sha256=digest(encrypted)))
            except InvalidToken:
                raise AccessDenied('MFA key rotation cannot decrypt every secret') from None
            conn.execute(update(account_mfa).where(account_mfa.c.user_id == row['user_id']).values(secret_ciphertext=encrypted))
            rotated += 1
        audit(conn, approver_id, 'mfa_encryption_keys_rotated', 'global')
    return {'accounts_rotated':rotated, 'pending_replacements_rotated':len(replacements), 'emergency_stopped':True}
