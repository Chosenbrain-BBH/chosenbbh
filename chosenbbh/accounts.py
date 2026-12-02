"""Invitation-only credentials and opaque, revocable, expiring sessions."""
import hashlib
import hmac
import secrets
import threading
import time
import uuid

from sqlalchemy import select, insert, update, delete, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.dialects.postgresql import insert as postgres_insert

from .database import (users, invitations, invitation_revocations, sessions,
    audit_events, login_limits, mfa_login_limits, mfa_sessions,
    system_controls, team_memberships)


class AccessDenied(ValueError):
    pass


_PASSWORD_WORK_SLOTS = threading.BoundedSemaphore(4)
_MAX_LOGIN_LIMIT_ROWS = 1000
_LOGIN_FAILURE_FLOOR_SECONDS = 1.0


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def normalize_email(value):
    value = value.strip().lower()
    if len(value) > 254 or value.count("@") != 1 or any(c.isspace() for c in value):
        raise ValueError("Invalid account email")
    local, domain = value.split("@")
    if not local or not domain or "." not in domain:
        raise ValueError("Invalid account email")
    return value


def password_hash(password):
    if not 12 <= len(password) <= 256:
        raise ValueError("Password must contain 12 to 256 characters")
    salt = secrets.token_hex(16)
    value = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600_000).hex()
    return f"pbkdf2_sha256$600000${salt}${value}"


def password_matches(password, encoded):
    if len(password) > 256:
        return False
    _, iterations, salt, expected = encoded.split("$")
    value = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations)).hex()
    return hmac.compare_digest(value, expected)


def audit(connection, actor, event, reference):
    connection.execute(insert(audit_events).values(id=str(uuid.uuid4()), actor_id=actor,
        event=event, reference=reference, created_at=int(time.time())))


def reserve_attempt(engine, identity, now, maximum=5):
    if type(identity) is not str or not 1 <= len(identity) <= 300:
        raise AccessDenied("Login unavailable; retry later")
    if type(maximum) is not int or not 1 <= maximum <= 1000:
        raise ValueError("Invalid login attempt limit")
    key = digest(identity)
    with engine.begin() as conn:
        # Serialize bounded-cache eviction so attacker-controlled source and
        # identity keys cannot turn the state cap into a global login outage.
        locked = conn.execute(update(system_controls).where(
            system_controls.c.id == "global").values(
                emergency_stopped=system_controls.c.emergency_stopped))
        if locked.rowcount != 1:
            raise RuntimeError("Login limiter state is unavailable")
        conn.execute(delete(login_limits).where(
            login_limits.c.window_start <= now - 900))
        existing = conn.execute(select(login_limits.c.key).where(
            login_limits.c.key == key)).first()
        if existing is None:
            count = conn.execute(select(func.count()).select_from(
                login_limits)).scalar_one()
            if count >= _MAX_LOGIN_LIMIT_ROWS:
                evicted = conn.execute(select(login_limits.c.key).order_by(
                    login_limits.c.window_start, login_limits.c.attempts,
                    login_limits.c.key).limit(32)).scalars().all()
                if not evicted:
                    raise AccessDenied("Login unavailable; retry later")
                conn.execute(delete(login_limits).where(
                    login_limits.c.key.in_(evicted)))
        dialect_insert = postgres_insert if engine.dialect.name == "postgresql" else sqlite_insert
        conn.execute(dialect_insert(login_limits).values(key=key, attempts=0, window_start=now)
            .on_conflict_do_nothing(index_elements=[login_limits.c.key]))
        reserved = conn.execute(update(login_limits).where(login_limits.c.key == key,
            login_limits.c.attempts < maximum).values(
                attempts=login_limits.c.attempts + 1))
        if reserved.rowcount != 1:
            raise AccessDenied("Login unavailable; retry later")


def reserve_mfa_attempt(engine, user_id, now, maximum=5):
    """Hard account-factor limit stored outside attacker-keyed cache state."""
    if type(user_id) is not str or len(user_id) != 36:
        raise AccessDenied("Login unavailable; retry later")
    with engine.begin() as conn:
        conn.execute(delete(mfa_login_limits).where(
            mfa_login_limits.c.window_start <= now - 900))
        dialect_insert = (postgres_insert if engine.dialect.name == "postgresql"
                          else sqlite_insert)
        conn.execute(dialect_insert(mfa_login_limits).values(
            user_id=user_id, attempts=0, window_start=now).on_conflict_do_nothing(
                index_elements=[mfa_login_limits.c.user_id]))
        reserved = conn.execute(update(mfa_login_limits).where(
            mfa_login_limits.c.user_id == user_id,
            mfa_login_limits.c.attempts < maximum).values(
                attempts=mfa_login_limits.c.attempts + 1))
        if reserved.rowcount != 1:
            raise AccessDenied("Login unavailable; retry later")


def record_failed_attempt(engine, identity, now):
    """Record an account-wide failure without creating an account lockout."""
    if type(identity) is not str or not 1 <= len(identity) <= 300:
        return 1
    key = digest(identity)
    with engine.begin() as conn:
        conn.execute(delete(login_limits).where(
            login_limits.c.window_start <= now - 900))
        existing = conn.execute(select(login_limits.c.key).where(
            login_limits.c.key == key)).first()
        if (existing is None and conn.execute(select(func.count()).select_from(
                login_limits)).scalar_one() >= _MAX_LOGIN_LIMIT_ROWS):
            return 1
        dialect_insert = (postgres_insert if engine.dialect.name == "postgresql"
                          else sqlite_insert)
        conn.execute(dialect_insert(login_limits).values(
            key=key, attempts=0, window_start=now).on_conflict_do_nothing(
                index_elements=[login_limits.c.key]))
        conn.execute(update(login_limits).where(
            login_limits.c.key == key,
            login_limits.c.attempts < 1000).values(
                attempts=login_limits.c.attempts + 1))
        return conn.execute(select(login_limits.c.attempts).where(
            login_limits.c.key == key)).scalar_one()


def delay_failed_attempt(engine, identity, now):
    attempts = record_failed_attempt(engine, identity, now)
    time.sleep(min(0.05 * attempts, 1.0))


def delay_login_failure(started_at):
    """Keep invalid primary-credential timing independent of account presence."""
    elapsed = max(0.0, time.monotonic() - started_at)
    time.sleep(max(0.0, _LOGIN_FAILURE_FLOOR_SECONDS - elapsed))


class Accounts:
    def __init__(self, engine, *, mfa_key=None, require_mfa=False):
        from .mfa import MultiFactor
        if require_mfa and not mfa_key:
            raise RuntimeError("MFA encryption key is required")
        self.engine = engine
        self.mfa = MultiFactor(engine, mfa_key)
        self.require_mfa = require_mfa
        self.dummy_hash = password_hash(secrets.token_urlsafe(32))

    def bootstrap_owner(self, email, password):
        """Trusted local provisioning only; intentionally unavailable through HTTP."""
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            conn.execute(insert(users).values(id=identifier, email=normalize_email(email),
                password_hash=password_hash(password), role="owner", active=True))
            audit(conn, identifier, "owner_provisioned", identifier)
        return identifier

    def invite(self, actor, email, role):
        if actor["role"] != "owner" or role not in {"researcher", "reviewer"}:
            raise AccessDenied("Only owners can invite researchers or reviewers")
        email = normalize_email(email)
        token = secrets.token_urlsafe(32)
        with self.engine.begin() as conn:
            if conn.execute(select(users.c.id).where(
                    users.c.email == email)).first() is not None:
                raise AccessDenied("An account already exists for this email")
            conn.execute(insert(invitations).values(digest=digest(token), email=email,
                role=role, expires_at=int(time.time()) + 86400, consumed=False, created_by=actor["id"]))
            audit(conn, actor["id"], "invitation_created", digest(token))
            from .team_notifications import record as notify_team
            notify_team(conn, actor["id"], kind="team_invitation_created",
                title="Team invitation created",
                body=f"{email} was invited as {role}.",
                reference=digest(token))
        return token

    def list_invitations(self, actor):
        if actor['role'] != 'owner':
            raise AccessDenied('Owner invitation history required')
        now = int(time.time())
        with self.engine.connect() as conn:
            rows = conn.execute(select(invitations, invitation_revocations.c.revoked_at)
                .outerjoin(invitation_revocations, invitations.c.digest == invitation_revocations.c.digest)
                .where(invitations.c.created_by == actor['id'])
                .order_by(invitations.c.expires_at.desc(), invitations.c.digest).limit(200)).mappings()
            return [{'id': row['digest'], 'email': row['email'], 'role': row['role'],
                     'expires_at': row['expires_at'], 'revoked_at': row['revoked_at'],
                     'status': 'revoked' if row['revoked_at'] is not None else 'accepted' if row['consumed']
                               else 'expired' if row['expires_at'] <= now else 'pending'} for row in rows]

    def revoke_invitation(self, actor, identifier):
        if actor['role'] != 'owner':
            raise AccessDenied('Owner invitation revocation required')
        with self.engine.begin() as conn:
            # Serialize against registration on the same invitation, including SQLite.
            locked = conn.execute(update(invitations).where(invitations.c.digest == identifier,
                invitations.c.created_by == actor['id']).values(consumed=invitations.c.consumed))
            if locked.rowcount != 1:
                raise AccessDenied('Invitation unavailable')
            invitation = conn.execute(select(invitations).where(invitations.c.digest == identifier)).mappings().one()
            previous = conn.execute(select(invitation_revocations).where(
                invitation_revocations.c.digest == identifier)).first()
            if previous:
                return
            revoked_at = int(time.time())
            conn.execute(insert(invitation_revocations).values(digest=identifier,
                revoked_by=actor['id'], revoked_at=revoked_at))
            if invitation['consumed']:
                membership = conn.execute(select(team_memberships).where(
                    team_memberships.c.invitation_digest == identifier,
                    team_memberships.c.owner_id == actor['id'],
                    team_memberships.c.active.is_(True))).mappings().first()
                if membership is None:
                    raise AccessDenied('Accepted team membership is unavailable')
                # Use the same user-then-membership lock order as team-scoped
                # reads and reviewer writes. Once revocation commits, an
                # already-running operation cannot pass a later live check.
                locked_user = conn.execute(select(users.c.id).where(
                    users.c.id == membership['user_id'],
                    users.c.active.is_(True)).with_for_update()).first()
                locked_membership = conn.execute(select(team_memberships.c.user_id).where(
                    team_memberships.c.user_id == membership['user_id'],
                    team_memberships.c.owner_id == actor['id'],
                    team_memberships.c.active.is_(True)).with_for_update()).first()
                if locked_user is None or locked_membership is None:
                    raise AccessDenied('Accepted team membership is unavailable')
                conn.execute(update(team_memberships).where(
                    team_memberships.c.user_id == membership['user_id'],
                    team_memberships.c.active.is_(True)).values(
                        active=False, revoked_at=revoked_at))
                conn.execute(update(users).where(
                    users.c.id == membership['user_id']).values(active=False))
                conn.execute(update(sessions).where(
                    sessions.c.user_id == membership['user_id']).values(revoked=True))
                audit(conn, actor['id'], 'team_member_revoked', membership['user_id'])
            audit(conn, actor['id'], 'invitation_revoked', identifier)

    def register(self, token, email, password):
        email = normalize_email(email)
        token_digest = digest(token)
        now = int(time.time())
        duplicate = False
        with self.engine.begin() as conn:
            available = conn.execute(select(invitations).where(invitations.c.digest == token_digest,
                invitations.c.email == email, invitations.c.consumed.is_(False),
                invitations.c.expires_at > now,
                ~select(invitation_revocations.c.digest).where(
                    invitation_revocations.c.digest == invitations.c.digest).exists())).first()
            if available and conn.execute(select(users.c.id).where(
                    users.c.email == email)).first() is not None:
                claimed = conn.execute(update(invitations).where(
                    invitations.c.digest == token_digest,
                    invitations.c.email == email,
                    invitations.c.consumed.is_(False),
                    invitations.c.expires_at > now).values(consumed=True))
                duplicate = claimed.rowcount == 1
        if not available:
            raise AccessDenied("Invitation is invalid or unavailable")
        if duplicate:
            raise AccessDenied("Invitation is invalid or unavailable")
        # Invalid attacker-selected invitation strings must not allocate durable
        # limiter rows. Only an existing, email-bound invitation reaches this
        # invitation-specific retry gate.
        reserve_attempt(self.engine, "registration:" + token_digest, now, 3)
        encoded = password_hash(password)
        identifier = str(uuid.uuid4())
        try:
            with self.engine.begin() as conn:
                # Lock before re-reading revocation after password hashing. Whichever
                # transaction acquires this invitation first determines acceptance.
                conn.execute(update(invitations).where(invitations.c.digest == token_digest)
                    .values(consumed=invitations.c.consumed))
                revoked = conn.execute(select(invitation_revocations.c.digest).where(
                    invitation_revocations.c.digest == token_digest)).first()
                if revoked:
                    raise AccessDenied("Invitation is invalid or unavailable")
                invitation = conn.execute(select(invitations).where(invitations.c.digest == token_digest)).mappings().first()
                if not invitation or invitation["email"] != email:
                    raise AccessDenied("Invitation is invalid or unavailable")
                claimed = conn.execute(update(invitations).where(invitations.c.digest == token_digest,
                    invitations.c.consumed.is_(False), invitations.c.expires_at > int(time.time())).values(consumed=True))
                if claimed.rowcount != 1:
                    raise AccessDenied("Invitation is invalid or unavailable")
                conn.execute(insert(users).values(id=identifier, email=email, password_hash=encoded,
                    role=invitation["role"], active=True))
                conn.execute(insert(team_memberships).values(user_id=identifier,
                    owner_id=invitation['created_by'], invitation_digest=token_digest,
                    active=True, created_at=int(time.time()), revoked_at=None))
                audit(conn, identifier, "invitation_accepted", token_digest)
                from .team_notifications import record as notify_team
                notify_team(conn, invitation["created_by"], kind="team_member_joined",
                    title="Team member joined",
                    body=f"{email} joined as {invitation['role']}.",
                    reference=identifier)
        except IntegrityError as exc:
            with self.engine.begin() as conn:
                if conn.execute(select(users.c.id).where(
                        users.c.email == email)).first() is not None:
                    conn.execute(update(invitations).where(
                        invitations.c.digest == token_digest,
                        invitations.c.email == email,
                        invitations.c.consumed.is_(False)).values(consumed=True))
            raise AccessDenied("Invitation is invalid or unavailable") from exc
        return identifier

    def login(self, email, password, otp=None, recovery_code=None, *, source=None):
        started_at = time.monotonic()
        email = normalize_email(email)
        now = int(time.time())
        source = source.strip().lower() if isinstance(source, str) else "direct"
        if not source or len(source) > 200 or any(char.isspace() for char in source):
            source = "unknown"
        source_key = "source:" + source
        identity_key = "source-identity:" + source + ":" + email
        account_key = "account:" + email
        reserve_attempt(self.engine, source_key, now, 20)
        # Bind the narrow account bucket to the request source. A remote caller
        # cannot lock the owner out from every other network merely by knowing
        # the normalized email address.
        reserve_attempt(self.engine, identity_key, now, 5)
        with self.engine.connect() as conn:
            user = conn.execute(select(users).where(users.c.email == email)).mappings().first()
        if not _PASSWORD_WORK_SLOTS.acquire(blocking=False):
            raise AccessDenied("Login unavailable; retry later")
        try:
            valid = password_matches(
                password, user["password_hash"] if user else self.dummy_hash)
        finally:
            _PASSWORD_WORK_SLOTS.release()
        if not user or not valid or not user["active"]:
            if user:
                record_failed_attempt(self.engine, account_key, now)
            # Missing identities already consumed the same PBKDF2 and
            # source-bound gates. A fixed total floor hides the database lookup
            # result without allocating an account-wide row for invented email.
            delay_login_failure(started_at)
            raise AccessDenied("Invalid credentials")
        token = secrets.token_urlsafe(32)
        try:
            with self.engine.begin() as conn:
                if conn.execute(update(users).where(users.c.id == user["id"], users.c.active.is_(True)).values(active=True)).rowcount != 1:
                    raise AccessDenied("Invalid credentials")
                mfa_enabled = self.mfa.enabled(conn, user["id"])
            # A correct primary password must not create an unbounded OTP oracle
            # when the caller rotates real source addresses. This account-wide
            # factor gate is reached only after password verification, so knowing
            # an email address alone cannot lock an account out.
            if mfa_enabled:
                reserve_mfa_attempt(self.engine, user["id"], now, 5)
            with self.engine.begin() as conn:
                if conn.execute(update(users).where(users.c.id == user["id"],
                        users.c.active.is_(True)).values(active=True)).rowcount != 1:
                    raise AccessDenied("Invalid credentials")
                verified = self.mfa.consume(conn, user["id"], otp, now,
                                            recovery_code=recovery_code)
                # This successful request should not count against the shared source
                # ceiling, but it must not erase failures against other accounts.
                conn.execute(update(login_limits).where(
                    login_limits.c.key == digest(source_key),
                    login_limits.c.attempts > 0).values(
                        attempts=login_limits.c.attempts - 1))
                conn.execute(delete(login_limits).where(
                    login_limits.c.key == digest(identity_key)))
                if verified or (not self.require_mfa and not mfa_enabled):
                    conn.execute(delete(login_limits).where(
                        login_limits.c.key == digest(account_key)))
                if verified:
                    conn.execute(delete(mfa_login_limits).where(
                        mfa_login_limits.c.user_id == user["id"]))
                lifetime = 600 if self.require_mfa and not verified else 3600
                conn.execute(insert(sessions).values(digest=digest(token), user_id=user["id"],
                    expires_at=now + lifetime, revoked=False))
                if verified:
                    conn.execute(insert(mfa_sessions).values(
                        session_digest=digest(token), verified_at=now))
                audit(conn, user["id"], "session_created", digest(token))
        except AccessDenied:
            delay_failed_attempt(self.engine, account_key, now)
            raise
        return token

    def provision_private_device(self, owner_id, *, lifetime_seconds=7776000):
        """Trusted operator-only device provisioning; never an anonymous HTTP grant."""
        if type(lifetime_seconds) is not int or not 3600 <= lifetime_seconds <= 7776000:
            raise ValueError('Device access must expire within ninety days')
        if self.require_mfa:
            raise AccessDenied('Device access cannot bypass the authentication policy')
        now = int(time.time())
        token = secrets.token_urlsafe(32)
        with self.engine.begin() as conn:
            if conn.execute(update(users).where(users.c.id == owner_id,
                    users.c.role == 'owner', users.c.active.is_(True)).values(active=True)).rowcount != 1:
                raise AccessDenied('Private device requires an active owner')
            if self.mfa.enabled(conn, owner_id):
                raise AccessDenied('Device access cannot bypass enrolled MFA')
            conn.execute(insert(sessions).values(digest=digest(token), user_id=owner_id,
                expires_at=now + lifetime_seconds, revoked=False))
            audit(conn, owner_id, 'private_device_access_created', digest(token))
        return {'token': token, 'expires_at': now + lifetime_seconds}

    def authenticate(self, token, *, allow_enrollment=False):
        with self.engine.connect() as conn:
            row = conn.execute(select(users).join(sessions, users.c.id == sessions.c.user_id).where(
                sessions.c.digest == digest(token), sessions.c.revoked.is_(False),
                sessions.c.expires_at > int(time.time()), users.c.active.is_(True))).mappings().first()
            if row:
                enabled = self.mfa.enabled(conn, row["id"])
                verified = conn.execute(select(mfa_sessions.c.session_digest).where(
                    mfa_sessions.c.session_digest == digest(token))).first()
                if (enabled and not verified) or (self.require_mfa and not enabled and not allow_enrollment):
                    raise AccessDenied("MFA enrollment or verification required")
        if not row:
            raise AccessDenied("Session is invalid or expired")
        return {"id": row["id"], "email": row["email"], "role": row["role"]}

    def logout(self, token, actor, *, installation_id=None):
        with self.engine.begin() as conn:
            if installation_id is not None:
                from .notifications import disable_installation
                disable_installation(conn, actor['id'], installation_id)
            conn.execute(update(sessions).where(sessions.c.digest == digest(token),
                sessions.c.user_id == actor["id"]).values(revoked=True))
            audit(conn, actor["id"], "session_revoked", digest(token))
