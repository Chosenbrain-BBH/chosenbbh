"""Encrypted TOTP enrollment, bounded verification, and atomic replay rejection."""
import json
import time
import secrets
import pyotp
from cryptography.fernet import InvalidToken
from sqlalchemy import select, update, insert, delete, func
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from .accounts import AccessDenied, audit, password_matches, reserve_attempt, digest
from .key_management import mfa_cipher
from .database import account_mfa, sessions, users, mfa_recovery_codes, mfa_replacements, mfa_sessions


class MultiFactor:
    def __init__(self, engine, key=None):
        self.engine = engine
        self.cipher = mfa_cipher(key)

    def enabled(self, conn, user_id):
        return bool(conn.execute(select(account_mfa.c.user_id).where(
            account_mfa.c.user_id == user_id, account_mfa.c.enabled.is_(True))).first())

    def _secret(self, row):
        if not self.cipher:
            raise AccessDenied("MFA configuration unavailable")
        try:
            value = json.loads(self.cipher.decrypt(row["secret_ciphertext"].encode()))
            if value["user_id"] != row["user_id"]:
                raise ValueError("account mismatch")
            return value["secret"]
        except (InvalidToken, ValueError, KeyError, TypeError):
            raise AccessDenied("MFA configuration unavailable")

    def _step(self, secret, code, now):
        if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdecimal():
            return None
        totp = pyotp.TOTP(secret)
        for step in [now // 30, now // 30 - 1, now // 30 + 1]:
            if pyotp.utils.strings_equal(totp.at(step * 30), code):
                return step
        return None

    def consume(self, conn, user_id, code, now, recovery_code=None):
        row = conn.execute(select(account_mfa).where(account_mfa.c.user_id == user_id,
            account_mfa.c.enabled.is_(True))).mappings().first()
        if not row:
            return False
        if recovery_code is not None:
            if code is not None or not isinstance(recovery_code, str) or not 20 <= len(recovery_code) <= 128:
                raise AccessDenied("Invalid credentials")
            claimed = conn.execute(update(mfa_recovery_codes).where(
                mfa_recovery_codes.c.digest == digest(user_id + ":" + recovery_code),
                mfa_recovery_codes.c.user_id == user_id, mfa_recovery_codes.c.used_at.is_(None)).values(used_at=now))
            if claimed.rowcount != 1:
                raise AccessDenied("Invalid credentials")
            audit(conn, user_id, "mfa_recovery_code_consumed", user_id)
            return True
        step = self._step(self._secret(row), code, now)
        if step is None or step <= row["last_step"]:
            raise AccessDenied("Invalid credentials")
        claimed = conn.execute(update(account_mfa).where(account_mfa.c.user_id == user_id,
            account_mfa.c.enabled.is_(True), account_mfa.c.last_step < step,
            account_mfa.c.secret_ciphertext == row["secret_ciphertext"]).values(last_step=step))
        if claimed.rowcount != 1:
            raise AccessDenied("Invalid credentials")
        return True

    def start(self, actor, password):
        if not self.cipher:
            raise AccessDenied("MFA configuration unavailable")
        now = int(time.time())
        reserve_attempt(self.engine, actor["email"] + ":mfa-enrollment", now)
        with self.engine.begin() as conn:
            locked = conn.execute(update(users).where(users.c.id == actor["id"],
                users.c.active.is_(True)).values(active=True))
            user = conn.execute(select(users).where(users.c.id == actor["id"])).mappings().first()
            if locked.rowcount != 1 or not user or not password_matches(password, user["password_hash"]):
                raise AccessDenied("Enrollment unavailable")
            if self.enabled(conn, actor["id"]):
                raise AccessDenied("MFA is already enabled")
            secret = pyotp.random_base32()
            encrypted = self.cipher.encrypt(json.dumps({"user_id":actor["id"],"secret":secret}).encode()).decode()
            dialect_insert = postgres_insert if conn.dialect.name == "postgresql" else sqlite_insert
            conn.execute(dialect_insert(account_mfa).values(user_id=actor["id"], secret_ciphertext=encrypted,
                enabled=False, enrollment_expires_at=now + 600, last_step=-1).on_conflict_do_update(
                index_elements=[account_mfa.c.user_id], set_={"secret_ciphertext":encrypted,
                    "enrollment_expires_at":now + 600, "last_step":-1}))
            audit(conn, actor["id"], "mfa_enrollment_started", actor["id"])
        return {"secret":secret, "provisioning_uri":pyotp.TOTP(secret).provisioning_uri(
            name=actor["email"], issuer_name="chosenbbh"), "expires_in":600}

    def confirm(self, actor, code):
        now = int(time.time())
        reserve_attempt(self.engine, actor["email"] + ":mfa-enrollment", now)
        with self.engine.begin() as conn:
            locked = conn.execute(update(users).where(users.c.id == actor["id"],
                users.c.active.is_(True)).values(active=True))
            if locked.rowcount != 1:
                raise AccessDenied("Enrollment unavailable")
            row = conn.execute(select(account_mfa).where(account_mfa.c.user_id == actor["id"],
                account_mfa.c.enabled.is_(False), account_mfa.c.enrollment_expires_at > now)).mappings().first()
            if not row:
                raise AccessDenied("Enrollment unavailable")
            step = self._step(self._secret(row), code, now)
            if step is None:
                raise AccessDenied("Enrollment unavailable")
            conn.execute(update(account_mfa).where(account_mfa.c.user_id == actor["id"]).values(
                enabled=True, last_step=step, enrollment_expires_at=0))
            conn.execute(update(sessions).where(sessions.c.user_id == actor["id"]).values(revoked=True))
            codes = self._new_recovery_codes(conn, actor["id"])
            audit(conn, actor["id"], "mfa_enabled_sessions_revoked", actor["id"])
        return {"recovery_codes":codes}

    def _new_recovery_codes(self, conn, user_id):
        codes = [secrets.token_urlsafe(24) for _ in range(10)]
        conn.execute(delete(mfa_recovery_codes).where(mfa_recovery_codes.c.user_id == user_id))
        conn.execute(insert(mfa_recovery_codes), [
            {"digest":digest(user_id + ":" + code), "user_id":user_id, "used_at":None} for code in codes])
        return codes

    def recovery_remaining(self, conn, user_id):
        return conn.execute(select(func.count()).select_from(mfa_recovery_codes).where(
            mfa_recovery_codes.c.user_id == user_id, mfa_recovery_codes.c.used_at.is_(None))).scalar_one()

    def _verified_session(self, conn, user_id, token, now):
        valid = conn.execute(select(sessions.c.digest).join(mfa_sessions,
            mfa_sessions.c.session_digest == sessions.c.digest).where(sessions.c.digest == digest(token),
            sessions.c.user_id == user_id, sessions.c.revoked.is_(False), sessions.c.expires_at > now)).first()
        if not valid:
            raise AccessDenied("Verified session required")

    def start_replacement(self, actor, password, token, otp=None, recovery_code=None):
        if not self.cipher:
            raise AccessDenied("MFA configuration unavailable")
        now = int(time.time())
        reserve_attempt(self.engine, actor["email"] + ":mfa-replacement", now)
        with self.engine.begin() as conn:
            locked = conn.execute(update(users).where(users.c.id == actor["id"], users.c.active.is_(True)).values(active=True))
            user = conn.execute(select(users).where(users.c.id == actor["id"])).mappings().first()
            if locked.rowcount != 1 or not password_matches(password, user["password_hash"]):
                raise AccessDenied("Replacement unavailable")
            self._verified_session(conn, actor["id"], token, now)
            if not self.consume(conn, actor["id"], otp, now, recovery_code):
                raise AccessDenied("Replacement unavailable")
            current = conn.execute(select(account_mfa).where(account_mfa.c.user_id == actor["id"])).mappings().one()
            secret = pyotp.random_base32()
            encrypted = self.cipher.encrypt(json.dumps({"user_id":actor["id"],"secret":secret}).encode()).decode()
            values = {"secret_ciphertext":encrypted, "original_ciphertext_sha256":digest(current["secret_ciphertext"]),
                      "expires_at":now+600}
            dialect_insert = postgres_insert if conn.dialect.name == "postgresql" else sqlite_insert
            conn.execute(dialect_insert(mfa_replacements).values(user_id=actor["id"], **values)
                .on_conflict_do_update(index_elements=[mfa_replacements.c.user_id], set_=values))
            audit(conn, actor["id"], "mfa_replacement_started", actor["id"])
        return {"secret":secret, "provisioning_uri":pyotp.TOTP(secret).provisioning_uri(
            name=actor["email"], issuer_name="chosenbbh"), "expires_in":600}

    def confirm_replacement(self, actor, token, otp):
        now = int(time.time())
        reserve_attempt(self.engine, actor["email"] + ":mfa-replacement", now)
        with self.engine.begin() as conn:
            locked = conn.execute(update(users).where(users.c.id == actor["id"], users.c.active.is_(True)).values(active=True))
            if locked.rowcount != 1:
                raise AccessDenied("Replacement unavailable")
            self._verified_session(conn, actor["id"], token, now)
            pending = conn.execute(select(mfa_replacements).where(mfa_replacements.c.user_id == actor["id"],
                mfa_replacements.c.expires_at > now)).mappings().first()
            current = conn.execute(select(account_mfa).where(account_mfa.c.user_id == actor["id"],
                account_mfa.c.enabled.is_(True))).mappings().first()
            if not pending or not current or pending["original_ciphertext_sha256"] != digest(current["secret_ciphertext"]):
                raise AccessDenied("Replacement unavailable")
            step = self._step(self._secret(pending), otp, now)
            if step is None:
                raise AccessDenied("Replacement unavailable")
            conn.execute(update(account_mfa).where(account_mfa.c.user_id == actor["id"]).values(
                secret_ciphertext=pending["secret_ciphertext"], last_step=step, enrollment_expires_at=0))
            conn.execute(delete(mfa_replacements).where(mfa_replacements.c.user_id == actor["id"]))
            codes = self._new_recovery_codes(conn, actor["id"])
            conn.execute(update(sessions).where(sessions.c.user_id == actor["id"]).values(revoked=True))
            audit(conn, actor["id"], "mfa_replaced_sessions_revoked", actor["id"])
        return {"recovery_codes":codes}
