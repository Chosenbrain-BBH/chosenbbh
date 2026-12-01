"""Private, explicit owner method review for one current HackerOne web asset.

This is a planning-policy record, not a testing authorization or scanner grant.
Only an authenticated owner action can create or revoke it. The current retained
program, complete rules, exclusions, exact target and source freshness are
rechecked on every read. There is no API, network or scanner call here.
"""

from __future__ import annotations

from dataclasses import asdict
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import uuid

from sqlalchemy import select, update

from .accounts import AccessDenied, audit
from .database import (users, sessions, account_mfa, mfa_sessions,
                       audit_events, opportunity_reviews as reviews,
                       opportunity_review_heads as review_heads)
from .discovery_access import _digest, _now_ms
from .hackerone_discovery import _identifier
from .hackerone_scope_matching import require_asset
from .inventory_retention import check as check_retention
from .opportunities import _freshness, _integrity, DEFAULT_MAX_AGE_SECONDS
from .opportunity_review import OpportunityReview
from .scanner_hackerone_opportunity import (
    TrustedHackerOneMethodReview, _method_matches,
)
from .scanner_job_intake import _exact_web_url, _id


PROFILE = "hackerone-exact-method-review-v1"
_APPROVAL_EVENT = "scanner_method_review_approved"
_REVOCATION_EVENT = "scanner_method_review_revoked"
MAX_RECORD_BYTES = 16 * 1024
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
_REVIEW_FIELDS = frozenset(TrustedHackerOneMethodReview.__dataclass_fields__)
_BODY_FIELDS = frozenset({"profile", "identity_sha256", "method_review",
                          "approved_by", "approval_id", "approved_at",
                          "revoked_at"})


class HackerOneMethodReviewHeld(ValueError):
    """The private approval or its current reviewed program cannot be trusted."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise HackerOneMethodReviewHeld("Duplicate method-review field")
        result[key] = value
    return result


def _identity(owner_id: str, platform: str, program_id: str,
              target_url: str) -> str:
    try:
        _identifier(program_id)
    except (TypeError, ValueError) as exc:
        raise HackerOneMethodReviewHeld("Exact program identity required") from exc
    if (not _id(owner_id) or platform != "hackerone"
            or not _exact_web_url(target_url)):
        raise HackerOneMethodReviewHeld("Exact HTTPS method-review identity required")
    return hashlib.sha256(_canonical({"owner_id": owner_id,
        "platform": platform, "program_id": program_id,
        "target_url": target_url})).hexdigest()


def _key(value: bytes) -> bytes:
    if type(value) is not bytes or len(value) != 32:
        raise HackerOneMethodReviewHeld("Separate 32-byte review key required")
    return value


def _methods(value: object) -> tuple[str, ...]:
    if (type(value) is not tuple or not 1 <= len(value) <= 7
            or len(set(value)) != len(value)
            or any(type(item) is not str or item not in _METHODS
                   for item in value)):
        raise HackerOneMethodReviewHeld("Explicit bounded HTTP methods required")
    return value


def _session(conn, approver_id: str, session_digest: str, *,
             require_mfa: bool = False) -> None:
    if (not _id(approver_id) or type(session_digest) is not str
            or _HEX.fullmatch(session_digest) is None):
        raise HackerOneMethodReviewHeld("Authenticated owner session required")
    owner = conn.execute(update(users).where(users.c.id == approver_id,
        users.c.role == "owner", users.c.active.is_(True)).values(
        active=users.c.active))
    if owner.rowcount != 1:
        raise HackerOneMethodReviewHeld("Active owner approver required")
    valid = conn.execute(update(sessions).where(
        sessions.c.digest == session_digest,
        sessions.c.user_id == approver_id,
        sessions.c.revoked.is_(False),
        sessions.c.expires_at > _now_ms(conn) // 1000).values(
        expires_at=sessions.c.expires_at))
    if valid.rowcount != 1:
        raise HackerOneMethodReviewHeld("Authenticated owner session required")
    enrolled = conn.execute(select(account_mfa.c.user_id).where(
        account_mfa.c.user_id == approver_id,
        account_mfa.c.enabled.is_(True))).first()
    if require_mfa and enrolled is None:
        raise HackerOneMethodReviewHeld("MFA enrollment required")
    if enrolled is not None and conn.execute(select(
            mfa_sessions.c.session_digest).where(
            mfa_sessions.c.session_digest == session_digest)).first() is None:
        raise HackerOneMethodReviewHeld("MFA-verified owner session required")


def _receipt(conn, owner_id: str, approval_id: str) -> bool:
    """A separate DB receipt prevents replay of an old signed approval file."""
    approved = conn.execute(select(audit_events.c.id).where(
        audit_events.c.actor_id == owner_id,
        audit_events.c.event == _APPROVAL_EVENT,
        audit_events.c.reference == approval_id)).first()
    revoked = conn.execute(select(audit_events.c.id).where(
        audit_events.c.actor_id == owner_id,
        audit_events.c.event == _REVOCATION_EVENT,
        audit_events.c.reference == approval_id)).first()
    if approved is None:
        raise HackerOneMethodReviewHeld("Approval receipt unavailable")
    return revoked is None


def _current(conn, service: OpportunityReview, owner_id: str,
             program_id: str, target_url: str, selected_scope_id: str,
             reviewed_methods: tuple[str, ...], expiry: int | None = None,
             method: TrustedHackerOneMethodReview | None = None
             ) -> TrustedHackerOneMethodReview:
    """Read all relevant provenance in one DB transaction and bind it exactly."""
    actor = {"id": owner_id, "role": "owner"}
    service._actor(conn, actor)
    retention = check_retention(conn, owner_id, required=True)
    program = service.inventory._program(conn, owner_id, program_id)
    catalog = service.inventory._head(conn, owner_id)
    if catalog is None or program["snapshot_id"] is None:
        raise HackerOneMethodReviewHeld("Current program inventory unavailable")
    snapshot = service._snapshot(conn, actor, program_id, program["snapshot_id"])
    context = service._context(conn, actor, program_id, snapshot)
    row = conn.execute(select(reviews).join(review_heads,
        review_heads.c.review_id == reviews.c.id).where(
        review_heads.c.owner_id == owner_id,
        review_heads.c.platform_id == program_id,
        reviews.c.owner_id == owner_id,
        reviews.c.platform_id == program_id)).mappings().first()
    if row is None:
        raise HackerOneMethodReviewHeld("Current complete planning review unavailable")
    review = _integrity(dict(row))
    payload = review["payload"]
    now = _now_ms(conn) // 1000
    inputs = {key: payload.get(key) for key in (
        "snapshot_id", "decision", "scope_ids", "rationale",
        "policy_reference", "core_platform_policy_reference",
        "policy_and_restrictions_reviewed", "scope_rules")}
    if (not context["current"] or not context["recent"]
            or snapshot["payload"]["program"].get("submission_state") != "open"
            or payload.get("version") != "program-planning-assessment-v2"
            or review["input_sha256"] != _digest(inputs)
            or review["active"] is not True
            or type(payload.get("expires_at")) is not int
            or payload["expires_at"] <= now
            or payload.get("decision") != "consider_for_planning"
            or payload.get("policy_and_restrictions_reviewed") is not True
            or payload.get("testing_authorized") is not False
            or payload.get("submission_authorized") is not False
            or payload.get("inventory_context_sha256") != context["sha256"]
            or type(payload.get("scope_rules")) is not dict):
        raise HackerOneMethodReviewHeld("Planning review is stale or incomplete")
    rules = payload["scope_rules"]
    try:
        require_asset(target_url, selected_scope_id, context["scopes"],
                      rules, payload["scope_ids"])
    except (AccessDenied, TypeError, ValueError, KeyError) as exc:
        raise HackerOneMethodReviewHeld("Exact target is outside reviewed scope") from exc
    selected = [scope for scope in context["scopes"]
                if scope["platform_id"] == selected_scope_id]
    if (len(selected) != 1
            or type(payload.get("selected_scope_sha256")) is not dict
            or payload["selected_scope_sha256"].get(selected_scope_id) !=
                _digest(selected[0])):
        raise HackerOneMethodReviewHeld("Selected scope binding differs")
    policy = snapshot["payload"]["program"].get("policy")
    if type(policy) is not str or not policy or len(policy) > 262144:
        raise HackerOneMethodReviewHeld("Complete retained policy unavailable")
    catalog_age = _freshness(conn, owner_id, catalog, now,
                             DEFAULT_MAX_AGE_SECONDS)
    snapshot_age = _freshness(conn, owner_id, snapshot, now,
                              DEFAULT_MAX_AGE_SECONDS)
    if (catalog_age["status"] != "recently_collected"
            or snapshot_age["status"] != "recently_collected"
            or type(retention.get("expires_at_ms")) is not int):
        raise HackerOneMethodReviewHeld("Source freshness unavailable")
    observed_at = min(catalog_age["oldest_collected_at"],
                      snapshot_age["oldest_collected_at"])
    upper = min(payload["expires_at"],
                retention["expires_at_ms"] // 1000,
                observed_at + DEFAULT_MAX_AGE_SECONDS)
    if not observed_at <= now < upper:
        raise HackerOneMethodReviewHeld("Source or review expired")
    if method is None:
        if type(expiry) is not int or not now < expiry:
            raise HackerOneMethodReviewHeld("Explicit future review expiry required")
        method = TrustedHackerOneMethodReview(
            owner_id=owner_id, platform="hackerone", program_id=program_id,
            review_id=review["id"],
            review_payload_sha256=review["payload_sha256"],
            inventory_context_sha256=context["sha256"],
            scope_rules_sha256=_digest(rules),
            exclusion_context_sha256=_digest(context["exclusions"]),
            policy_sha256=hashlib.sha256(policy.encode("utf-8")).hexdigest(),
            selected_scope_id=selected_scope_id, target_url=target_url,
            reviewed_methods=reviewed_methods, reviewed_at=now,
            expires_at=min(expiry, upper), active=True,
            core_platform_restrictions_reviewed=True)
    if (not _method_matches(method, owner_id=owner_id,
            program_id=program_id, review=review, context=context,
            rules_sha256=_digest(rules),
            exclusions_sha256=_digest(context["exclusions"]),
            policy_sha256=hashlib.sha256(policy.encode("utf-8")).hexdigest(),
            target_url=target_url, now=now)
            or method.selected_scope_id != selected_scope_id
            or method.reviewed_methods != reviewed_methods
            or method.expires_at > upper):
        raise HackerOneMethodReviewHeld("Method review differs from current source")
    return method


def _parse_method(value: object) -> TrustedHackerOneMethodReview:
    if type(value) is not dict or set(value) != _REVIEW_FIELDS:
        raise HackerOneMethodReviewHeld("Method-review fields differ")
    raw = dict(value)
    if type(raw["reviewed_methods"]) is not list:
        raise HackerOneMethodReviewHeld("Method-review methods differ")
    raw["reviewed_methods"] = tuple(raw["reviewed_methods"])
    try:
        method = TrustedHackerOneMethodReview(**raw)
    except TypeError as exc:
        raise HackerOneMethodReviewHeld("Method-review fields differ") from exc
    if (_serialize_method(method) != value
            or _methods(method.reviewed_methods) != method.reviewed_methods):
        raise HackerOneMethodReviewHeld("Method-review serialization differs")
    return method


def _serialize_method(method: TrustedHackerOneMethodReview) -> dict:
    result = asdict(method)
    result["reviewed_methods"] = list(method.reviewed_methods)
    return result


class PrivateHackerOneMethodReviewStore:
    """Durable signed approval, with a separate owner session to create it."""

    def __init__(self, engine, root: Path, *, trust_key: bytes,
                 require_mfa: bool = False):
        if type(require_mfa) is not bool:
            raise HackerOneMethodReviewHeld("Explicit MFA policy required")
        if not isinstance(root, Path) or not root.is_absolute() or root.is_symlink():
            raise HackerOneMethodReviewHeld("Absolute private review root required")
        try:
            info = root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or root.resolve(strict=True) != root):
                raise HackerOneMethodReviewHeld("Owner-private review root required")
        except OSError as exc:
            raise HackerOneMethodReviewHeld("Private review root unavailable") from exc
        self.engine = engine
        self.root = root
        self.key = _key(trust_key)
        self.require_mfa = require_mfa
        self._root_identity = (info.st_dev, info.st_ino)
        self._service = OpportunityReview(engine)

    def _directory(self) -> int:
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY |
                         getattr(os, "O_NOFOLLOW", 0))
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or (info.st_dev, info.st_ino) != self._root_identity):
                os.close(fd)
                raise HackerOneMethodReviewHeld("Private review root changed")
            return fd
        except OSError as exc:
            raise HackerOneMethodReviewHeld("Private review root unavailable") from exc

    @staticmethod
    def _private_file(fd: int) -> os.stat_result:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or not 1 <= info.st_size <= MAX_RECORD_BYTES):
            raise HackerOneMethodReviewHeld("Review file is not owner-private")
        return info

    def _read(self, directory_fd: int, name: str) -> dict | None:
        try:
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                         dir_fd=directory_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise HackerOneMethodReviewHeld("Review file unavailable") from exc
        try:
            before = self._private_file(fd)
            raw = os.read(fd, MAX_RECORD_BYTES + 1)
            after = self._private_file(fd)
            if (len(raw) != before.st_size or len(raw) > MAX_RECORD_BYTES
                    or (before.st_dev, before.st_ino, before.st_size,
                        before.st_mtime_ns, before.st_ctime_ns) !=
                       (after.st_dev, after.st_ino, after.st_size,
                        after.st_mtime_ns, after.st_ctime_ns)):
                raise HackerOneMethodReviewHeld("Review file changed during read")
        except OSError as exc:
            raise HackerOneMethodReviewHeld("Review file read unavailable") from exc
        finally:
            os.close(fd)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_pairs,
                parse_constant=lambda _: (_ for _ in ()).throw(
                    HackerOneMethodReviewHeld("Invalid review number")))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise HackerOneMethodReviewHeld("Review JSON differs") from exc
        if (type(record) is not dict
                or set(record) != _BODY_FIELDS | {"mac_sha256"}
                or record["profile"] != PROFILE
                or type(record["mac_sha256"]) is not str
                or _HEX.fullmatch(record["mac_sha256"]) is None
                or raw != _canonical(record)):
            raise HackerOneMethodReviewHeld("Review envelope differs")
        mac = record.pop("mac_sha256")
        if not hmac.compare_digest(mac,
                hmac.new(self.key, _canonical(record), hashlib.sha256).hexdigest()):
            raise HackerOneMethodReviewHeld("Review authentication failed")
        return record

    def _write(self, directory_fd: int, name: str, body: dict) -> None:
        raw = _canonical({**body, "mac_sha256": hmac.new(
            self.key, _canonical(body), hashlib.sha256).hexdigest()})
        if len(raw) > MAX_RECORD_BYTES:
            raise HackerOneMethodReviewHeld("Review record exceeds bound")
        temporary = "." + secrets.token_hex(16) + ".tmp"
        created = False
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0), 0o600,
                         dir_fd=directory_fd)
            created = True
            try:
                view = memoryview(raw)
                while view:
                    count = os.write(fd, view)
                    if count <= 0:
                        raise HackerOneMethodReviewHeld("Review write incomplete")
                    view = view[count:]
                os.fsync(fd)
                self._private_file(fd)
            finally:
                os.close(fd)
            os.replace(temporary, name, src_dir_fd=directory_fd,
                       dst_dir_fd=directory_fd)
            created = False
            os.fsync(directory_fd)
        except OSError as exc:
            raise HackerOneMethodReviewHeld("Private review write unavailable") from exc
        finally:
            if created:
                try:
                    os.unlink(temporary, dir_fd=directory_fd)
                except OSError:
                    pass

    def approve(self, owner_id: str, approver_id: str, session_digest: str,
                program_id: str, target_url: str, selected_scope_id: str,
                reviewed_methods: tuple[str, ...], expires_at: int, *,
                core_platform_restrictions_reviewed: bool,
                scope_and_exclusions_reviewed: bool
                ) -> TrustedHackerOneMethodReview:
        """Record a distinct authenticated owner review; never approve a scan."""
        identity = _identity(owner_id, "hackerone", program_id, target_url)
        if approver_id != owner_id:
            raise HackerOneMethodReviewHeld("Review owner and approver differ")
        _methods(reviewed_methods)
        if (core_platform_restrictions_reviewed is not True
                or scope_and_exclusions_reviewed is not True):
            raise HackerOneMethodReviewHeld("Explicit full-policy owner review required")
        directory_fd = self._directory()
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            with self.engine.begin() as conn:
                _session(conn, approver_id, session_digest,
                         require_mfa=self.require_mfa)
                method = _current(conn, self._service, owner_id, program_id,
                    target_url, selected_scope_id, reviewed_methods, expires_at)
                old = self._read(directory_fd, identity + ".json")
                if old is not None:
                    previous = _parse_method(old["method_review"])
                    if (old["identity_sha256"] != identity
                            or previous.review_id == method.review_id):
                        raise HackerOneMethodReviewHeld(
                            "Current review already approved or revoked")
                    if _receipt(conn, owner_id, old["approval_id"]):
                        audit(conn, owner_id, _REVOCATION_EVENT,
                              old["approval_id"])
                body = {"profile": PROFILE, "identity_sha256": identity,
                    "method_review": _serialize_method(method),
                    "approved_by": approver_id,
                    "approval_id": str(uuid.uuid4()),
                    "approved_at": method.reviewed_at, "revoked_at": None}
                self._write(directory_fd, identity + ".json", body)
                audit(conn, owner_id, _APPROVAL_EVENT, body["approval_id"])
            return method
        except (AccessDenied, KeyError, TypeError) as exc:
            raise HackerOneMethodReviewHeld("Current approval prerequisites unavailable") from exc
        finally:
            os.close(directory_fd)

    def _load_body(self, owner_id: str, platform: str, program_id: str,
                   target_url: str) -> tuple[dict, TrustedHackerOneMethodReview] | None:
        identity = _identity(owner_id, platform, program_id, target_url)
        directory_fd = self._directory()
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_SH)
            body = self._read(directory_fd, identity + ".json")
        finally:
            os.close(directory_fd)
        if body is None:
            return None
        method = _parse_method(body["method_review"])
        if (body["identity_sha256"] != identity
                or (method.owner_id, method.platform, method.program_id,
                    method.target_url) !=
                   (owner_id, platform, program_id, target_url)
                or body["approved_by"] != owner_id
                or type(body["approval_id"]) is not str
                or str(uuid.UUID(body["approval_id"])) != body["approval_id"]
                or type(body["approved_at"]) is not int
                or body["approved_at"] != method.reviewed_at
                or body["revoked_at"] is not None and
                   (type(body["revoked_at"]) is not int
                    or body["revoked_at"] < body["approved_at"])):
            raise HackerOneMethodReviewHeld("Review identity or approval differs")
        return body, method

    def load(self, owner_id: str, platform: str, program_id: str,
             target_url: str) -> TrustedHackerOneMethodReview | None:
        """Return only a still-current explicit review; no scan permission."""
        loaded = self._load_body(owner_id, platform, program_id, target_url)
        if loaded is None:
            return None
        body, method = loaded
        if body["revoked_at"] is not None:
            return None
        try:
            with self.engine.connect() as conn:
                if not _receipt(conn, owner_id, body["approval_id"]):
                    return None
                approved = conn.execute(select(users.c.id).where(
                    users.c.id == body["approved_by"],
                    users.c.role == "owner",
                    users.c.active.is_(True))).first()
                if approved is None:
                    raise HackerOneMethodReviewHeld("Owner approval no longer active")
                _current(conn, self._service, owner_id, program_id,
                    target_url, method.selected_scope_id,
                    method.reviewed_methods, method=method)
        except (AccessDenied, KeyError, TypeError) as exc:
            raise HackerOneMethodReviewHeld("Current method review unavailable") from exc
        # Detect revocation or replacement between DB read and return.
        latest = self._load_body(owner_id, platform, program_id, target_url)
        if latest != loaded:
            raise HackerOneMethodReviewHeld("Method review changed during read")
        return method

    def authenticate(self, method: TrustedHackerOneMethodReview) -> bool:
        """Authenticate against the private record and current source anew."""
        if type(method) is not TrustedHackerOneMethodReview:
            return False
        try:
            return self.load(method.owner_id, method.platform,
                method.program_id, method.target_url) == method
        except (HackerOneMethodReviewHeld, ValueError):
            return False

    def revoke(self, owner_id: str, approver_id: str, session_digest: str,
               program_id: str, target_url: str) -> None:
        """Durably hold this exact review, even across process restart."""
        identity = _identity(owner_id, "hackerone", program_id, target_url)
        if approver_id != owner_id:
            raise HackerOneMethodReviewHeld("Review owner and approver differ")
        directory_fd = self._directory()
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            with self.engine.begin() as conn:
                _session(conn, approver_id, session_digest,
                         require_mfa=self.require_mfa)
                body = self._read(directory_fd, identity + ".json")
                if body is None or body["identity_sha256"] != identity:
                    raise HackerOneMethodReviewHeld("Exact review unavailable")
                method = _parse_method(body["method_review"])
                if ((method.owner_id, method.platform, method.program_id,
                        method.target_url) !=
                        (owner_id, "hackerone", program_id, target_url)):
                    raise HackerOneMethodReviewHeld("Exact review identity differs")
                if body["revoked_at"] is not None:
                    return
                if not _receipt(conn, owner_id, body["approval_id"]):
                    return
                body["revoked_at"] = max(_now_ms(conn) // 1000,
                                         body["approved_at"])
                self._write(directory_fd, identity + ".json", body)
                audit(conn, owner_id, _REVOCATION_EVENT,
                      body["approval_id"])
        finally:
            os.close(directory_fd)
