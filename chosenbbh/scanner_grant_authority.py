"""Owner-issued, private scanner grant for one current HackerOne web asset.

This is the upstream authority consumed by ``PrivateScannerGrantStore``. A
catalogue listing, planning review, method review, or constructed dataclass
cannot issue a grant. Issuance and revocation require the same active owner's
authenticated session. Reads recheck the retained program, rules, exclusions,
method review, current owner, revocation, and expiry. No network or tool runs.
"""

from __future__ import annotations

from datetime import datetime, timezone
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

from sqlalchemy import select

from .accounts import audit
from .database import audit_events, users
from .discovery_access import _now_ms
from .scanner_campaign_plan import (
    CampaignPlanDenied, PlannedStage, ReviewedAuthorization, ReviewedScope,
    _scope_binding, plan_campaign,
)
from .scanner_grant_store import _parse_grant, _serialize
from .scanner_hackerone_method_review_store import (
    PrivateHackerOneMethodReviewStore, _session,
)
from .scanner_hackerone_opportunity import (
    TrustedHackerOneMethodReview, read_current_hackerone_opportunity,
)
from .scanner_job_intake import (
    CurrentProgramOpportunity, TrustedScannerGrant, _exact_web_url,
    _grant_matches, _id, _opportunity_shape,
)


PROFILE = "scanner-grant-authority-v1"
MAX_RECORD_BYTES = 32 * 1024
MAX_GRANT_SECONDS = 3600
MAX_JOB_DISCOVERY_RECORDS = 128
MAX_NETWORK_RESERVATIONS = 128
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_GRANT_FILENAME = re.compile(r"[0-9a-f]{64}\.json\Z")
_APPROVAL_EVENT = "scanner_grant_approved"
_REVOCATION_EVENT = "scanner_grant_revoked"
_FIELDS = frozenset({"profile", "identity_sha256", "grant", "approved_by",
                     "approval_id", "approved_at", "revoked_at"})
_TOMBSTONE_FIELDS = frozenset({"profile", "identity_sha256", "approval_id",
                               "revoked_at"})
_USAGE_FIELDS = frozenset({"profile", "identity_sha256", "approval_id",
                           "reservations"})
_USAGE_RESERVATION_FIELDS = frozenset({"report_id", "tool_id", "target",
    "scope_binding_sha256", "operations", "requests", "reserved_at"})
_CAPTURED_WEB_OPERATION = "INSPECT_CAPTURED_PAGE"


class ScannerGrantAuthorityHeld(ValueError):
    """An owner action, private record, or current source cannot be trusted."""


def _operations_match_method(http_method: str,
                             allowed_operations: tuple[str, ...]) -> bool:
    """Bind every web request operation to the method the owner reviewed.

    Captured-page inspection is offline. Any new web operation must receive
    an explicit mapping here before it can become an owner-issued grant.
    """
    return (type(http_method) is str
            and type(allowed_operations) is tuple
            and bool(allowed_operations)
            and set(allowed_operations).issubset({
                "HTTP_" + http_method, _CAPTURED_WEB_OPERATION}))


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ScannerGrantAuthorityHeld("Duplicate grant-authority field")
        result[key] = value
    return result


def _identity(owner_id: str, platform: str, program_id: str,
              target_url: str) -> str:
    if (not _id(owner_id) or platform != "hackerone" or not _id(program_id)
            or not _exact_web_url(target_url)):
        raise ScannerGrantAuthorityHeld("Exact HackerOne web identity required")
    return hashlib.sha256(_canonical({"owner_id": owner_id,
        "platform": platform, "program_id": program_id,
        "target_url": target_url})).hexdigest()


def _key(value: bytes) -> bytes:
    if type(value) is not bytes or len(value) != 32:
        raise ScannerGrantAuthorityHeld("Separate 32-byte scanner-grant key required")
    return value


def _approval_id(value: object) -> bool:
    if type(value) is not str:
        return False
    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def _usage_filename(identity: str, approval_id: str) -> str:
    """Keep each explicitly approved grant's consumed budget independent."""
    if _HEX.fullmatch(identity) is None or not _approval_id(approval_id):
        raise ScannerGrantAuthorityHeld("Exact grant usage identity required")
    return f"{identity}.{approval_id}.usage.json"


def _receipt(conn, owner_id: str, approval_id: str) -> bool:
    """An independent database receipt prevents signed-file rollback."""
    approved = conn.execute(select(audit_events.c.id).where(
        audit_events.c.actor_id == owner_id,
        audit_events.c.event == _APPROVAL_EVENT,
        audit_events.c.reference == approval_id)).first()
    revoked = conn.execute(select(audit_events.c.id).where(
        audit_events.c.actor_id == owner_id,
        audit_events.c.event == _REVOCATION_EVENT,
        audit_events.c.reference == approval_id)).first()
    if approved is None:
        raise ScannerGrantAuthorityHeld("Grant approval receipt unavailable")
    return revoked is None


def _binding(opportunity: CurrentProgramOpportunity,
             method_review: TrustedHackerOneMethodReview,
             authorization: ReviewedAuthorization, http_method: str,
             approval_id: str) -> str:
    return hashlib.sha256(_canonical({
        "profile": PROFILE,
        "opportunity": {
            "owner_id": opportunity.owner_id,
            "platform": opportunity.platform,
            "program_id": opportunity.program_id,
            "review_id": opportunity.review_id,
            "inventory_context_sha256": opportunity.inventory_context_sha256,
            "scope_rules_sha256": opportunity.scope_rules_sha256,
            "selected_scope_id": opportunity.selected_scope_id,
            "platform_program_handle": opportunity.platform_program_handle,
            "policy_sha256": opportunity.policy_sha256,
            "target_url": opportunity.target_url,
            "reviewed_methods": list(opportunity.reviewed_methods),
        },
        "method_review": {
            "review_payload_sha256": method_review.review_payload_sha256,
            "exclusion_context_sha256": method_review.exclusion_context_sha256,
            "reviewed_at": method_review.reviewed_at,
            "expires_at": method_review.expires_at,
        },
        "authorization": {
            "authorization_id": authorization.authorization_id,
            "owner_id": authorization.owner_id,
            "policy_sha256": authorization.policy_sha256,
            "reviewed_at": authorization.reviewed_at.isoformat(),
            "expires_at": authorization.expires_at.isoformat(),
            "max_total_requests": authorization.max_total_requests,
            "scopes": [{
                "kind": scope.kind, "target": scope.target,
                "allowed_tools": list(scope.allowed_tools),
                "allowed_operations": list(scope.allowed_operations),
                "max_requests": scope.max_requests,
                "expected_artifact_sha256": scope.expected_artifact_sha256,
            } for scope in authorization.scopes],
        },
        "http_method": http_method, "approval_id": approval_id,
    })).hexdigest()


class PrivateScannerGrantAuthority:
    """Durable upstream issuer/reader for a single exact HackerOne web grant.

    The method-review store is a separate protected source. The current
    opportunity is projected from the retained database on every action.
    ``load`` is suitable as the upstream reader for ``intake_scanner_job`` and
    ``PrivateScannerGrantStore``; ``authenticate`` re-reads the same authority.
    """

    def __init__(self, engine, root: Path, *, trust_key: bytes,
                 method_review_store: PrivateHackerOneMethodReviewStore):
        if (type(method_review_store) is not PrivateHackerOneMethodReviewStore
                or method_review_store.engine is not engine):
            raise ScannerGrantAuthorityHeld("Independent current method store required")
        if not isinstance(root, Path) or not root.is_absolute() or root.is_symlink():
            raise ScannerGrantAuthorityHeld("Absolute private grant root required")
        try:
            info = root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or root.resolve(strict=True) != root):
                raise ScannerGrantAuthorityHeld("Owner-private grant root required")
        except OSError as exc:
            raise ScannerGrantAuthorityHeld("Private grant root unavailable") from exc
        self.engine = engine
        self.root = root
        self.key = _key(trust_key)
        self.method_review_store = method_review_store
        self._root_identity = (info.st_dev, info.st_ino)

    def _directory(self) -> int:
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY |
                         getattr(os, "O_NOFOLLOW", 0))
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or (info.st_dev, info.st_ino) != self._root_identity):
                os.close(fd)
                raise ScannerGrantAuthorityHeld("Private grant root changed")
            return fd
        except OSError as exc:
            raise ScannerGrantAuthorityHeld("Private grant root unavailable") from exc

    @staticmethod
    def _private_file(fd: int) -> os.stat_result:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or not 1 <= info.st_size <= MAX_RECORD_BYTES):
            raise ScannerGrantAuthorityHeld("Grant authority file is not private")
        return info

    def _read(self, directory_fd: int, name: str, fields: frozenset[str]
              ) -> dict | None:
        try:
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                         dir_fd=directory_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ScannerGrantAuthorityHeld("Grant authority file unavailable") from exc
        try:
            before = self._private_file(fd)
            raw = os.read(fd, MAX_RECORD_BYTES + 1)
            after = self._private_file(fd)
            if (len(raw) != before.st_size or len(raw) > MAX_RECORD_BYTES
                    or (before.st_dev, before.st_ino, before.st_size,
                        before.st_mtime_ns, before.st_ctime_ns) !=
                       (after.st_dev, after.st_ino, after.st_size,
                        after.st_mtime_ns, after.st_ctime_ns)):
                raise ScannerGrantAuthorityHeld("Grant authority file changed")
        except OSError as exc:
            raise ScannerGrantAuthorityHeld("Grant authority read unavailable") from exc
        finally:
            os.close(fd)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_pairs,
                parse_constant=lambda _: (_ for _ in ()).throw(
                    ScannerGrantAuthorityHeld("Invalid grant-authority number")))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise ScannerGrantAuthorityHeld("Grant authority JSON differs") from exc
        if (type(record) is not dict or set(record) != fields | {"mac_sha256"}
                or record["profile"] != PROFILE
                or type(record["mac_sha256"]) is not str
                or len(record["mac_sha256"]) != 64
                or raw != _canonical(record)):
            raise ScannerGrantAuthorityHeld("Grant authority envelope differs")
        mac = record.pop("mac_sha256")
        if not hmac.compare_digest(mac,
                hmac.new(self.key, _canonical(record), hashlib.sha256).hexdigest()):
            raise ScannerGrantAuthorityHeld("Grant authority authentication failed")
        return record

    def _write(self, directory_fd: int, name: str, body: dict, *,
               replace: bool = True) -> None:
        raw = _canonical({**body, "mac_sha256": hmac.new(
            self.key, _canonical(body), hashlib.sha256).hexdigest()})
        if len(raw) > MAX_RECORD_BYTES:
            raise ScannerGrantAuthorityHeld("Grant record exceeds bound")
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
                        raise ScannerGrantAuthorityHeld("Grant write incomplete")
                    view = view[count:]
                os.fsync(fd)
                self._private_file(fd)
            finally:
                os.close(fd)
            if replace:
                os.replace(temporary, name, src_dir_fd=directory_fd,
                           dst_dir_fd=directory_fd)
            else:
                os.link(temporary, name, src_dir_fd=directory_fd,
                        dst_dir_fd=directory_fd, follow_symlinks=False)
                os.unlink(temporary, dir_fd=directory_fd)
            created = False
            os.fsync(directory_fd)
        except OSError as exc:
            raise ScannerGrantAuthorityHeld("Private grant write unavailable") from exc
        finally:
            if created:
                try:
                    os.unlink(temporary, dir_fd=directory_fd)
                except OSError:
                    pass

    def _owner_session(self, owner_id: str, approver_id: str,
                       session_digest: str) -> int:
        if owner_id != approver_id or not _id(owner_id):
            raise ScannerGrantAuthorityHeld("Grant requires the same active owner")
        try:
            with self.engine.begin() as conn:
                _session(conn, approver_id, session_digest,
                         require_mfa=self.method_review_store.require_mfa)
                return _now_ms(conn) // 1000
        except Exception as exc:
            raise ScannerGrantAuthorityHeld("Authenticated owner action required") from exc

    def _current(self, owner_id: str, program_id: str, target_url: str
                 ) -> tuple[CurrentProgramOpportunity,
                            TrustedHackerOneMethodReview, datetime]:
        try:
            method = self.method_review_store.load(owner_id, "hackerone",
                                                    program_id, target_url)
            if (type(method) is not TrustedHackerOneMethodReview
                    or self.method_review_store.authenticate(method) is not True):
                raise ScannerGrantAuthorityHeld("Current method review unavailable")
            opportunity = read_current_hackerone_opportunity(
                self.engine, {"id": owner_id, "role": "owner"},
                program_id, target_url,
                load_trusted_method_review=self.method_review_store.load,
                authenticate_trusted_method_review=
                    self.method_review_store.authenticate)
            with self.engine.connect() as conn:
                moment = datetime.fromtimestamp(_now_ms(conn) // 1000,
                                                timezone.utc)
            if (not _opportunity_shape(opportunity, owner_id=owner_id,
                    platform="hackerone", program_id=program_id,
                    target_url=target_url)
                    or opportunity.current is not True
                    or opportunity.reviewed_in_scope is not True
                    or not opportunity.observed_at <= int(moment.timestamp()) <
                        opportunity.expires_at
                    or (method.owner_id, method.platform, method.program_id,
                        method.review_id, method.inventory_context_sha256,
                        method.scope_rules_sha256, method.selected_scope_id,
                        method.policy_sha256, method.target_url,
                        method.reviewed_methods) !=
                       (opportunity.owner_id, opportunity.platform,
                        opportunity.program_id, opportunity.review_id,
                        opportunity.inventory_context_sha256,
                        opportunity.scope_rules_sha256,
                        opportunity.selected_scope_id,
                        opportunity.policy_sha256, opportunity.target_url,
                        opportunity.reviewed_methods)
                    or method.active is not True
                    or method.core_platform_restrictions_reviewed is not True
                    or method.expires_at <= int(moment.timestamp())):
                raise ScannerGrantAuthorityHeld("Exact current opportunity unavailable")
            return opportunity, method, moment
        except ScannerGrantAuthorityHeld:
            raise
        except Exception as exc:
            raise ScannerGrantAuthorityHeld("Current program source unavailable") from exc

    def _validate_body(self, body: dict, identity: str
                       ) -> tuple[TrustedScannerGrant, str]:
        try:
            grant = _parse_grant(body["grant"])
            if (body["identity_sha256"] != identity
                    or not _operations_match_method(
                        grant.http_method, grant.allowed_operations)
                    or not _id(body["approved_by"])
                    or not _approval_id(body["approval_id"])
                    or type(body["approved_at"]) is not int
                    or body["approved_at"] != int(
                        grant.authorization.reviewed_at.timestamp())
                    or body["revoked_at"] is not None and
                        (type(body["revoked_at"]) is not int
                         or body["revoked_at"] < body["approved_at"])
                    or body["approved_by"] != grant.owner_id):
                raise ScannerGrantAuthorityHeld("Grant approval identity differs")
            return grant, body["approval_id"]
        except (KeyError, TypeError, ValueError) as exc:
            raise ScannerGrantAuthorityHeld("Grant approval record differs") from exc

    def _tombstone(self, directory_fd: int, identity: str,
                   approval_id: str) -> bool:
        name = approval_id + ".revoked.json"
        record = self._read(directory_fd, name, _TOMBSTONE_FIELDS)
        if record is None:
            return False
        if (record["identity_sha256"] != identity
                or record["approval_id"] != approval_id
                or type(record["revoked_at"]) is not int
                or record["revoked_at"] <= 0):
            raise ScannerGrantAuthorityHeld("Grant revocation differs")
        return True

    def issue(self, owner_id: str, approver_id: str, session_digest: str,
              program_id: str, target_url: str, *, http_method: str,
              allowed_tools: tuple[str, ...],
              allowed_operations: tuple[str, ...],
              max_total_requests: int, scope_max_requests: int,
              expires_at: int, expected_artifact_sha256: str | None = None,
              testing_authorized: bool,
              scope_and_exclusions_reviewed: bool) -> TrustedScannerGrant:
        """Issue an explicit, bounded testing grant after a fresh owner action."""
        identity = _identity(owner_id, "hackerone", program_id, target_url)
        if (testing_authorized is not True
                or scope_and_exclusions_reviewed is not True):
            raise ScannerGrantAuthorityHeld("Explicit exact testing owner action required")
        approved_at = self._owner_session(owner_id, approver_id, session_digest)
        opportunity, method, moment = self._current(owner_id, program_id,
                                                     target_url)
        if (type(http_method) is not str
                or http_method not in opportunity.reviewed_methods
                or not _operations_match_method(http_method,
                                                allowed_operations)
                or type(expires_at) is not int
                or not approved_at <= int(moment.timestamp()) < expires_at
                or expires_at > min(opportunity.expires_at, method.expires_at,
                                    int(moment.timestamp()) + MAX_GRANT_SECONDS)
                or type(max_total_requests) is not int
                or type(scope_max_requests) is not int
                or scope_max_requests > max_total_requests):
            raise ScannerGrantAuthorityHeld("Exact method, request bound or expiry differs")
        approval_id = str(uuid.uuid4())
        authorization = ReviewedAuthorization(
            "scanner-" + uuid.uuid4().hex, owner_id,
            opportunity.policy_sha256,
            datetime.fromtimestamp(approved_at, timezone.utc),
            datetime.fromtimestamp(expires_at, timezone.utc), True,
            max_total_requests,
            (ReviewedScope("web", target_url, allowed_tools,
                           allowed_operations, scope_max_requests,
                           expected_artifact_sha256),))
        try:
            plan_campaign(authorization, (), (), now=moment)
        except (CampaignPlanDenied, TypeError, ValueError) as exc:
            raise ScannerGrantAuthorityHeld("Unsupported or unbounded web grant") from exc
        scope = authorization.scopes[0]
        grant = TrustedScannerGrant(
            owner_id, "hackerone", program_id, opportunity.review_id,
            opportunity.inventory_context_sha256,
            opportunity.scope_rules_sha256,
            opportunity.selected_scope_id, opportunity.policy_sha256,
            target_url, http_method, expires_at, max_total_requests,
            scope_max_requests, scope.allowed_tools, scope.allowed_operations,
            _binding(opportunity, method, authorization, http_method,
                     approval_id), authorization)
        if not _grant_matches(grant, opportunity, moment):
            raise ScannerGrantAuthorityHeld("Grant differs from current opportunity")
        body = {"profile": PROFILE, "identity_sha256": identity,
            "grant": _serialize(grant), "approved_by": approver_id,
            "approval_id": approval_id, "approved_at": approved_at,
            "revoked_at": None}
        fresh = self._current(owner_id, program_id, target_url)
        if fresh[:2] != (opportunity, method):
            raise ScannerGrantAuthorityHeld("Current program changed before grant")
        directory_fd = self._directory()
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            old = self._read(directory_fd, identity + ".json", _FIELDS)
            if old is not None:
                previous, previous_approval = self._validate_body(old, identity)
                if previous.review_id == opportunity.review_id:
                    raise ScannerGrantAuthorityHeld("Current review already granted or revoked")
            with self.engine.begin() as conn:
                _session(conn, approver_id, session_digest,
                         require_mfa=self.method_review_store.require_mfa)
                if _now_ms(conn) // 1000 >= expires_at:
                    raise ScannerGrantAuthorityHeld("Grant expired before issue")
                if old is not None:
                    if not _receipt(conn, owner_id, previous_approval):
                        raise ScannerGrantAuthorityHeld("Previous grant was revoked")
                    audit(conn, owner_id, _REVOCATION_EVENT,
                          previous_approval)
                audit(conn, owner_id, _APPROVAL_EVENT, approval_id)
                self._write(directory_fd, identity + ".json", body)
        finally:
            os.close(directory_fd)
        # Runtime still uses load/authenticate, which rechecks all sources.
        if self.load(owner_id, "hackerone", program_id, target_url) != grant:
            raise ScannerGrantAuthorityHeld("Issued grant failed current authentication")
        return grant

    def load(self, owner_id: str, platform: str, program_id: str,
             target_url: str) -> TrustedScannerGrant | None:
        """Read only an unrevoked grant whose policy and method remain current."""
        identity = _identity(owner_id, platform, program_id, target_url)
        directory_fd = self._directory()
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_SH)
            body = self._read(directory_fd, identity + ".json", _FIELDS)
            if body is None:
                return None
            grant, approval_id = self._validate_body(body, identity)
            if (body["revoked_at"] is not None
                    or self._tombstone(directory_fd, identity, approval_id)):
                return None
            if (grant.owner_id, grant.platform, grant.program_id,
                    grant.target_url) != (owner_id, platform, program_id,
                                          target_url):
                raise ScannerGrantAuthorityHeld("Grant target identity differs")
            opportunity, method, moment = self._current(owner_id, program_id,
                                                         target_url)
            if (not _grant_matches(grant, opportunity, moment)
                    or grant.expires_at > int(moment.timestamp()) +
                        MAX_GRANT_SECONDS
                    or grant.grant_binding_sha256 != _binding(opportunity,
                        method, grant.authorization, grant.http_method,
                        approval_id)):
                raise ScannerGrantAuthorityHeld("Grant differs from current rules")
            with self.engine.connect() as conn:
                owner = conn.execute(select(users.c.id).where(
                    users.c.id == body["approved_by"],
                    users.c.role == "owner", users.c.active.is_(True))).first()
                approved = _receipt(conn, owner_id, approval_id)
            if owner is None:
                raise ScannerGrantAuthorityHeld("Grant approver is no longer active")
            if not approved:
                return None
            fresh_opportunity, fresh_method, _ = self._current(owner_id,
                program_id, target_url)
            if (fresh_opportunity, fresh_method) != (opportunity, method):
                raise ScannerGrantAuthorityHeld("Current program changed during read")
            if self._read(directory_fd, identity + ".json", _FIELDS) != body:
                raise ScannerGrantAuthorityHeld("Grant changed during read")
            return grant
        finally:
            os.close(directory_fd)

    def current_grants(self, owner_id: str) -> tuple[TrustedScannerGrant, ...]:
        """Return this owner's current grants in deterministic expiry order.

        Discovery is limited to grants already issued by the owner. Public
        catalogues, retained program listings, and stale grant files never
        become scanner authority. Every discovered record is reloaded through
        ``load`` so policy, method review, owner session, and revocation are
        checked again before a job seeker can use it.
        """
        if not _id(owner_id):
            raise ScannerGrantAuthorityHeld("Exact owner identity required")
        directory_fd = self._directory()
        candidates: list[TrustedScannerGrant] = []
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_SH)
            names = sorted(name for name in os.listdir(directory_fd)
                           if _GRANT_FILENAME.fullmatch(name))
            if len(names) > MAX_JOB_DISCOVERY_RECORDS:
                raise ScannerGrantAuthorityHeld(
                    "Scanner job discovery record bound exceeded")
            for name in names:
                identity = name[:-5]
                body = self._read(directory_fd, name, _FIELDS)
                if body is None:
                    continue
                grant, approval_id = self._validate_body(body, identity)
                if (_identity(grant.owner_id, grant.platform, grant.program_id,
                              grant.target_url) != identity):
                    raise ScannerGrantAuthorityHeld(
                        "Scanner job discovery identity differs")
                if grant.owner_id != owner_id or body["revoked_at"] is not None:
                    continue
                if self._tombstone(directory_fd, identity, approval_id):
                    continue
                candidates.append(grant)
        finally:
            os.close(directory_fd)

        current: list[TrustedScannerGrant] = []
        for candidate in candidates:
            try:
                latest = self.load(owner_id, candidate.platform,
                                   candidate.program_id, candidate.target_url)
            except ScannerGrantAuthorityHeld:
                # A stale or revoked candidate is unavailable; it cannot
                # prevent selection of a different still-current grant.
                continue
            if latest is not None:
                if latest != candidate:
                    raise ScannerGrantAuthorityHeld(
                        "Scanner job grant changed during discovery")
                current.append(latest)
        current.sort(key=lambda grant: (
            grant.expires_at, grant.authorization.reviewed_at,
            grant.program_id, grant.target_url))
        return tuple(current)

    def authenticate(self, grant: TrustedScannerGrant) -> bool:
        """Independently compare a projection to the current private record."""
        if type(grant) is not TrustedScannerGrant:
            return False
        try:
            return self.load(grant.owner_id, grant.platform,
                             grant.program_id, grant.target_url) == grant
        except (ScannerGrantAuthorityHeld, ValueError):
            return False

    def reserve_network_stage(self, grant: TrustedScannerGrant,
                              stage: PlannedStage) -> bool:
        """Durably reserve one exact stage's bounded network-request estimate.

        Reservations are charged before the runner starts and are never
        refunded after a failure or uncertain outcome. The caller may cache a
        successful reservation only for the lifetime of the current workflow
        tick, because the execution path rechecks the same stage after it runs.
        """
        if (type(grant) is not TrustedScannerGrant
                or type(stage) is not PlannedStage
                or stage.kind != "web" or stage.status != "eligible"
                or stage.target != grant.target_url
                or stage.owner_id != grant.owner_id
                or stage.authorization_id != grant.authorization.authorization_id
                or stage.policy_sha256 != grant.policy_sha256
                or stage.expires_at != grant.expires_at
                or stage.campaign_max_total_requests != grant.max_total_requests
                or type(stage.estimated_requests) is not int
                or not 1 <= stage.estimated_requests <= 100
                or type(stage.report_id) is not str
                or _HEX.fullmatch(stage.report_id) is None
                or type(stage.tool_id) is not str
                or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", stage.tool_id)
                or type(stage.operations) is not tuple
                or not 1 <= len(stage.operations) <= 8
                or len(set(stage.operations)) != len(stage.operations)
                or any(type(operation) is not str
                       or re.fullmatch(r"[A-Z][A-Z0-9_]{0,31}", operation) is None
                       for operation in stage.operations)):
            raise ScannerGrantAuthorityHeld("Exact bounded network stage required")
        from .scanner_campaign_execution import _stage_shape
        if not _stage_shape(stage):
            raise ScannerGrantAuthorityHeld(
                "Network stage is not an authenticated campaign-plan slot")

        scopes = tuple(scope for scope in grant.authorization.scopes
                       if scope.kind == "web" and scope.target == stage.target)
        if (len(scopes) != 1
                or stage.scope_binding_sha256 != _scope_binding(scopes[0])
                or stage.tool_id not in scopes[0].allowed_tools
                or not set(stage.operations).issubset(
                    scopes[0].allowed_operations)
                or stage.estimated_requests > scopes[0].max_requests
                or stage.estimated_requests > grant.max_total_requests):
            raise ScannerGrantAuthorityHeld(
                "Network stage exceeds the exact reviewed scope")

        if self.authenticate(grant) is not True:
            raise ScannerGrantAuthorityHeld("Current scanner grant unavailable")
        identity = _identity(grant.owner_id, grant.platform, grant.program_id,
                             grant.target_url)
        directory_fd = self._directory()
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            current_body = self._read(directory_fd, identity + ".json", _FIELDS)
            if current_body is None:
                raise ScannerGrantAuthorityHeld("Current scanner grant unavailable")
            current_grant, approval_id = self._validate_body(
                current_body, identity)
            if (current_grant != grant or current_body["revoked_at"] is not None
                    or self._tombstone(directory_fd, identity, approval_id)):
                raise ScannerGrantAuthorityHeld("Scanner grant changed or revoked")
            opportunity, method, moment = self._current(
                grant.owner_id, grant.program_id, grant.target_url)
            if (not _grant_matches(grant, opportunity, moment)
                    or grant.grant_binding_sha256 != _binding(
                        opportunity, method, grant.authorization,
                        grant.http_method, approval_id)):
                raise ScannerGrantAuthorityHeld("Current program scope changed")
            with self.engine.connect() as conn:
                owner = conn.execute(select(users.c.id).where(
                    users.c.id == current_body["approved_by"],
                    users.c.role == "owner", users.c.active.is_(True))).first()
                approved = _receipt(conn, grant.owner_id, approval_id)
            if owner is None or not approved or moment >= grant.authorization.expires_at:
                raise ScannerGrantAuthorityHeld("Current grant approval expired")

            filename = _usage_filename(identity, approval_id)
            usage = self._read(directory_fd, filename, _USAGE_FIELDS)
            if usage is None:
                reservations: list[dict] = []
            else:
                if (usage["identity_sha256"] != identity
                        or usage["approval_id"] != approval_id
                        or type(usage["reservations"]) is not list
                        or len(usage["reservations"]) > MAX_NETWORK_RESERVATIONS):
                    raise ScannerGrantAuthorityHeld("Network usage ledger differs")
                reservations = usage["reservations"]
            report_ids: set[str] = set()
            requests_used = 0
            for reservation in reservations:
                if (type(reservation) is not dict
                        or set(reservation) != _USAGE_RESERVATION_FIELDS
                        or type(reservation["report_id"]) is not str
                        or _HEX.fullmatch(reservation["report_id"]) is None
                        or reservation["report_id"] in report_ids
                        or type(reservation["tool_id"]) is not str
                        or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}",
                                            reservation["tool_id"])
                        or reservation["target"] != grant.target_url
                        or reservation["scope_binding_sha256"] !=
                           stage.scope_binding_sha256
                        or type(reservation["operations"]) is not list
                        or not 1 <= len(reservation["operations"]) <= 8
                        or any(type(item) is not str for item in
                               reservation["operations"])
                        or type(reservation["requests"]) is not int
                        or not 1 <= reservation["requests"] <= 100
                        or type(reservation["reserved_at"]) is not int
                        or not 0 < reservation["reserved_at"] <= int(
                            grant.expires_at)):
                    raise ScannerGrantAuthorityHeld("Network usage entry invalid")
                report_ids.add(reservation["report_id"])
                requests_used += reservation["requests"]
            if (stage.report_id in report_ids
                    or len(reservations) >= MAX_NETWORK_RESERVATIONS
                    or requests_used + stage.estimated_requests >
                       grant.max_total_requests
                    or requests_used + stage.estimated_requests >
                       grant.scope_max_requests):
                raise ScannerGrantAuthorityHeld(
                    "Network request budget exhausted or stage already reserved")
            reservations = list(reservations)
            reservations.append({
                "report_id": stage.report_id,
                "tool_id": stage.tool_id,
                "target": stage.target,
                "scope_binding_sha256": stage.scope_binding_sha256,
                "operations": list(stage.operations),
                "requests": stage.estimated_requests,
                "reserved_at": int(moment.timestamp()),
            })
            self._write(directory_fd, filename, {
                "profile": PROFILE,
                "identity_sha256": identity,
                "approval_id": approval_id,
                "reservations": reservations,
            })
            return True
        finally:
            os.close(directory_fd)

    def revoke(self, owner_id: str, approver_id: str,
               session_digest: str, program_id: str,
               target_url: str) -> None:
        """Durably deny a grant after an authenticated same-owner action."""
        identity = _identity(owner_id, "hackerone", program_id, target_url)
        self._owner_session(owner_id, approver_id, session_digest)
        directory_fd = self._directory()
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            body = self._read(directory_fd, identity + ".json", _FIELDS)
            if body is None:
                raise ScannerGrantAuthorityHeld("Exact grant unavailable")
            grant, approval_id = self._validate_body(body, identity)
            if (grant.owner_id, grant.platform, grant.program_id,
                    grant.target_url) != (owner_id, "hackerone", program_id,
                                          target_url):
                raise ScannerGrantAuthorityHeld("Exact grant identity differs")
            with self.engine.begin() as conn:
                _session(conn, approver_id, session_digest,
                         require_mfa=self.method_review_store.require_mfa)
                active = _receipt(conn, owner_id, approval_id)
                revoked_at = max(_now_ms(conn) // 1000,
                                 body["approved_at"])
                if not self._tombstone(directory_fd, identity, approval_id):
                    tombstone = {"profile": PROFILE,
                        "identity_sha256": identity,
                        "approval_id": approval_id,
                        "revoked_at": revoked_at}
                    # A write-once tombstone survives rollback of the mutable
                    # grant. The database receipt independently denies replay.
                    self._write(directory_fd,
                        approval_id + ".revoked.json", tombstone,
                        replace=False)
                if body["revoked_at"] is None:
                    body["revoked_at"] = revoked_at
                    self._write(directory_fd, identity + ".json", body)
                if active:
                    audit(conn, owner_id, _REVOCATION_EVENT, approval_id)
        finally:
            os.close(directory_fd)
