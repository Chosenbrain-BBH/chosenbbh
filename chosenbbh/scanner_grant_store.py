"""Private cache for a separately authenticated, exact scanner grant.

This module cannot approve testing. Its caller must supply independent readers
and authenticators for the current program review and the *upstream* scanner
grant on every save and load. A platform listing, a locally constructed grant,
or a valid cache MAC alone is never authority to scan.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Callable

from .scanner_campaign_plan import ReviewedAuthorization, ReviewedScope
from .scanner_job_intake import (
    CurrentProgramOpportunity, TrustedScannerGrant, _exact_web_url,
    _grant_matches, _id, _opportunity_shape, _PLATFORM,
)


MAX_RECORD_BYTES = 32 * 1024
PROFILE = "scanner-grant-cache-v1"


class ScannerGrantStoreHeld(ValueError):
    """The protected cache or an independently authenticated input differs."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for name, value in pairs:
        if name in result:
            raise ScannerGrantStoreHeld("Duplicate grant-cache field")
        result[name] = value
    return result


def _now(value: datetime | None) -> datetime:
    moment = datetime.now(timezone.utc) if value is None else value
    if (type(moment) is not datetime or moment.tzinfo is None
            or moment.utcoffset() is None):
        raise ScannerGrantStoreHeld("Aware scanner-grant clock required")
    return moment.astimezone(timezone.utc)


def _key(value: bytes) -> bytes:
    if type(value) is not bytes or len(value) != 32:
        raise ScannerGrantStoreHeld("Separate 32-byte grant-cache key required")
    return value


def _identity(owner_id: str, platform: str, program_id: str,
              target_url: str) -> str:
    if (not _id(owner_id) or type(platform) is not str
            or _PLATFORM.fullmatch(platform) is None or not _id(program_id)
            or not _exact_web_url(target_url)):
        raise ScannerGrantStoreHeld("Exact safe scanner-grant identity required")
    return hashlib.sha256(_canonical({"owner_id": owner_id,
        "platform": platform, "program_id": program_id,
        "target_url": target_url})).hexdigest()


def _serialize(grant: TrustedScannerGrant) -> dict:
    authorization = grant.authorization
    return {
        "owner_id": grant.owner_id, "platform": grant.platform,
        "program_id": grant.program_id, "review_id": grant.review_id,
        "inventory_context_sha256": grant.inventory_context_sha256,
        "scope_rules_sha256": grant.scope_rules_sha256,
        "selected_scope_id": grant.selected_scope_id,
        "policy_sha256": grant.policy_sha256, "target_url": grant.target_url,
        "http_method": grant.http_method, "expires_at": grant.expires_at,
        "max_total_requests": grant.max_total_requests,
        "scope_max_requests": grant.scope_max_requests,
        "allowed_tools": list(grant.allowed_tools),
        "allowed_operations": list(grant.allowed_operations),
        "grant_binding_sha256": grant.grant_binding_sha256,
        "authorization": {
            "authorization_id": authorization.authorization_id,
            "owner_id": authorization.owner_id,
            "policy_sha256": authorization.policy_sha256,
            "reviewed_at": authorization.reviewed_at.isoformat(),
            "expires_at": authorization.expires_at.isoformat(),
            "active": authorization.active,
            "max_total_requests": authorization.max_total_requests,
            "scopes": [{"kind": scope.kind, "target": scope.target,
                "allowed_tools": list(scope.allowed_tools),
                "allowed_operations": list(scope.allowed_operations),
                "max_requests": scope.max_requests,
                "expected_artifact_sha256": scope.expected_artifact_sha256}
                for scope in authorization.scopes],
        },
    }


_GRANT_FIELDS = frozenset({"owner_id", "platform", "program_id", "review_id",
    "inventory_context_sha256", "scope_rules_sha256", "selected_scope_id",
    "policy_sha256", "target_url", "http_method", "expires_at",
    "max_total_requests", "scope_max_requests", "allowed_tools",
    "allowed_operations", "grant_binding_sha256", "authorization"})
_AUTH_FIELDS = frozenset({"authorization_id", "owner_id", "policy_sha256",
    "reviewed_at", "expires_at", "active", "max_total_requests", "scopes"})
_SCOPE_FIELDS = frozenset({"kind", "target", "allowed_tools",
    "allowed_operations", "max_requests", "expected_artifact_sha256"})


def _tuple(value: object) -> tuple[str, ...]:
    if type(value) is not list or not all(type(item) is str for item in value):
        raise ScannerGrantStoreHeld("Grant-cache list differs")
    return tuple(value)


def _date(value: object) -> datetime:
    if type(value) is not str or len(value) > 64:
        raise ScannerGrantStoreHeld("Grant-cache date differs")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ScannerGrantStoreHeld("Grant-cache date differs") from exc
    if (parsed.isoformat() != value or parsed.tzinfo is None
            or parsed.utcoffset() is None):
        raise ScannerGrantStoreHeld("Grant-cache date differs")
    return parsed


def _parse_grant(value: object) -> TrustedScannerGrant:
    if type(value) is not dict or set(value) != _GRANT_FIELDS:
        raise ScannerGrantStoreHeld("Grant-cache fields differ")
    auth = value["authorization"]
    if type(auth) is not dict or set(auth) != _AUTH_FIELDS:
        raise ScannerGrantStoreHeld("Grant-cache authorization differs")
    raw_scopes = auth["scopes"]
    if type(raw_scopes) is not list or len(raw_scopes) != 1:
        raise ScannerGrantStoreHeld("Grant-cache scope differs")
    scopes = []
    for item in raw_scopes:
        if type(item) is not dict or set(item) != _SCOPE_FIELDS:
            raise ScannerGrantStoreHeld("Grant-cache scope differs")
        scopes.append(ReviewedScope(item["kind"], item["target"],
            _tuple(item["allowed_tools"]), _tuple(item["allowed_operations"]),
            item["max_requests"], item["expected_artifact_sha256"]))
    authorization = ReviewedAuthorization(auth["authorization_id"],
        auth["owner_id"], auth["policy_sha256"], _date(auth["reviewed_at"]),
        _date(auth["expires_at"]), auth["active"],
        auth["max_total_requests"], tuple(scopes))
    grant = TrustedScannerGrant(value["owner_id"], value["platform"],
        value["program_id"], value["review_id"],
        value["inventory_context_sha256"], value["scope_rules_sha256"],
        value["selected_scope_id"], value["policy_sha256"],
        value["target_url"], value["http_method"], value["expires_at"],
        value["max_total_requests"], value["scope_max_requests"],
        _tuple(value["allowed_tools"]), _tuple(value["allowed_operations"]),
        value["grant_binding_sha256"], authorization)
    if _serialize(grant) != value:
        raise ScannerGrantStoreHeld("Grant-cache serialization differs")
    return grant


def _current(
    owner_id: str, platform: str, program_id: str, target_url: str,
    grant: TrustedScannerGrant, moment: datetime,
    load_current_opportunity: Callable[[str, str, str, str],
                                       CurrentProgramOpportunity | None],
    authenticate_opportunity: Callable[[CurrentProgramOpportunity], bool],
    authenticate_upstream_grant: Callable[[TrustedScannerGrant], bool],
) -> CurrentProgramOpportunity:
    if (not callable(load_current_opportunity)
            or not callable(authenticate_opportunity)
            or not callable(authenticate_upstream_grant)):
        raise ScannerGrantStoreHeld("Separate trusted readers required")
    try:
        opportunity = load_current_opportunity(owner_id, platform, program_id,
                                                target_url)
        if (not _opportunity_shape(opportunity, owner_id=owner_id,
                platform=platform, program_id=program_id,
                target_url=target_url)
                or authenticate_opportunity(opportunity) is not True
                or opportunity.current is not True
                or opportunity.reviewed_in_scope is not True
                or opportunity.observed_at > int(moment.timestamp())
                or opportunity.expires_at <= int(moment.timestamp())
                or not _grant_matches(grant, opportunity, moment)
                or authenticate_upstream_grant(grant) is not True):
            raise ScannerGrantStoreHeld("Current independent grant review held")
    except ScannerGrantStoreHeld:
        raise
    except Exception as exc:
        raise ScannerGrantStoreHeld("Current independent grant review unavailable") from exc
    return opportunity


class PrivateScannerGrantStore:
    """HMAC-protected owner-private cache; never an approval issuer.

    ``authenticate_upstream_grant`` must consult a separate, authenticated
    grant source. Supplying a constant-true callback would defeat that trust
    boundary and is appropriate only in synthetic tests.
    """

    def __init__(self, root: Path):
        if not isinstance(root, Path) or not root.is_absolute() or root.is_symlink():
            raise ScannerGrantStoreHeld("Absolute owner-private cache root required")
        try:
            info = root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or root.resolve(strict=True) != root):
                raise ScannerGrantStoreHeld("Owner-private cache root required")
        except OSError as exc:
            raise ScannerGrantStoreHeld("Owner-private cache root unavailable") from exc
        self.root = root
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
                raise ScannerGrantStoreHeld("Private grant-cache directory changed")
            return fd
        except OSError as exc:
            raise ScannerGrantStoreHeld("Private grant-cache directory unavailable") from exc

    @staticmethod
    def _private_regular(fd: int) -> os.stat_result:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or not 1 <= info.st_size <= MAX_RECORD_BYTES):
            raise ScannerGrantStoreHeld("Grant-cache file is not owner-private")
        return info

    def _read(self, directory_fd: int, name: str, key: bytes) -> dict | None:
        try:
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                         dir_fd=directory_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ScannerGrantStoreHeld("Grant-cache file unavailable") from exc
        try:
            before = self._private_regular(fd)
            raw = os.read(fd, MAX_RECORD_BYTES + 1)
            after = self._private_regular(fd)
            if (len(raw) != before.st_size or len(raw) > MAX_RECORD_BYTES
                    or (before.st_dev, before.st_ino, before.st_size,
                        before.st_mtime_ns, before.st_ctime_ns) !=
                       (after.st_dev, after.st_ino, after.st_size,
                        after.st_mtime_ns, after.st_ctime_ns)):
                raise ScannerGrantStoreHeld("Grant-cache file changed")
        except OSError as exc:
            raise ScannerGrantStoreHeld("Grant-cache read unavailable") from exc
        finally:
            os.close(fd)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_pairs,
                parse_constant=lambda _: (_ for _ in ()).throw(
                    ScannerGrantStoreHeld("Invalid grant-cache number")))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise ScannerGrantStoreHeld("Grant-cache JSON differs") from exc
        if (type(record) is not dict
                or set(record) != {"profile", "identity_sha256", "grant",
                                       "created_at", "mac_sha256"}
                or record["profile"] != PROFILE
                or type(record["mac_sha256"]) is not str
                or len(record["mac_sha256"]) != 64
                or raw != _canonical(record)):
            raise ScannerGrantStoreHeld("Grant-cache envelope differs")
        mac = record.pop("mac_sha256")
        expected = hmac.new(key, _canonical(record), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            raise ScannerGrantStoreHeld("Grant-cache authentication failed")
        return record

    def save(
        self, grant: TrustedScannerGrant, *, trust_key: bytes,
        load_current_opportunity: Callable[[str, str, str, str],
                                           CurrentProgramOpportunity | None],
        authenticate_opportunity: Callable[[CurrentProgramOpportunity], bool],
        authenticate_upstream_grant: Callable[[TrustedScannerGrant], bool],
        now: datetime | None = None,
    ) -> str:
        """Cache only a separately authenticated, current exact grant."""
        key = _key(trust_key)
        moment = _now(now)
        if type(grant) is not TrustedScannerGrant:
            raise ScannerGrantStoreHeld("Separate typed grant required")
        identity = _identity(grant.owner_id, grant.platform, grant.program_id,
                             grant.target_url)
        first = _current(grant.owner_id, grant.platform, grant.program_id,
            grant.target_url, grant, moment, load_current_opportunity,
            authenticate_opportunity, authenticate_upstream_grant)
        body = {"profile": PROFILE, "identity_sha256": identity,
                "grant": _serialize(grant), "created_at": int(moment.timestamp())}
        mac = hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()
        raw = _canonical({**body, "mac_sha256": mac})
        if len(raw) > MAX_RECORD_BYTES:
            raise ScannerGrantStoreHeld("Grant-cache record exceeds bound")
        directory_fd = self._directory()
        temporary_name = "." + secrets.token_hex(16) + ".tmp"
        name = identity + ".json"
        wrote_temp = False
        try:
            old = self._read(directory_fd, name, key)
            if old is not None and old["identity_sha256"] != identity:
                raise ScannerGrantStoreHeld("Existing grant-cache identity differs")
            fd = os.open(temporary_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0), 0o600,
                         dir_fd=directory_fd)
            wrote_temp = True
            try:
                view = memoryview(raw)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise ScannerGrantStoreHeld("Grant-cache write incomplete")
                    view = view[written:]
                os.fsync(fd)
                self._private_regular(fd)
            finally:
                os.close(fd)
            second = _current(grant.owner_id, grant.platform, grant.program_id,
                grant.target_url, grant, moment, load_current_opportunity,
                authenticate_opportunity, authenticate_upstream_grant)
            if second != first:
                raise ScannerGrantStoreHeld("Current program review changed")
            os.replace(temporary_name, name, src_dir_fd=directory_fd,
                       dst_dir_fd=directory_fd)
            wrote_temp = False
            os.fsync(directory_fd)
        except OSError as exc:
            raise ScannerGrantStoreHeld("Grant-cache write unavailable") from exc
        finally:
            if wrote_temp:
                try:
                    os.unlink(temporary_name, dir_fd=directory_fd)
                except OSError:
                    pass
            os.close(directory_fd)
        return hashlib.sha256(raw).hexdigest()

    def load(
        self, owner_id: str, platform: str, program_id: str,
        target_url: str, *, trust_key: bytes,
        load_current_opportunity: Callable[[str, str, str, str],
                                           CurrentProgramOpportunity | None],
        authenticate_opportunity: Callable[[CurrentProgramOpportunity], bool],
        authenticate_upstream_grant: Callable[[TrustedScannerGrant], bool],
        now: datetime | None = None,
    ) -> TrustedScannerGrant | None:
        """Return a current grant only when cache and both sources still agree."""
        key = _key(trust_key)
        moment = _now(now)
        identity = _identity(owner_id, platform, program_id, target_url)
        directory_fd = self._directory()
        try:
            record = self._read(directory_fd, identity + ".json", key)
        finally:
            os.close(directory_fd)
        if record is None:
            return None
        if (record["identity_sha256"] != identity
                or type(record["created_at"]) is not int
                or record["created_at"] > int(moment.timestamp())):
            raise ScannerGrantStoreHeld("Grant-cache identity or clock differs")
        grant = _parse_grant(record["grant"])
        if (grant.owner_id, grant.platform, grant.program_id, grant.target_url) != \
                (owner_id, platform, program_id, target_url):
            raise ScannerGrantStoreHeld("Grant-cache target identity differs")
        first = _current(owner_id, platform, program_id, target_url, grant,
            moment, load_current_opportunity, authenticate_opportunity,
            authenticate_upstream_grant)
        second = _current(owner_id, platform, program_id, target_url, grant,
            moment, load_current_opportunity, authenticate_opportunity,
            authenticate_upstream_grant)
        if second != first:
            raise ScannerGrantStoreHeld("Current program review changed")
        return grant
