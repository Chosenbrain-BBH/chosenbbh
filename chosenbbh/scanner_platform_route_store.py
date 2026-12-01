"""Private write-once storage for pending, source-authenticated platform routes.

Five independently trusted local readers are mandatory. A hash copied from the
route itself never authenticates its source. Saving and loading both reconstruct
the receipt from the current collector, verifier, grant, queue, and job-origin
records.
This store cannot deliver a report or turn a pending route into a platform,
award, or payment observation.
"""

from __future__ import annotations

from .scanner_authentication_scope import current_source_scope, outside_current_source_scope, current_source_deadline

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import stat
from typing import Callable

from .scanner_platform_handoff import (
    MAX_RECEIPT_BYTES, PlatformHandoffDenied, PlatformJobOrigin,
    prepare_platform_handoff, verify_platform_handoff,
)
from .scanner_submission_queue import SubmissionGrant


_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_MAX_ROUTE_INDEX_ENTRIES = 512
_MAX_ROUTE_REVIEW_PAGE = 100


class PlatformRouteStoreHeld(ValueError):
    """The route, private file, or independent source no longer matches."""


@dataclass(frozen=True)
class RouteLookup:
    owner_id: str
    program_id: str
    job_id: str
    queue_id: str
    handoff_id: str
    collector_sha256: str


@dataclass(frozen=True)
class CollectorSource:
    record: dict
    trusted_collector_hashes: frozenset[str]


@dataclass(frozen=True)
class VerificationSource:
    trusted_verification_hashes: frozenset[str]


@dataclass(frozen=True)
class QueueSource:
    receipt: dict
    trusted_receipt_hashes: frozenset[str]


@dataclass(frozen=True)
class OriginSource:
    origin: PlatformJobOrigin
    trusted_origin_hashes: frozenset[str]


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise PlatformRouteStoreHeld("Canonical bounded route required") from exc


def _current(value: datetime | None) -> datetime:
    result = datetime.now(timezone.utc) if value is None else value
    if (type(result) is not datetime or result.tzinfo is None
            or result.utcoffset() is None
            or result.utcoffset().total_seconds() != 0):
        raise PlatformRouteStoreHeld("UTC route clock required")
    return result


def _unique(pairs: list[tuple[str, object]]) -> dict:
    value = {}
    for key, item in pairs:
        if key in value:
            raise PlatformRouteStoreHeld("Duplicate saved route field")
        value[key] = item
    return value


class OfflinePlatformRouteStore:
    """Write one pending receipt per route and reload against trusted sources.

    Readers must fetch and authenticate separate server-owned records. They may
    use ``RouteLookup`` only as an identity lookup, never as a trust assertion.
    No default reader or route-derived fallback is available.
    """

    def __init__(self, private_root: Path, *,
                 read_collector: Callable[[RouteLookup], CollectorSource],
                 read_verification: Callable[[RouteLookup], VerificationSource],
                 read_grant: Callable[[RouteLookup], SubmissionGrant],
                 read_queue: Callable[[RouteLookup], QueueSource],
                 read_origin: Callable[[RouteLookup], OriginSource],
                 authentication_scope: Callable | None = None):
        if authentication_scope is not None and not callable(authentication_scope):
            raise ValueError("Current-source authentication scope must be callable")
        self._authentication_scope = authentication_scope
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or any(not callable(reader) for reader in (
                    read_collector, read_verification, read_grant,
                    read_queue, read_origin))):
            raise PlatformRouteStoreHeld("Private root and independent source readers required")
        try:
            if (private_root.is_symlink()
                    or private_root.resolve(strict=True) != private_root):
                raise PlatformRouteStoreHeld("Unchanged private route root required")
            info = private_root.lstat()
        except OSError as exc:
            raise PlatformRouteStoreHeld("Private route root unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise PlatformRouteStoreHeld("Owner-only route root required")
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)
        self._read_collector = read_collector
        self._read_verification = read_verification
        self._read_grant = read_grant
        self._read_queue = read_queue
        self._read_origin = read_origin

    def _directory(self) -> int:
        try:
            descriptor = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY
                | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise PlatformRouteStoreHeld("Private route directory unavailable") from exc
        info = os.fstat(descriptor)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != self._root_identity):
            os.close(descriptor)
            raise PlatformRouteStoreHeld("Private route directory changed")
        return descriptor

    @current_source_scope
    def _authenticated(self, route: dict, now: datetime) -> dict:
        if type(route) is not dict:
            raise PlatformRouteStoreHeld("Exact pending route required")
        for name in ("owner_id", "program_id", "job_id"):
            value = route.get(name)
            if type(value) is not str or _ID.fullmatch(value) is None:
                raise PlatformRouteStoreHeld("Bounded route lookup required")
        for name in ("queue_id", "handoff_id", "route_id",
                     "collector_sha256"):
            value = route.get(name)
            if type(value) is not str or _SHA.fullmatch(value) is None:
                raise PlatformRouteStoreHeld("Exact route lookup required")
        recorded_at = route.get("recorded_at")
        if (type(recorded_at) is not int or recorded_at < 1
                or recorded_at > int(now.timestamp())):
            raise PlatformRouteStoreHeld("Current route recording required")
        lookup = RouteLookup(route["owner_id"], route["program_id"],
                             route["job_id"], route["queue_id"],
                             route["handoff_id"], route["collector_sha256"])
        try:
            collector = self._read_collector(lookup)
            verification = self._read_verification(lookup)
            grant = self._read_grant(lookup)
            queue = self._read_queue(lookup)
            origin = self._read_origin(lookup)
        except Exception as exc:
            raise PlatformRouteStoreHeld("Independent route source unavailable") from exc
        if (type(collector) is not CollectorSource
                or type(verification) is not VerificationSource
                or type(grant) is not SubmissionGrant
                or type(queue) is not QueueSource
                or type(origin) is not OriginSource
                or collector.record.get("collector_sha256") !=
                   lookup.collector_sha256
                or grant.collector_sha256 != lookup.collector_sha256):
            raise PlatformRouteStoreHeld("Exact independent route sources required")
        # The original preparation recorded seconds. Reconstruct within that
        # second to compare every field, then separately enforce current expiry.
        recorded = datetime.fromtimestamp(recorded_at, timezone.utc)
        replay_time = recorded + timedelta(microseconds=999999)
        try:
            expected = prepare_platform_handoff(
                collector.record, lookup.handoff_id, grant, queue.receipt,
                origin.origin,
                trusted_collector_hashes=collector.trusted_collector_hashes,
                trusted_verification_hashes=(
                    verification.trusted_verification_hashes),
                trusted_queue_receipt_hashes=queue.trusted_receipt_hashes,
                trusted_origin_hashes=origin.trusted_origin_hashes,
                now=replay_time)
            if expected != route:
                raise PlatformRouteStoreHeld("Saved route differs from trusted sources")
            verify_platform_handoff(route,
                trusted_route_hashes=frozenset({expected["receipt_sha256"]}),
                now=now)
        except (PlatformHandoffDenied, TypeError, KeyError, OverflowError,
                ValueError) as exc:
            raise PlatformRouteStoreHeld("Pending route provenance or expiry differs") from exc
        current_source_deadline(self, datetime.fromtimestamp(expected["expires_at"], timezone.utc))
        return expected

    @current_source_scope
    def prepare(self, lookup: RouteLookup, *,
                now: datetime | None = None) -> dict:
        """Prepare a pending route from independent current source readers.

        This is a read-only preparation step. The caller can check the exact
        platform/job identity before passing the receipt to ``put``, which
        reloads all five sources again before writing it.
        """
        current = _current(now)
        if (type(lookup) is not RouteLookup
                or any(type(getattr(lookup, name)) is not str
                       or _ID.fullmatch(getattr(lookup, name)) is None
                       for name in ("owner_id", "program_id", "job_id"))
                or any(type(getattr(lookup, name)) is not str
                       or _SHA.fullmatch(getattr(lookup, name)) is None
                       for name in ("queue_id", "handoff_id",
                                    "collector_sha256"))):
            raise PlatformRouteStoreHeld("Exact route-source lookup required")
        try:
            collector = self._read_collector(lookup)
            verification = self._read_verification(lookup)
            grant = self._read_grant(lookup)
            queue = self._read_queue(lookup)
            origin = self._read_origin(lookup)
        except Exception as exc:
            raise PlatformRouteStoreHeld(
                "Independent route source unavailable") from exc
        if (type(collector) is not CollectorSource
                or type(verification) is not VerificationSource
                or type(grant) is not SubmissionGrant
                or type(queue) is not QueueSource
                or type(origin) is not OriginSource
                or type(queue.receipt) is not dict
                or type(origin.origin) is not PlatformJobOrigin
                or collector.record.get("collector_sha256") !=
                   lookup.collector_sha256
                or grant.collector_sha256 != lookup.collector_sha256
                or origin.origin.owner_id != lookup.owner_id
                or origin.origin.program_id != lookup.program_id
                or origin.origin.job_id != lookup.job_id
                or queue.receipt.get("owner_id") != lookup.owner_id
                or queue.receipt.get("program_id") != lookup.program_id
                or queue.receipt.get("queue_id") != lookup.queue_id
                or queue.receipt.get("handoff_id") != lookup.handoff_id):
            raise PlatformRouteStoreHeld(
                "Route sources differ from exact queued job identity")
        current_source_deadline(self, grant.expires_at)
        try:
            return prepare_platform_handoff(
                collector.record, lookup.handoff_id, grant, queue.receipt,
                origin.origin,
                trusted_collector_hashes=collector.trusted_collector_hashes,
                trusted_verification_hashes=(
                    verification.trusted_verification_hashes),
                trusted_queue_receipt_hashes=queue.trusted_receipt_hashes,
                trusted_origin_hashes=origin.trusted_origin_hashes,
                now=current)
        except (PlatformHandoffDenied, TypeError, KeyError, ValueError) as exc:
            raise PlatformRouteStoreHeld(
                "Current verified report route could not be prepared") from exc

    @outside_current_source_scope
    def put(self, route: dict, *, now: datetime | None = None) -> dict:
        """Authenticate, then write one private, non-replaceable pending receipt."""
        current = _current(now)
        checked = self._authenticated(route, current)
        payload = _canonical(checked)
        if not 1 <= len(payload) <= MAX_RECEIPT_BYTES:
            raise PlatformRouteStoreHeld("Bounded pending route required")
        directory = self._directory()
        try:
            try:
                descriptor = os.open(checked["route_id"] + ".json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory)
            except FileExistsError as exc:
                raise PlatformRouteStoreHeld("Pending route already stored") from exc
            with os.fdopen(descriptor, "wb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory)
        except OSError as exc:
            # A partially written file remains a non-replayable hold.
            raise PlatformRouteStoreHeld("Private route write failed") from exc
        finally:
            os.close(directory)
        return {"route_id": checked["route_id"],
                "receipt_sha256": checked["receipt_sha256"],
                "status": "pending_offline", "delivery_attempted": False}

    def load(self, route_id: str, *, owner_id: str,
             now: datetime | None = None) -> dict:
        """Reload exact bytes and recheck all independent current sources."""
        current = _current(now)
        if (type(route_id) is not str or _SHA.fullmatch(route_id) is None
                or type(owner_id) is not str or _ID.fullmatch(owner_id) is None):
            raise PlatformRouteStoreHeld("Exact owner route lookup required")
        directory = self._directory()
        try:
            try:
                descriptor = os.open(route_id + ".json", os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            except OSError as exc:
                raise PlatformRouteStoreHeld("Saved route unavailable") from exc
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                        or before.st_nlink != 1 or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_RECEIPT_BYTES):
                    raise PlatformRouteStoreHeld("Saved route is not private")
                raw = os.read(descriptor, MAX_RECEIPT_BYTES + 1)
                after = os.fstat(descriptor)
                if (len(raw) != before.st_size
                        or (before.st_dev, before.st_ino, before.st_size,
                            before.st_mtime_ns, before.st_ctime_ns) !=
                           (after.st_dev, after.st_ino, after.st_size,
                            after.st_mtime_ns, after.st_ctime_ns)):
                    raise PlatformRouteStoreHeld("Saved route changed while reading")
            finally:
                os.close(descriptor)
        finally:
            os.close(directory)
        try:
            route = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
            if (type(route) is not dict or _canonical(route) != raw
                    or route.get("route_id") != route_id
                    or route.get("owner_id") != owner_id):
                raise PlatformRouteStoreHeld("Saved owner route differs")
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise PlatformRouteStoreHeld("Saved route format unavailable") from exc
        return self._authenticated(route, current)

    def list_current(self, *, owner_id: str, limit: int = 50,
                     offset: int = 0,
                     now: datetime | None = None) -> tuple[list[dict], bool]:
        """List current authenticated routes belonging to one owner.

        The index is private and bounded. File contents are treated only as
        candidate owner selectors; each returned route is then reloaded by
        ``load`` and reconstructed from the five independent trusted readers.
        Invalid, expired, foreign-owner, and malformed entries are omitted.
        """
        current = _current(now)
        if (type(owner_id) is not str or _ID.fullmatch(owner_id) is None
                or type(limit) is not int
                or not 1 <= limit <= _MAX_ROUTE_REVIEW_PAGE
                or type(offset) is not int
                or not 0 <= offset <= _MAX_ROUTE_INDEX_ENTRIES):
            raise PlatformRouteStoreHeld("Exact owner and bounded page required")
        directory = self._directory()
        try:
            try:
                names = os.listdir(directory)
            except OSError as exc:
                raise PlatformRouteStoreHeld("Private route index unavailable") from exc
        finally:
            os.close(directory)
        if len(names) > _MAX_ROUTE_INDEX_ENTRIES:
            raise PlatformRouteStoreHeld("Private route index exceeds its bound")
        route_ids = sorted(name[:-5] for name in names
            if type(name) is str and name.endswith(".json")
            and _SHA.fullmatch(name[:-5]) is not None)
        owned: list[dict] = []
        for route_id in route_ids:
            try:
                candidate = self._read_candidate(route_id)
            except PlatformRouteStoreHeld:
                continue
            if type(candidate) is not dict or candidate.get("owner_id") != owner_id:
                continue
            try:
                route = self.load(route_id, owner_id=owner_id, now=current)
            except PlatformRouteStoreHeld:
                continue
            if (route.get("status") == "pending_offline"
                    and route.get("delivery_attempted") is False
                    and route.get("payment_observed") is False):
                owned.append(route)
        owned.sort(key=lambda route: (-route["recorded_at"], route["route_id"]))
        return owned[offset:offset + limit], offset + limit < len(owned)

    def _read_candidate(self, route_id: str) -> dict:
        """Read a private index candidate without treating it as authority."""
        directory = self._directory()
        try:
            try:
                descriptor = os.open(route_id + ".json", os.O_RDONLY |
                    getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            except OSError as exc:
                raise PlatformRouteStoreHeld("Saved route candidate unavailable") from exc
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode)
                        or before.st_uid != os.geteuid()
                        or before.st_nlink != 1 or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_RECEIPT_BYTES):
                    raise PlatformRouteStoreHeld("Saved route candidate is not private")
                raw = os.read(descriptor, MAX_RECEIPT_BYTES + 1)
                after = os.fstat(descriptor)
                if (len(raw) != before.st_size
                        or (before.st_dev, before.st_ino, before.st_size,
                            before.st_mtime_ns, before.st_ctime_ns)
                        != (after.st_dev, after.st_ino, after.st_size,
                            after.st_mtime_ns, after.st_ctime_ns)):
                    raise PlatformRouteStoreHeld("Saved route candidate changed")
            finally:
                os.close(descriptor)
        finally:
            os.close(directory)
        try:
            value = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
            if (type(value) is not dict or _canonical(value) != raw
                    or value.get("route_id") != route_id):
                raise PlatformRouteStoreHeld("Saved route candidate is invalid")
            return value
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise PlatformRouteStoreHeld("Saved route candidate is invalid") from exc
