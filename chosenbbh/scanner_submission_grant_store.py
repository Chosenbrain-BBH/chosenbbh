"""Write-once local retention of an existing, independently checked grant.

This store cannot decide report eligibility. Its external policy callback must
recheck that decision at every use; separate collector, verifier, and report
readers authenticate the other inputs. The saved file and its MAC are never a
substitute for those current sources, and no platform request occurs here.
"""

from __future__ import annotations

from .scanner_authentication_scope import current_source_scope, outside_current_source_scope, current_source_deadline

from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Callable

from .scanner_platform_route_store import (
    CollectorSource, RouteLookup, VerificationSource,
)
from .scanner_submission_queue import (
    MAX_REPORT_BYTES, SubmissionGrant,
    _checked_grant, _checked_handoff,
)


PROFILE = "authenticated_offline_submission_grant_v2"
MAX_RECORD_BYTES = 4096
_MAC_PREFIX = b"chosenbbh.submission-grant-store.v1\n"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_GRANT_KEYS = frozenset(field.name for field in fields(SubmissionGrant))
_RECORD_KEYS = frozenset({
    "profile", "owner_id", "program_id", "handoff_id", "grant",
    "grant_sha256", "report_content_sha256", "collector_sha256",
    "job_id", "queue_id", "recorded_at", "mac_sha256",
})


class SubmissionGrantStoreHeld(ValueError):
    """The grant, its current sources, or private saved record is unavailable."""


@dataclass(frozen=True)
class GrantLookup:
    owner_id: str
    program_id: str
    handoff_id: str
    collector_sha256: str | None = None
    job_id: str | None = None
    queue_id: str | None = None


@dataclass(frozen=True)
class ReportTextSource:
    """Text plus a digest pinned by a separate protected report source."""

    text: str
    trusted_report_sha256s: frozenset[str]


@dataclass(frozen=True)
class StoredSubmissionGrantReceipt:
    handoff_id: str
    grant_sha256: str
    status: str = "stored_offline"


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise SubmissionGrantStoreHeld("Canonical bounded grant required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _unique(pairs: list[tuple[str, object]]) -> dict:
    value = {}
    for name, item in pairs:
        if name in value:
            raise SubmissionGrantStoreHeld("Duplicate saved grant field")
        value[name] = item
    return value


def _utc(value: datetime | None) -> datetime:
    current = datetime.now(timezone.utc) if value is None else value
    if (type(current) is not datetime or current.tzinfo is None
            or current.utcoffset() is None
            or current.utcoffset().total_seconds() != 0):
        raise SubmissionGrantStoreHeld("UTC grant clock required")
    return current


def _grant_packet(grant: SubmissionGrant) -> dict:
    if type(grant) is not SubmissionGrant:
        raise SubmissionGrantStoreHeld("Existing typed submission grant required")
    value = asdict(grant)
    return {**value, "checked_at": grant.checked_at.isoformat(),
            "expires_at": grant.expires_at.isoformat()}


def _parse_grant(value: object) -> SubmissionGrant:
    if type(value) is not dict or set(value) != _GRANT_KEYS:
        raise SubmissionGrantStoreHeld("Exact saved submission grant required")
    times = {}
    for name in ("checked_at", "expires_at"):
        raw = value[name]
        if type(raw) is not str:
            raise SubmissionGrantStoreHeld("Canonical grant timestamp required")
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise SubmissionGrantStoreHeld("Saved grant timestamp invalid") from exc
        if _utc(parsed).isoformat() != raw:
            raise SubmissionGrantStoreHeld("Canonical UTC grant timestamp required")
        times[name] = parsed
    grant = SubmissionGrant(**{**value, **times})
    if _grant_packet(grant) != value:
        raise SubmissionGrantStoreHeld("Saved grant fields changed")
    return grant


class OfflineSubmissionGrantStore:
    """Durable grant cache with mandatory independent current revalidation.

    Callbacks must use protected sources other than this file, its MAC, and the
    queue packet. In particular, ``authenticate_policy`` must check current
    program policy and the original decision, not return the grant's booleans.
    The MAC key is supplied from separately protected configuration and must
    remain available across a restart. No default/fallback readers exist.
    """

    def __init__(self, private_root: Path, *, trust_key: bytes,
                 read_collector: Callable[[GrantLookup], CollectorSource],
                 read_verification: Callable[[GrantLookup], VerificationSource],
                 read_report_text: Callable[[GrantLookup], ReportTextSource],
                 authenticate_policy: Callable[
                     [SubmissionGrant, GrantLookup, datetime], bool],
                 read_sources: Callable[[GrantLookup], tuple] | None = None,
                 authentication_scope: Callable | None = None):
        if authentication_scope is not None and not callable(authentication_scope):
            raise ValueError("Current-source authentication scope must be callable")
        self._authentication_scope = authentication_scope
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or type(trust_key) is not bytes or len(trust_key) != 32
                or any(not callable(item) for item in (
                    read_collector, read_verification, read_report_text,
                    authenticate_policy))
                or read_sources is not None and not callable(read_sources)):
            raise SubmissionGrantStoreHeld(
                "Private root, external key, and independent readers required")
        try:
            if (private_root.is_symlink()
                    or private_root.resolve(strict=True) != private_root):
                raise SubmissionGrantStoreHeld("Unchanged private grant root required")
            info = private_root.lstat()
        except OSError as exc:
            raise SubmissionGrantStoreHeld("Private grant root unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise SubmissionGrantStoreHeld("Owner-private grant root required")
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)
        self._key = trust_key
        self._read_collector = read_collector
        self._read_verification = read_verification
        self._read_report_text = read_report_text
        self._authenticate_policy = authenticate_policy
        self._read_sources = read_sources

    def _directory(self) -> int:
        fd = -1
        try:
            fd = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY |
                         getattr(os, "O_NOFOLLOW", 0))
            info = os.fstat(fd)
        except OSError as exc:
            if fd >= 0:
                os.close(fd)
            raise SubmissionGrantStoreHeld("Private grant directory unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != self._root_identity):
            os.close(fd)
            raise SubmissionGrantStoreHeld("Private grant directory changed")
        return fd

    def _mac(self, body: dict) -> str:
        return hmac.new(self._key, _MAC_PREFIX + _canonical(body),
                        hashlib.sha256).hexdigest()

    @current_source_scope
    def _authenticate(self, grant: SubmissionGrant, lookup: GrantLookup,
                      current: datetime) -> tuple[dict, str, str]:
        try:
            if (type(grant) is not SubmissionGrant
                    or type(lookup) is not GrantLookup
                    or any(type(value) is not str or _ID.fullmatch(value) is None
                           for value in (lookup.owner_id, lookup.program_id))
                    or type(lookup.handoff_id) is not str
                    or _SHA.fullmatch(lookup.handoff_id) is None
                    or grant.owner_id != lookup.owner_id
                    or grant.program_id != lookup.program_id
                    or grant.handoff_id != lookup.handoff_id
                    or (lookup.job_id is None) != (lookup.queue_id is None)
                    or lookup.job_id is not None
                       and (type(lookup.job_id) is not str
                            or _ID.fullmatch(lookup.job_id) is None
                            or type(lookup.queue_id) is not str
                            or _SHA.fullmatch(lookup.queue_id) is None)
                    or lookup.collector_sha256 is not None
                       and (type(lookup.collector_sha256) is not str
                            or _SHA.fullmatch(lookup.collector_sha256) is None
                            or grant.collector_sha256 !=
                               lookup.collector_sha256)):
                raise SubmissionGrantStoreHeld("Exact grant lookup differs")
            if self._read_sources is None:
                collector = self._read_collector(lookup)
                verification = self._read_verification(lookup)
                report_source = self._read_report_text(lookup)
            else:
                # One request-local authenticated source read, not a cache.
                # The reader must independently reload current evidence and
                # report together; all bindings and policy are checked below.
                sources = self._read_sources(lookup)
                if type(sources) is not tuple or len(sources) != 3:
                    raise SubmissionGrantStoreHeld("Exact current grant source bundle required")
                collector, verification, report_source = sources
            if (type(collector) is not CollectorSource
                    or type(verification) is not VerificationSource
                    or type(report_source) is not ReportTextSource):
                raise SubmissionGrantStoreHeld("Independent grant sources unavailable")
            report_text = report_source.text
            if type(report_text) is not str:
                raise SubmissionGrantStoreHeld("Exact independent report text required")
            body = report_text.encode("utf-8")
            if (not 1 <= len(body) <= MAX_REPORT_BYTES
                    or any(ord(char) < 32 and char not in "\n\t"
                           for char in report_text)
                    or type(report_source.trusted_report_sha256s) is not frozenset
                    or not 1 <= len(report_source.trusted_report_sha256s) <= 500
                    or any(type(value) is not str or _SHA.fullmatch(value) is None
                           for value in report_source.trusted_report_sha256s)):
                raise SubmissionGrantStoreHeld("Bounded independently pinned report required")
            report_sha = hashlib.sha256(body).hexdigest()
            if report_sha not in report_source.trusted_report_sha256s:
                raise SubmissionGrantStoreHeld("Report text lacks independent provenance")
            handoff = _checked_handoff(collector.record, lookup.handoff_id,
                collector.trusted_collector_hashes,
                verification.trusted_verification_hashes, current)
            if lookup.job_id is not None:
                expected_queue_id = _digest({
                    "owner_id": grant.owner_id,
                    "program_id": grant.program_id,
                    "candidate_id": handoff["candidate_id"],
                })
                if lookup.queue_id != expected_queue_id:
                    raise SubmissionGrantStoreHeld(
                        "Grant queue identity differs from the exact candidate")
            _checked_grant(grant, handoff, collector.record, report_sha, current)
            if self._authenticate_policy(grant, lookup, current) is not True:
                raise SubmissionGrantStoreHeld("Current policy decision unavailable")
            current_source_deadline(self, grant.expires_at)
            return _grant_packet(grant), report_sha, collector.record["collector_sha256"]
        except SubmissionGrantStoreHeld:
            raise
        except Exception as exc:
            raise SubmissionGrantStoreHeld("Current independent grant sources failed") from exc

    @outside_current_source_scope
    def put(self, grant: SubmissionGrant, *, job_id: str | None = None,
            queue_id: str | None = None,
            now: datetime | None = None) -> StoredSubmissionGrantReceipt:
        """Write one checked grant, optionally pinned to exact job/queue IDs."""
        current = _utc(now)
        if type(grant) is not SubmissionGrant:
            raise SubmissionGrantStoreHeld("Existing typed submission grant required")
        lookup = GrantLookup(grant.owner_id, grant.program_id, grant.handoff_id,
                             grant.collector_sha256, job_id, queue_id)
        packet, report_sha, collector_sha = self._authenticate(grant, lookup,
                                                                current)
        grant_sha = _digest(packet)
        body = {"profile": PROFILE, "owner_id": lookup.owner_id,
            "program_id": lookup.program_id, "handoff_id": lookup.handoff_id,
            "grant": packet, "grant_sha256": grant_sha,
            "report_content_sha256": report_sha,
            "collector_sha256": collector_sha,
            "job_id": lookup.job_id, "queue_id": lookup.queue_id,
            "recorded_at": int(current.timestamp())}
        record = {**body, "mac_sha256": self._mac(body)}
        payload = _canonical(record)
        if len(payload) > MAX_RECORD_BYTES:
            raise SubmissionGrantStoreHeld("Saved grant exceeds bound")
        directory = self._directory()
        try:
            try:
                descriptor = os.open(lookup.handoff_id + ".json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory)
            except FileExistsError as exc:
                raise SubmissionGrantStoreHeld("Submission grant already stored") from exc
            with os.fdopen(descriptor, "wb") as output:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory)
        except OSError as exc:
            raise SubmissionGrantStoreHeld("Private grant could not be saved") from exc
        finally:
            os.close(directory)
        return StoredSubmissionGrantReceipt(lookup.handoff_id, grant_sha)

    def load(self, handoff_id: str, *, owner_id: str,
             program_id: str, collector_sha256: str | None = None,
             job_id: str | None = None, queue_id: str | None = None,
             now: datetime | None = None) -> SubmissionGrant:
        """Recheck a saved grant against the current independent sources."""
        current = _utc(now)
        lookup = GrantLookup(owner_id, program_id, handoff_id,
                             collector_sha256, job_id, queue_id)
        if (type(handoff_id) is not str or _SHA.fullmatch(handoff_id) is None
                or any(type(value) is not str or _ID.fullmatch(value) is None
                       for value in (owner_id, program_id))
                or collector_sha256 is not None
                   and (type(collector_sha256) is not str
                        or _SHA.fullmatch(collector_sha256) is None)
                or (job_id is None) != (queue_id is None)
                or job_id is not None
                   and (type(job_id) is not str or _ID.fullmatch(job_id) is None
                        or type(queue_id) is not str
                        or _SHA.fullmatch(queue_id) is None)):
            raise SubmissionGrantStoreHeld("Exact owner and handoff lookup required")
        directory = self._directory()
        descriptor = -1
        try:
            descriptor = os.open(handoff_id + ".json", os.O_RDONLY |
                getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            before = os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or before.st_nlink != 1 or before.st_mode & 0o077
                    or not 1 <= before.st_size <= MAX_RECORD_BYTES):
                raise SubmissionGrantStoreHeld("Owner-private saved grant required")
            raw = os.read(descriptor, MAX_RECORD_BYTES + 1)
            after = os.fstat(descriptor)
            if (len(raw) != before.st_size
                    or (before.st_dev, before.st_ino, before.st_size,
                        before.st_mtime_ns, before.st_ctime_ns) !=
                       (after.st_dev, after.st_ino, after.st_size,
                        after.st_mtime_ns, after.st_ctime_ns)):
                raise SubmissionGrantStoreHeld("Saved grant changed during read")
        except OSError as exc:
            raise SubmissionGrantStoreHeld("Saved submission grant unavailable") from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            os.close(directory)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            if (type(record) is not dict or set(record) != _RECORD_KEYS
                    or _canonical(record) != raw or record["profile"] != PROFILE
                    or record["owner_id"] != owner_id
                    or record["program_id"] != program_id
                    or record["handoff_id"] != handoff_id
                    or record["job_id"] != job_id
                    or record["queue_id"] != queue_id
                    or type(record["recorded_at"]) is not int
                    or not 0 < record["recorded_at"] <= int(current.timestamp())
                    or type(record["mac_sha256"]) is not str
                    or _SHA.fullmatch(record["mac_sha256"]) is None
                    or not hmac.compare_digest(record["mac_sha256"], self._mac({
                        key: value for key, value in record.items()
                        if key != "mac_sha256"}))):
                raise SubmissionGrantStoreHeld("Saved grant authentication failed")
            grant = _parse_grant(record["grant"])
            packet, report_sha, collector_sha = self._authenticate(grant, lookup,
                                                                    current)
            if (record["grant"] != packet
                    or record["grant_sha256"] != _digest(packet)
                    or record["report_content_sha256"] != report_sha
                    or record["collector_sha256"] != collector_sha):
                raise SubmissionGrantStoreHeld("Saved grant differs from current sources")
            # A changed source during the first join must not be returned.
            if self._authenticate(grant, lookup, current) != (
                    packet, report_sha, collector_sha):
                raise SubmissionGrantStoreHeld("Current grant sources changed")
            return grant
        except SubmissionGrantStoreHeld:
            raise
        except (UnicodeError, ValueError, TypeError, KeyError, OverflowError,
                RecursionError) as exc:
            raise SubmissionGrantStoreHeld("Saved submission grant malformed") from exc


@dataclass(frozen=True)
class AuthenticatedSubmissionGrantReader:
    """Adapt durable current grant reads to the platform-route source contract.

    The store reloads the saved grant and rechecks its collector, verifier,
    report, and current policy sources on every call. The route store performs
    the separate job-origin binding; this adapter never treats ``job_id`` as
    proof that a grant belongs to a platform job.
    """

    store: OfflineSubmissionGrantStore
    clock: Callable[[], datetime] | None = None

    def __call__(self, lookup: RouteLookup) -> SubmissionGrant:
        if (type(self.store) is not OfflineSubmissionGrantStore
                or type(lookup) is not RouteLookup
                or any(type(getattr(lookup, name)) is not str
                       or _ID.fullmatch(getattr(lookup, name)) is None
                       for name in ("owner_id", "program_id", "job_id"))
                or any(type(getattr(lookup, name)) is not str
                       or _SHA.fullmatch(getattr(lookup, name)) is None
                       for name in ("queue_id", "handoff_id",
                                    "collector_sha256"))
                or self.clock is not None and not callable(self.clock)):
            raise SubmissionGrantStoreHeld(
                "Exact current route lookup required")
        moment = None if self.clock is None else self.clock()
        try:
            grant = self.store.load(lookup.handoff_id,
                owner_id=lookup.owner_id, program_id=lookup.program_id,
                collector_sha256=lookup.collector_sha256,
                job_id=lookup.job_id, queue_id=lookup.queue_id,
                now=moment)
        except SubmissionGrantStoreHeld:
            raise
        except Exception as exc:
            raise SubmissionGrantStoreHeld(
                "Authenticated current submission grant unavailable") from exc
        if (type(grant) is not SubmissionGrant
                or grant.owner_id != lookup.owner_id
                or grant.program_id != lookup.program_id
                or grant.handoff_id != lookup.handoff_id):
            raise SubmissionGrantStoreHeld(
                "Submission grant differs from route identity")
        return grant
