"""Authenticate and retain an offline submission-queue receipt.

The write-once receipt is separate from the queue packet.  A local MAC detects
changes to this record, while independent source readers and the original
private packet are rechecked on every load.  Neither record grants delivery.
"""

from __future__ import annotations

from .scanner_authentication_scope import current_source_scope, outside_current_source_scope, current_source_deadline

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
from typing import Callable

from .scanner_platform_route_store import (
    CollectorSource, QueueSource, RouteLookup, VerificationSource,
)
from .scanner_report_projection import (
    ScannerReportProjectionHeld, _PACKET_KEYS,
    _parse_packet, _private_directory, _read_packet,
)
from .scanner_submission_queue import (
    MAX_REPORT_BYTES, OfflineSubmissionQueue, SubmissionGrant,
    SubmissionQueueDenied, _checked_grant, _checked_handoff, _digest, _sha,
)


PROFILE = "authenticated_offline_queue_receipt_v2"
MAX_RECORD_BYTES = 4096
_PACKET_PROFILE = "offline_verified_submission_handoff_v1"
_RECEIPT_KEYS = frozenset({
    "queue_id", "status", "delivery_attempted", "owner_id", "program_id",
    "handoff_id", "report_content_sha256",
})
_RECORD_KEYS = frozenset({
    "profile", "receipt", "packet_sha256", "job_id", "recorded_at",
    "mac_sha256",
})
_MAC_PREFIX = b"chosenbbh.offline-queue-receipt.v1\n"


class QueueReceiptStoreHeld(ValueError):
    """The receipt, packet, grant, or independently trusted evidence differs."""


@dataclass(frozen=True)
class QueueLookup:
    owner_id: str
    program_id: str
    queue_id: str
    handoff_id: str
    collector_sha256: str | None = None
    job_id: str | None = None


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise QueueReceiptStoreHeld("Canonical queue receipt required") from exc


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise QueueReceiptStoreHeld("Duplicate queue receipt field")
        result[key] = value
    return result


def _now(value: datetime | None) -> datetime:
    result = datetime.now(timezone.utc) if value is None else value
    if (type(result) is not datetime or result.tzinfo is None
            or result.utcoffset() is None
            or result.utcoffset().total_seconds() != 0):
        raise QueueReceiptStoreHeld("UTC queue receipt clock required")
    return result


def _grant_packet(grant: SubmissionGrant) -> dict:
    value = asdict(grant)
    return {**value, "checked_at": grant.checked_at.isoformat(),
            "expires_at": grant.expires_at.isoformat()}


class OfflineQueueReceiptStore:
    """Private receipt store using three independent, injected source readers.

    Readers must authenticate their returned records elsewhere.  The lookup is
    only an identity, never an assertion that a collector hash, verifier digest,
    or grant copied from the packet is trusted.
    """

    def __init__(self, private_root: Path, queue: OfflineSubmissionQueue, *,
                 trust_key: bytes,
                 read_collector: Callable[[QueueLookup], CollectorSource],
                 read_verification: Callable[[QueueLookup], VerificationSource],
                 read_grant: Callable[[QueueLookup], SubmissionGrant],
                 authentication_scope: Callable | None = None):
        if authentication_scope is not None and not callable(authentication_scope):
            raise ValueError("Current-source authentication scope must be callable")
        self._authentication_scope = authentication_scope
        if (type(queue) is not OfflineSubmissionQueue
                or type(trust_key) is not bytes or len(trust_key) != 32
                or not all(callable(reader) for reader in (
                    read_collector, read_verification, read_grant))
                or not isinstance(private_root, Path)
                or not private_root.is_absolute()):
            raise QueueReceiptStoreHeld("Private queue, key, and independent readers required")
        try:
            if (private_root.is_symlink()
                    or private_root.resolve(strict=True) != private_root):
                raise QueueReceiptStoreHeld("Unchanged private receipt root required")
            info = private_root.lstat()
        except OSError as exc:
            raise QueueReceiptStoreHeld("Private receipt root unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) == queue._root_identity):
            raise QueueReceiptStoreHeld("Separate owner-private receipt root required")
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)
        self.queue = queue
        self._key = trust_key
        self._read_collector = read_collector
        self._read_verification = read_verification
        self._read_grant = read_grant

    def _directory(self) -> int:
        try:
            return _private_directory(self.private_root, self._root_identity)
        except ScannerReportProjectionHeld as exc:
            raise QueueReceiptStoreHeld("Private receipt directory changed") from exc

    def _mac(self, body: dict) -> str:
        return hmac.new(self._key, _MAC_PREFIX + _canonical(body),
                        hashlib.sha256).hexdigest()

    @current_source_scope
    def _authenticate(self, receipt: dict, lookup: QueueLookup,
                      current: datetime) -> tuple[QueueSource, str]:
        try:
            if (type(receipt) is not dict or set(receipt) != _RECEIPT_KEYS
                    or receipt["status"] != "pending_offline"
                    or receipt["delivery_attempted"] is not False
                    or receipt["owner_id"] != lookup.owner_id
                    or receipt["program_id"] != lookup.program_id
                    or receipt["queue_id"] != lookup.queue_id
                    or receipt["handoff_id"] != lookup.handoff_id):
                raise QueueReceiptStoreHeld("Exact pending queue receipt required")
            if (lookup.job_id is not None
                    and (type(lookup.job_id) is not str
                         or not lookup.job_id or len(lookup.job_id) > 128)):
                raise QueueReceiptStoreHeld("Exact current job identity required")
            for name in ("queue_id", "handoff_id", "report_content_sha256"):
                _sha(receipt[name])
            collector = self._read_collector(lookup)
            verification = self._read_verification(lookup)
            grant = self._read_grant(lookup)
            if (type(collector) is not CollectorSource
                    or type(verification) is not VerificationSource
                    or type(grant) is not SubmissionGrant):
                raise QueueReceiptStoreHeld("Independent queue source unavailable")
            if (lookup.collector_sha256 is not None
                    and (type(lookup.collector_sha256) is not str
                         or len(lookup.collector_sha256) != 64
                         or any(char not in "0123456789abcdef"
                                for char in lookup.collector_sha256)
                         or collector.record.get("collector_sha256") !=
                            lookup.collector_sha256)):
                raise QueueReceiptStoreHeld(
                    "Queue collector differs from exact route identity")
            handoff = _checked_handoff(collector.record, lookup.handoff_id,
                collector.trusted_collector_hashes,
                verification.trusted_verification_hashes, current)
            _checked_grant(grant, handoff, collector.record,
                           receipt["report_content_sha256"], current)
            queue_fd = _private_directory(self.queue.private_root,
                                          self.queue._root_identity)
            try:
                raw = _read_packet(queue_fd, lookup.queue_id)
            finally:
                os.close(queue_fd)
            packet = _parse_packet(raw)
            report = packet.get("report_text")
            if (type(packet) is not dict or set(packet) != _PACKET_KEYS
                    or packet["profile"] != _PACKET_PROFILE
                    or packet["status"] != "pending_offline"
                    or packet["delivery_attempted"] is not False
                    or packet["queue_id"] != lookup.queue_id
                    or packet["collector_sha256"] !=
                       collector.record["collector_sha256"]
                    or packet["handoff"] != handoff
                    or packet["grant"] != _grant_packet(grant)
                    or type(report) is not str):
                raise QueueReceiptStoreHeld("Queue packet differs from independent sources")
            body = report.encode("utf-8")
            if (not 1 <= len(body) <= MAX_REPORT_BYTES
                    or any(ord(char) < 32 and char not in "\n\t"
                           for char in report)
                    or hashlib.sha256(body).hexdigest() !=
                       receipt["report_content_sha256"]
                    or packet["report_content_sha256"] !=
                       receipt["report_content_sha256"]):
                raise QueueReceiptStoreHeld("Queue report content differs")
            expected_id = _digest({"owner_id": grant.owner_id,
                "program_id": grant.program_id,
                "candidate_id": handoff["candidate_id"]})
            if expected_id != lookup.queue_id:
                raise QueueReceiptStoreHeld("Queue identity differs")
            expected_receipt = {
                "queue_id": expected_id, "status": "pending_offline",
                "delivery_attempted": False, "owner_id": grant.owner_id,
                "program_id": grant.program_id,
                "handoff_id": lookup.handoff_id,
                "report_content_sha256": hashlib.sha256(body).hexdigest(),
            }
            if receipt != expected_receipt:
                raise QueueReceiptStoreHeld("Queue receipt differs from packet")
            current_source_deadline(self, grant.expires_at)
            return QueueSource(dict(expected_receipt),
                               frozenset({_digest(expected_receipt)})), \
                hashlib.sha256(raw).hexdigest()
        except QueueReceiptStoreHeld:
            raise
        except (ScannerReportProjectionHeld, SubmissionQueueDenied,
                OSError, KeyError, TypeError, ValueError, AttributeError,
                UnicodeError) as exc:
            raise QueueReceiptStoreHeld("Current independent queue proof unavailable") from exc

    @outside_current_source_scope
    def put(self, receipt: dict, *, job_id: str | None = None,
            collector_sha256: str | None = None, now: datetime | None = None) -> QueueSource:
        """Save an exact enqueue receipt once; retain no report text here.

        Current-route readers require the authenticated originating collector
        digest, supplied by the workflow rather than inferred from a receipt.
        Legacy standalone readers may omit it; their existing checks remain.
        """
        current = _now(now)
        if type(receipt) is not dict:
            raise QueueReceiptStoreHeld("Exact pending queue receipt required")
        try:
            lookup = QueueLookup(receipt["owner_id"], receipt["program_id"],
                                 _sha(receipt["queue_id"]),
                                 _sha(receipt["handoff_id"]),
                                 collector_sha256=(None if collector_sha256 is None
                                     else _sha(collector_sha256)), job_id=job_id)
        except (KeyError, TypeError, SubmissionQueueDenied) as exc:
            raise QueueReceiptStoreHeld("Exact queue lookup required") from exc
        source, packet_sha = self._authenticate(receipt, lookup, current)
        body = {"profile": PROFILE, "receipt": source.receipt,
                "packet_sha256": packet_sha,
                "job_id": lookup.job_id,
                "recorded_at": int(current.timestamp())}
        record = {**body, "mac_sha256": self._mac(body)}
        payload = _canonical(record)
        if len(payload) > MAX_RECORD_BYTES:
            raise QueueReceiptStoreHeld("Bounded queue receipt required")
        directory = self._directory()
        try:
            try:
                descriptor = os.open(lookup.queue_id + ".json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory)
            except FileExistsError as exc:
                raise QueueReceiptStoreHeld("Queue receipt already stored") from exc
            with os.fdopen(descriptor, "wb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory)
            return source
        except OSError as exc:
            raise QueueReceiptStoreHeld("Queue receipt could not be saved") from exc
        finally:
            os.close(directory)

    def load(self, queue_id: str, *, owner_id: str, program_id: str,
             handoff_id: str, collector_sha256: str | None = None,
             job_id: str | None = None,
             now: datetime | None = None) -> QueueSource:
        """Recheck MAC, original packet and three independent source records."""
        current = _now(now)
        try:
            _sha(queue_id)
            _sha(handoff_id)
        except SubmissionQueueDenied as exc:
            raise QueueReceiptStoreHeld("Exact queue lookup required") from exc
        lookup = QueueLookup(owner_id, program_id, queue_id, handoff_id,
                             collector_sha256, job_id)
        if (job_id is not None
                and (type(job_id) is not str or not job_id
                     or len(job_id) > 128)):
            raise QueueReceiptStoreHeld("Exact current job identity required")
        directory = self._directory()
        try:
            try:
                descriptor = os.open(queue_id + ".json", os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            except OSError as exc:
                raise QueueReceiptStoreHeld("Saved queue receipt unavailable") from exc
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                        or before.st_nlink != 1 or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_RECORD_BYTES):
                    raise QueueReceiptStoreHeld("Saved queue receipt is not private")
                raw = os.read(descriptor, MAX_RECORD_BYTES + 1)
                after = os.fstat(descriptor)
                if (len(raw) != before.st_size
                        or (before.st_dev, before.st_ino, before.st_size,
                            before.st_mtime_ns, before.st_ctime_ns) !=
                           (after.st_dev, after.st_ino, after.st_size,
                            after.st_mtime_ns, after.st_ctime_ns)):
                    raise QueueReceiptStoreHeld("Saved queue receipt changed during read")
            finally:
                os.close(descriptor)
        finally:
            os.close(directory)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
            if (type(record) is not dict or set(record) != _RECORD_KEYS
                    or _canonical(record) != raw
                    or record["profile"] != PROFILE
                    or record["job_id"] != job_id
                    or type(record["recorded_at"]) is not int
                    or not 0 < record["recorded_at"] <= int(current.timestamp())
                    or type(record["packet_sha256"]) is not str
                    or _sha(record["packet_sha256"]) !=
                       record["packet_sha256"]
                    or type(record["mac_sha256"]) is not str
                    or not hmac.compare_digest(record["mac_sha256"], self._mac({
                        key: value for key, value in record.items()
                        if key != "mac_sha256"}))):
                raise QueueReceiptStoreHeld("Saved queue receipt authentication failed")
            source, packet_sha = self._authenticate(record["receipt"], lookup,
                                                    current)
            if packet_sha != record["packet_sha256"]:
                raise QueueReceiptStoreHeld("Saved queue packet changed")
            return source
        except QueueReceiptStoreHeld:
            raise
        except (UnicodeError, ValueError, TypeError, KeyError,
                json.JSONDecodeError, RecursionError, SubmissionQueueDenied) as exc:
            raise QueueReceiptStoreHeld("Saved queue receipt malformed") from exc


@dataclass(frozen=True)
class AuthenticatedQueueReceiptReader:
    """Adapt durable queue readback to the platform-route source contract.

    The wrapped store reopens the receipt and original queue packet on every
    call, then rechecks current collector, verifier, and grant readers. Those
    callbacks must resolve current records for the exact job; this adapter
    never accepts a receipt copied from a route or caller payload.
    """

    store: OfflineQueueReceiptStore
    clock: Callable[[], datetime] | None = None

    def __call__(self, lookup: RouteLookup) -> QueueSource:
        if (type(self.store) is not OfflineQueueReceiptStore
                or type(lookup) is not RouteLookup
                or any(type(getattr(lookup, name)) is not str
                       or not getattr(lookup, name)
                       or len(getattr(lookup, name)) > 128
                       for name in ("owner_id", "program_id", "job_id"))
                or any(type(getattr(lookup, name)) is not str
                       or len(getattr(lookup, name)) != 64
                       or any(char not in "0123456789abcdef"
                              for char in getattr(lookup, name))
                for name in ("queue_id", "handoff_id",
                             "collector_sha256"))
                or self.clock is not None and not callable(self.clock)):
            raise QueueReceiptStoreHeld("Exact current route lookup required")
        moment = None if self.clock is None else self.clock()
        try:
            result = self.store.load(lookup.queue_id,
                owner_id=lookup.owner_id, program_id=lookup.program_id,
                handoff_id=lookup.handoff_id,
                collector_sha256=lookup.collector_sha256,
                job_id=lookup.job_id, now=moment)
        except QueueReceiptStoreHeld:
            raise
        except Exception as exc:
            raise QueueReceiptStoreHeld(
                "Authenticated current queue receipt unavailable") from exc
        if (type(result) is not QueueSource
                or result.receipt.get("owner_id") != lookup.owner_id
                or result.receipt.get("program_id") != lookup.program_id
                or result.receipt.get("queue_id") != lookup.queue_id
                or result.receipt.get("handoff_id") != lookup.handoff_id):
            raise QueueReceiptStoreHeld("Queue receipt differs from route identity")
        return result
