"""Project one verified scanner outbox packet into a private review-only draft.

This is deliberately not a platform report or a delivery approval.  The caller
must authenticate the independent verification *and its evidence preimages*
against a separate trusted store, and authenticate the current owner/program
policy review against its source of record.  Digest equality alone cannot do
either job.  No scanner, model, network client, or submission worker is used.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Callable

from .scanner_campaign_plan import (
    CampaignPlanDenied, ReviewedAuthorization, ReviewedScope, _scope_binding,
    _validate,
)
from .scanner_collector import (
    IndependentVerificationReceipt, verification_receipt_digest,
)
from .scanner_submission_queue import (
    MAX_REPORT_BYTES, OfflineSubmissionQueue, SubmissionGrant,
    SubmissionQueueDenied, _HANDOFF_KEYS, _canonical, _checked_grant,
    _checked_handoff, _digest, _identifier, _sha,
)


PROFILE = "scanner_offline_report_review_draft_v1"
MAX_PACKET_BYTES = 256 * 1024
MAX_DRAFT_BYTES = 256 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024
_PACKET_KEYS = frozenset({
    "profile", "queue_id", "status", "delivery_attempted",
    "collector_sha256", "handoff", "grant", "report_content_sha256",
    "report_text",
})
_DRAFT_NAME = re.compile(r"[0-9a-f]{64}\.json\Z")
_DRAFT_KEYS = frozenset({
    "profile", "status", "owner_id", "program_id", "authorization_id",
    "queue_id", "packet_sha256", "collector_sha256", "handoff_id",
    "candidate_id", "policy_sha256", "scope_binding_sha256",
    "policy_review_receipt_sha256", "scope_kind", "scope_target",
    "verification_receipt_sha256", "verification_attestation_sha256",
    "positive_evidence_sha256", "negative_control_sha256",
    "impact_evidence_sha256", "unreviewed_report_text",
    "report_content_sha256", "drafted_at", "expires_at",
    "human_review_confirmed", "submission_authorized",
    "delivery_attempted", "platform_report_id", "draft_sha256",
})


class ScannerReportProjectionHeld(ValueError):
    """Exact packet, independent evidence, policy, or private storage failed."""


@dataclass(frozen=True)
class EvidencePreimages:
    """Redacted positive, negative-control, and impact evidence from a verifier.

    Each byte string must hash to the corresponding independent receipt field.
    The projector does not retain these bytes; the separate trusted verifier
    must retain them for actual review and authenticate their provenance.
    """

    positive: bytes
    negative_control: bytes
    impact: bytes


@dataclass(frozen=True)
class CurrentProgramReview:
    """Current owner/program policy record supplied by a trusted policy reader.

    ``authenticate_current_policy`` must check this exact review receipt against
    the persisted source of record, including program status and exclusions.
    This data class alone is not an authorization or a report permission.
    """

    program_id: str
    review_receipt_sha256: str
    authorization: ReviewedAuthorization
    scope: ReviewedScope
    report_submission_allowed: bool


def _current(now: datetime | None) -> datetime:
    value = datetime.now(timezone.utc) if now is None else now
    if (not isinstance(value, datetime) or value.tzinfo is None
            or value.utcoffset() is None):
        raise ScannerReportProjectionHeld("Timezone-aware current time required")
    return value


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ScannerReportProjectionHeld("Duplicate packet field")
        result[key] = value
    return result


def _private_directory(path: Path, identity: tuple[int, int]) -> int:
    try:
        if path.is_symlink() or path.resolve(strict=True) != path:
            raise ScannerReportProjectionHeld("Private directory path changed")
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY |
                             getattr(os, "O_NOFOLLOW", 0))
        info = os.fstat(descriptor)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != identity):
            os.close(descriptor)
            raise ScannerReportProjectionHeld("Private directory changed")
        return descriptor
    except OSError as exc:
        raise ScannerReportProjectionHeld("Private directory unavailable") from exc


def _read_packet(queue_fd: int, queue_id: str) -> bytes:
    try:
        descriptor = os.open(queue_id + ".json", os.O_RDONLY |
                             getattr(os, "O_NOFOLLOW", 0), dir_fd=queue_fd)
    except OSError as exc:
        raise ScannerReportProjectionHeld("Exact outbox packet unavailable") from exc
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or before.st_nlink != 1 or before.st_mode & 0o077
                or not 0 < before.st_size <= MAX_PACKET_BYTES):
            raise ScannerReportProjectionHeld("Outbox packet is not private")
        raw = os.read(descriptor, MAX_PACKET_BYTES + 1)
        after = os.fstat(descriptor)
        if (len(raw) != before.st_size
                or (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, before.st_ctime_ns) !=
                   (after.st_dev, after.st_ino, after.st_size,
                    after.st_mtime_ns, after.st_ctime_ns)):
            raise ScannerReportProjectionHeld("Outbox packet changed during read")
        return raw
    except OSError as exc:
        raise ScannerReportProjectionHeld("Outbox packet read failed") from exc
    finally:
        os.close(descriptor)


def _parse_packet(raw: bytes) -> dict:
    try:
        packet = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ScannerReportProjectionHeld("Outbox packet JSON is invalid") from exc
    try:
        if type(packet) is not dict or _canonical(packet) != raw:
            raise ScannerReportProjectionHeld("Outbox packet is not canonical")
    except SubmissionQueueDenied as exc:
        raise ScannerReportProjectionHeld("Outbox packet is not canonical") from exc
    return packet


def _grant(packet: dict) -> SubmissionGrant:
    data = packet["grant"]
    if (type(data) is not dict
            or set(data) != {field.name for field in fields(SubmissionGrant)}):
        raise ScannerReportProjectionHeld("Exact original outbox grant required")
    times = {}
    for field in ("checked_at", "expires_at"):
        value = data[field]
        if type(value) is not str:
            raise ScannerReportProjectionHeld("Canonical original grant time required")
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ScannerReportProjectionHeld("Original grant time invalid") from exc
        if _current(parsed).isoformat() != value:
            raise ScannerReportProjectionHeld("Canonical original grant time required")
        times[field] = parsed
    return SubmissionGrant(**{**data, **times})


def _evidence(receipt: IndependentVerificationReceipt,
              preimages: EvidencePreimages, handoff: dict,
              current: datetime,
              authenticate: Callable[[IndependentVerificationReceipt,
                                      EvidencePreimages], bool]) -> None:
    if (type(receipt) is not IndependentVerificationReceipt
            or type(preimages) is not EvidencePreimages
            or not callable(authenticate)
            or receipt.decision != "verified"
            or receipt.basis != "independent_reproduction"
            or type(receipt.verifier_id) is not str
            or receipt.verifier_id == handoff["tool"]
            or type(receipt.observed_at) is not int
            or not 0 < receipt.observed_at <= int(current.timestamp())
            or receipt.observed_at >= handoff["expires_at"]):
        raise ScannerReportProjectionHeld("Independent verified evidence required")
    try:
        for name in ("tool_report_id", "scanner_receipt_sha256",
                     "candidate_id", "program_id", "authorization_id",
                     "policy_sha256"):
            if getattr(receipt, name) != handoff[name]:
                raise ScannerReportProjectionHeld("Verification binding changed")
        _identifier(receipt.verifier_id)
        _sha(receipt.verifier_attestation_sha256)
        if (receipt.receipt_sha256 !=
                verification_receipt_digest(receipt)
                or receipt.receipt_sha256 !=
                   handoff["verification_receipt_sha256"]):
            raise ScannerReportProjectionHeld("Verification receipt changed")
        hashes = []
        for name, field in (("positive", "positive_evidence_sha256"),
                            ("negative_control", "negative_control_sha256"),
                            ("impact", "impact_evidence_sha256")):
            content = getattr(preimages, name)
            if (type(content) is not bytes
                    or not 1 <= len(content) <= MAX_EVIDENCE_BYTES):
                raise ScannerReportProjectionHeld("Bounded evidence preimage required")
            digest = hashlib.sha256(content).hexdigest()
            if digest != getattr(receipt, field) or digest != handoff[field]:
                raise ScannerReportProjectionHeld("Evidence preimage changed")
            hashes.append(digest)
        if len(set(hashes)) != 3 or authenticate(receipt, preimages) is not True:
            raise ScannerReportProjectionHeld("Independent evidence authentication failed")
    except (SubmissionQueueDenied, TypeError, ValueError, KeyError) as exc:
        if isinstance(exc, ScannerReportProjectionHeld):
            raise
        raise ScannerReportProjectionHeld("Independent evidence invalid") from exc


def _policy(review: CurrentProgramReview, handoff: dict,
            current: datetime,
            authenticate: Callable[[CurrentProgramReview], bool]) -> None:
    if (type(review) is not CurrentProgramReview
            or type(review.authorization) is not ReviewedAuthorization
            or type(review.scope) is not ReviewedScope
            or not callable(authenticate)):
        raise ScannerReportProjectionHeld("Current authenticated policy required")
    try:
        _identifier(review.program_id)
        _sha(review.review_receipt_sha256)
        authorization = review.authorization
        _validate(authorization, (), (), current)
        if (review.program_id != handoff["program_id"]
                or authorization.owner_id != handoff["owner_id"]
                or authorization.authorization_id != handoff["authorization_id"]
                or authorization.policy_sha256 != handoff["policy_sha256"]
                or authorization.active is not True
                or review.report_submission_allowed is not True
                or not authorization.reviewed_at <= current < authorization.expires_at
                or sum(scope == review.scope for scope in authorization.scopes) != 1
                or _scope_binding(review.scope) !=
                   handoff["scope_binding_sha256"]
                or handoff["tool"] not in review.scope.allowed_tools
                or authenticate(review) is not True):
            raise ScannerReportProjectionHeld("Current scope or policy differs")
    except (CampaignPlanDenied, SubmissionQueueDenied, TypeError, ValueError) as exc:
        if isinstance(exc, ScannerReportProjectionHeld):
            raise
        raise ScannerReportProjectionHeld("Current scope or policy invalid") from exc


class ScannerReportProjector:
    """Write one review-only draft for an exact authenticated outbox packet."""

    def __init__(self, queue: OfflineSubmissionQueue, draft_root: Path):
        if (type(queue) is not OfflineSubmissionQueue
                or not isinstance(draft_root, Path)
                or not draft_root.is_absolute()
                or draft_root == queue.private_root):
            raise ScannerReportProjectionHeld("Separate private draft root required")
        try:
            info = draft_root.lstat()
            if (draft_root.is_symlink()
                    or draft_root.resolve(strict=True) != draft_root
                    or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                raise ScannerReportProjectionHeld("Owner-private draft root required")
        except OSError as exc:
            raise ScannerReportProjectionHeld("Private draft root unavailable") from exc
        self.queue = queue
        self.draft_root = draft_root
        self._draft_identity = (info.st_dev, info.st_ino)

    def _read_authenticated_snapshot(self, queue_id: str,
                                     current: datetime) -> dict:
        try:
            _sha(queue_id)
        except SubmissionQueueDenied as exc:
            raise ScannerReportProjectionHeld(
                "Exact scanner draft identity required") from exc
        draft_fd = _private_directory(self.draft_root, self._draft_identity)
        try:
            try:
                descriptor = os.open(queue_id + ".json", os.O_RDONLY |
                    getattr(os, "O_NOFOLLOW", 0), dir_fd=draft_fd)
            except OSError as exc:
                raise ScannerReportProjectionHeld(
                    "Private scanner review draft unavailable") from exc
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode)
                        or before.st_uid != os.geteuid()
                        or before.st_nlink != 1 or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_DRAFT_BYTES):
                    raise ScannerReportProjectionHeld(
                        "Saved scanner draft is not owner-private")
                raw = os.read(descriptor, MAX_DRAFT_BYTES + 1)
                after = os.fstat(descriptor)
                identity = (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, before.st_ctime_ns)
                if (len(raw) != before.st_size or identity !=
                        (after.st_dev, after.st_ino, after.st_size,
                         after.st_mtime_ns, after.st_ctime_ns)):
                    raise ScannerReportProjectionHeld(
                        "Saved scanner draft changed while reading")
            finally:
                os.close(descriptor)
        except OSError as exc:
            raise ScannerReportProjectionHeld(
                "Private scanner draft read failed") from exc
        finally:
            os.close(draft_fd)
        try:
            draft = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
            if (type(draft) is not dict or set(draft) != _DRAFT_KEYS
                    or _canonical(draft) != raw
                    or draft["profile"] != PROFILE
                    or draft["status"] != "pending_owner_review"
                    or draft["queue_id"] != queue_id
                    or draft["draft_sha256"] != _digest({
                        key: value for key, value in draft.items()
                        if key != "draft_sha256"})
                    or queue_id != _digest({
                        "owner_id": draft["owner_id"],
                        "program_id": draft["program_id"],
                        "candidate_id": draft["candidate_id"]})
                    or type(draft["drafted_at"]) is not int
                    or type(draft["expires_at"]) is not int
                    or not 0 < draft["drafted_at"] <= int(current.timestamp())
                    or not int(current.timestamp()) < draft["expires_at"]
                    or draft["human_review_confirmed"] is not False
                    or draft["submission_authorized"] is not False
                    or draft["delivery_attempted"] is not False
                    or draft["platform_report_id"] is not None):
                raise ScannerReportProjectionHeld(
                    "Saved pending scanner draft identity differs")
            for field in ("packet_sha256", "collector_sha256", "handoff_id",
                    "candidate_id", "policy_sha256", "scope_binding_sha256",
                    "policy_review_receipt_sha256",
                    "verification_receipt_sha256",
                    "verification_attestation_sha256",
                    "positive_evidence_sha256", "negative_control_sha256",
                    "impact_evidence_sha256", "report_content_sha256",
                    "draft_sha256"):
                _sha(draft[field])
            for field in ("owner_id", "program_id", "authorization_id"):
                _identifier(draft[field])
            report = draft["unreviewed_report_text"]
            body = report.encode("utf-8") if type(report) is str else b""
            if (not 1 <= len(body) <= MAX_REPORT_BYTES
                    or hashlib.sha256(body).hexdigest() !=
                       draft["report_content_sha256"]):
                raise ScannerReportProjectionHeld(
                    "Saved scanner report text or hash differs")
        except (UnicodeError, ValueError, TypeError, KeyError,
                SubmissionQueueDenied, RecursionError) as exc:
            if isinstance(exc, ScannerReportProjectionHeld):
                raise
            raise ScannerReportProjectionHeld(
                "Saved scanner draft format invalid") from exc

        queue_fd = _private_directory(self.queue.private_root,
                                      self.queue._root_identity)
        try:
            packet_raw = _read_packet(queue_fd, queue_id)
        finally:
            os.close(queue_fd)
        if hashlib.sha256(packet_raw).hexdigest() != draft["packet_sha256"]:
            raise ScannerReportProjectionHeld(
                "Original scanner queue packet changed")
        packet = _parse_packet(packet_raw)
        try:
            handoff, grant = packet["handoff"], packet["grant"]
            if (set(packet) != _PACKET_KEYS
                    or packet["profile"] != "offline_verified_submission_handoff_v1"
                    or packet["status"] != "pending_offline"
                    or packet["delivery_attempted"] is not False
                    or packet["queue_id"] != queue_id
                    or packet["collector_sha256"] != draft["collector_sha256"]
                    or packet["report_content_sha256"] !=
                       draft["report_content_sha256"]
                    or packet["report_text"] != report
                    or type(handoff) is not dict
                    or handoff["handoff_id"] != draft["handoff_id"]
                    or handoff["candidate_id"] != draft["candidate_id"]
                    or any(handoff[field] != draft[field] for field in (
                        "owner_id", "program_id", "authorization_id",
                        "policy_sha256", "scope_binding_sha256",
                        "verification_receipt_sha256",
                        "positive_evidence_sha256", "negative_control_sha256",
                        "impact_evidence_sha256"))
                    or type(grant) is not dict
                    or any(grant[field] != draft[value] for field, value in (
                        ("owner_id", "owner_id"),
                        ("program_id", "program_id"),
                        ("authorization_id", "authorization_id"),
                        ("policy_sha256", "policy_sha256"),
                        ("scope_binding_sha256", "scope_binding_sha256"),
                        ("collector_sha256", "collector_sha256"),
                        ("handoff_id", "handoff_id"),
                        ("verification_receipt_sha256",
                         "verification_receipt_sha256"),
                        ("report_content_sha256", "report_content_sha256")))):
                raise ScannerReportProjectionHeld(
                    "Scanner draft differs from its exact queued packet")
        except (KeyError, TypeError) as exc:
            raise ScannerReportProjectionHeld(
                "Original scanner packet binding is incomplete") from exc
        return draft

    def load_authenticated(self, queue_id: str, *,
                           authenticate_current_sources: Callable[
                               [dict, datetime], bool],
                           now: datetime | None = None) -> dict:
        """Read a saved draft only after independent current-source checks.

        The callback must reload the saved collector, independent verifier
        proof/evidence, and current policy source. It must not return true based
        on draft or queue hashes alone. The private draft and queue packet are
        read twice to detect replacement during authentication.
        """
        current = _current(now)
        if not callable(authenticate_current_sources):
            raise ScannerReportProjectionHeld(
                "Current independent source authenticator required")
        first = self._read_authenticated_snapshot(queue_id, current)
        try:
            if authenticate_current_sources(first, current) is not True:
                raise ScannerReportProjectionHeld(
                    "Current scanner evidence or program policy changed")
        except ScannerReportProjectionHeld:
            raise
        except Exception as exc:
            raise ScannerReportProjectionHeld(
                "Current scanner source authentication failed") from exc
        latest = _current(None if now is None else current)
        second = self._read_authenticated_snapshot(queue_id, latest)
        try:
            if (second != first
                    or authenticate_current_sources(second, latest) is not True):
                raise ScannerReportProjectionHeld(
                    "Scanner draft or its current sources changed")
        except ScannerReportProjectionHeld:
            raise
        except Exception as exc:
            raise ScannerReportProjectionHeld(
                "Current scanner source reauthentication failed") from exc
        return second

    def prune_expired(self, *, now: datetime | None = None) -> int:
        """Remove only exact expired drafts from this private root.

        Unknown names are untouched.  A malformed draft-shaped file holds the
        sweep so a janitor cannot silently erase evidence of tampering.
        """
        current = _current(now)
        directory_fd = _private_directory(self.draft_root,
                                          self._draft_identity)
        try:
            expired = []
            for name in sorted(os.listdir(directory_fd)):
                if _DRAFT_NAME.fullmatch(name) is None:
                    continue
                try:
                    descriptor = os.open(name, os.O_RDONLY |
                        getattr(os, "O_NOFOLLOW", 0), dir_fd=directory_fd)
                except OSError as exc:
                    raise ScannerReportProjectionHeld(
                        "Review draft unavailable for expiry check") from exc
                try:
                    before = os.fstat(descriptor)
                    if (not stat.S_ISREG(before.st_mode)
                            or before.st_uid != os.geteuid()
                            or before.st_nlink != 1 or before.st_mode & 0o077
                            or not 0 < before.st_size <= MAX_DRAFT_BYTES):
                        raise ScannerReportProjectionHeld(
                            "Review draft is not owner-private")
                    raw = os.read(descriptor, MAX_DRAFT_BYTES + 1)
                    after = os.fstat(descriptor)
                    identity = (before.st_dev, before.st_ino,
                        before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    if (len(raw) != before.st_size or identity !=
                            (after.st_dev, after.st_ino, after.st_size,
                             after.st_mtime_ns, after.st_ctime_ns)):
                        raise ScannerReportProjectionHeld(
                            "Review draft changed during expiry check")
                finally:
                    os.close(descriptor)
                try:
                    draft = json.loads(raw.decode("ascii"),
                                       object_pairs_hook=_unique)
                    if (type(draft) is not dict
                            or _canonical(draft) != raw
                            or set(draft) != _DRAFT_KEYS
                            or draft["profile"] != PROFILE
                            or draft["status"] != "pending_owner_review"
                            or name != draft["queue_id"] + ".json"
                            or draft["draft_sha256"] != _digest({
                                key: value for key, value in draft.items()
                                if key != "draft_sha256"})
                            or draft["queue_id"] != _digest({
                                "owner_id": draft["owner_id"],
                                "program_id": draft["program_id"],
                                "candidate_id": draft["candidate_id"]})
                            or type(draft["drafted_at"]) is not int
                            or type(draft["expires_at"]) is not int
                            or not 0 < draft["drafted_at"] < draft["expires_at"]
                            or draft["human_review_confirmed"] is not False
                            or draft["submission_authorized"] is not False
                            or draft["delivery_attempted"] is not False
                            or draft["platform_report_id"] is not None):
                        raise ScannerReportProjectionHeld(
                            "Review draft shape or identity changed")
                    for field in ("packet_sha256", "collector_sha256",
                        "handoff_id", "candidate_id", "policy_sha256",
                        "scope_binding_sha256", "policy_review_receipt_sha256",
                        "verification_receipt_sha256",
                        "verification_attestation_sha256",
                        "positive_evidence_sha256", "negative_control_sha256",
                        "impact_evidence_sha256", "report_content_sha256",
                        "draft_sha256"):
                        _sha(draft[field])
                    for field in ("owner_id", "program_id", "authorization_id"):
                        _identifier(draft[field])
                    text = draft["unreviewed_report_text"]
                    if (type(text) is not str
                            or not 1 <= len(text.encode("utf-8")) <= MAX_REPORT_BYTES
                            or hashlib.sha256(text.encode("utf-8")).hexdigest()
                               != draft["report_content_sha256"]):
                        raise ScannerReportProjectionHeld("Review text changed")
                except (UnicodeError, ValueError, TypeError, KeyError,
                        SubmissionQueueDenied, RecursionError) as exc:
                    if isinstance(exc, ScannerReportProjectionHeld):
                        raise
                    raise ScannerReportProjectionHeld(
                        "Review draft cannot be pruned safely") from exc
                if draft["expires_at"] <= current.timestamp():
                    expired.append((name, identity))
            for name, identity in expired:
                info = os.stat(name, dir_fd=directory_fd,
                               follow_symlinks=False)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or (info.st_dev, info.st_ino, info.st_size,
                            info.st_mtime_ns, info.st_ctime_ns) != identity):
                    raise ScannerReportProjectionHeld(
                        "Review draft changed before expiry prune")
                os.unlink(name, dir_fd=directory_fd)
            if expired:
                os.fsync(directory_fd)
            return len(expired)
        except OSError as exc:
            raise ScannerReportProjectionHeld(
                "Private review expiry prune failed") from exc
        finally:
            os.close(directory_fd)

    def packet_sha256(self, queue_id: str) -> str:
        """Return the exact digest of a current pending offline queue packet."""
        try:
            _sha(queue_id)
        except SubmissionQueueDenied as exc:
            raise ScannerReportProjectionHeld(
                "Exact pending packet identity required") from exc
        queue_fd = _private_directory(self.queue.private_root,
                                      self.queue._root_identity)
        try:
            raw = _read_packet(queue_fd, queue_id)
        finally:
            os.close(queue_fd)
        packet = _parse_packet(raw)
        if (type(packet) is not dict or set(packet) != _PACKET_KEYS
                or packet["profile"] != "offline_verified_submission_handoff_v1"
                or packet["queue_id"] != queue_id
                or packet["status"] != "pending_offline"
                or packet["delivery_attempted"] is not False):
            raise ScannerReportProjectionHeld(
                "Current pending offline packet required")
        return hashlib.sha256(raw).hexdigest()

    def project(self, queue_id: str, expected_packet_sha256: str,
                collector_record: dict,
                trusted_collector_hashes: frozenset[str],
                verification_receipt: IndependentVerificationReceipt,
                evidence: EvidencePreimages,
                policy_review: CurrentProgramReview, *,
                authenticate_verification: Callable[
                    [IndependentVerificationReceipt, EvidencePreimages], bool],
                authenticate_current_policy: Callable[
                    [CurrentProgramReview], bool],
                now: datetime | None = None) -> dict:
        """Persist an exact draft for owner review, without creating any grant.

        The two authenticator functions must query separate trusted records;
        callers must not implement them as approvals derived from the packet.
        """
        current = _current(now)
        try:
            _sha(queue_id)
            _sha(expected_packet_sha256)
        except SubmissionQueueDenied as exc:
            raise ScannerReportProjectionHeld("Exact packet identity required") from exc
        queue_fd = _private_directory(self.queue.private_root,
                                      self.queue._root_identity)
        try:
            raw = _read_packet(queue_fd, queue_id)
        finally:
            os.close(queue_fd)
        if hashlib.sha256(raw).hexdigest() != expected_packet_sha256:
            raise ScannerReportProjectionHeld("Outbox packet hash changed")
        packet = _parse_packet(raw)
        if (set(packet) != _PACKET_KEYS
                or packet["profile"] != "offline_verified_submission_handoff_v1"
                or packet["queue_id"] != queue_id
                or packet["status"] != "pending_offline"
                or packet["delivery_attempted"] is not False
                or type(packet["handoff"]) is not dict
                or set(packet["handoff"]) != _HANDOFF_KEYS):
            raise ScannerReportProjectionHeld("Verified pending outbox packet required")
        handoff = packet["handoff"]
        try:
            verified = _checked_handoff(collector_record, handoff["handoff_id"],
                trusted_collector_hashes,
                frozenset({verification_receipt.receipt_sha256}), current)
            if verified != handoff:
                raise ScannerReportProjectionHeld("Outbox and collector handoff differ")
            grant = _grant(packet)
            report_text = packet["report_text"]
            if type(report_text) is not str:
                raise ScannerReportProjectionHeld("Exact report text required")
            body = report_text.encode("utf-8")
            if (not 1 <= len(body) <= MAX_REPORT_BYTES
                    or any(ord(char) < 32 and char not in "\n\t"
                           for char in report_text)):
                raise ScannerReportProjectionHeld("Bounded report text required")
            content_sha = hashlib.sha256(body).hexdigest()
            if (packet["collector_sha256"] !=
                    collector_record["collector_sha256"]
                    or packet["report_content_sha256"] != content_sha
                    or queue_id != _digest({
                        "owner_id": handoff["owner_id"],
                        "program_id": handoff["program_id"],
                        "candidate_id": handoff["candidate_id"]})):
                raise ScannerReportProjectionHeld("Outbox identity or content changed")
            _checked_grant(grant, handoff, collector_record,
                           content_sha, current)
        except (SubmissionQueueDenied, KeyError, TypeError, ValueError,
                UnicodeError, AttributeError) as exc:
            if isinstance(exc, ScannerReportProjectionHeld):
                raise
            raise ScannerReportProjectionHeld("Outbox or collector binding invalid") from exc
        _evidence(verification_receipt, evidence, handoff, current,
                  authenticate_verification)
        _policy(policy_review, handoff, current, authenticate_current_policy)
        expires_at = min(int(grant.expires_at.timestamp()),
                         handoff["expires_at"],
                         int(policy_review.authorization.expires_at.timestamp()))
        if expires_at <= current.timestamp():
            raise ScannerReportProjectionHeld("Review material expired")
        draft = {
            "profile": PROFILE, "status": "pending_owner_review",
            "owner_id": handoff["owner_id"],
            "program_id": handoff["program_id"],
            "authorization_id": handoff["authorization_id"],
            "queue_id": queue_id,
            "packet_sha256": expected_packet_sha256,
            "collector_sha256": collector_record["collector_sha256"],
            "handoff_id": handoff["handoff_id"],
            "candidate_id": handoff["candidate_id"],
            "policy_sha256": handoff["policy_sha256"],
            "scope_binding_sha256": handoff["scope_binding_sha256"],
            "policy_review_receipt_sha256": policy_review.review_receipt_sha256,
            "scope_kind": policy_review.scope.kind,
            "scope_target": policy_review.scope.target,
            "verification_receipt_sha256":
                verification_receipt.receipt_sha256,
            "verification_attestation_sha256":
                verification_receipt.verifier_attestation_sha256,
            "positive_evidence_sha256": handoff["positive_evidence_sha256"],
            "negative_control_sha256": handoff["negative_control_sha256"],
            "impact_evidence_sha256": handoff["impact_evidence_sha256"],
            "unreviewed_report_text": report_text,
            "report_content_sha256": content_sha,
            "drafted_at": int(current.timestamp()),
            "expires_at": expires_at,
            "human_review_confirmed": False,
            "submission_authorized": False,
            "delivery_attempted": False,
            "platform_report_id": None,
        }
        draft["draft_sha256"] = _digest(draft)
        payload = _canonical(draft)
        if len(payload) > MAX_DRAFT_BYTES:
            raise ScannerReportProjectionHeld("Review draft exceeds storage bound")
        draft_fd = _private_directory(self.draft_root, self._draft_identity)
        try:
            try:
                descriptor = os.open(queue_id + ".json", os.O_WRONLY |
                    os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600, dir_fd=draft_fd)
            except FileExistsError as exc:
                raise ScannerReportProjectionHeld(
                    "Existing review draft cannot be replayed or replaced") from exc
            with os.fdopen(descriptor, "wb") as output:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(draft_fd)
        except OSError as exc:
            # A partial record is retained as a non-replayable hold.
            raise ScannerReportProjectionHeld("Private review draft write failed") from exc
        finally:
            os.close(draft_fd)
        return {"draft_sha256": draft["draft_sha256"],
                "status": draft["status"], "queue_id": queue_id,
                "expires_at": expires_at,
                "human_review_confirmed": False,
                "submission_authorized": False,
                "delivery_attempted": False}
