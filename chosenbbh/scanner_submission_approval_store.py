"""Owner-confirmed, write-once approval for one current scanner report.

This store is a gate between the verified scanner review and a future
platform delivery worker. It does not make network requests. Every save/load
re-authenticates the current review and rebuilds the exact HackerOne request;
the saved MAC and hashes alone are not authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

from sqlalchemy import select

from .database import sessions, users
from .scanner_hackerone_submission import (
    ScannerHackerOneSubmissionHeld,
    build_scanner_hackerone_request_draft,
)
from .hackerone_submission import (
    CreateReportRequest, MAX_REQUEST_BYTES,
    VERSION as HACKERONE_ACK_VERSION, report_id,
)
from .hackerone_reports import STATES as HACKERONE_REPORT_STATES, timestamp
from .scanner_report_review import ScannerReportReviewService


PROFILE = "scanner_one_use_owner_submission_approval_v1"
_MAC_PREFIX = b"chosenbbh.scanner-submission-approval.v1\n"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_APPROVAL_STAGE = re.compile(r"\.([0-9a-f]{64})-([0-9a-f]{32})\.stage\Z")
_FIELDS = frozenset({"title", "impact", "severity_rating", "weakness_id"})
_BODY_KEYS = frozenset({
    "profile", "approval_id", "owner_id", "route_id", "review_sha256",
    "request_sha256", "report_content_sha256", "request_fields",
    "created_at", "expires_at", "approved_by", "session_digest",
    "approval_sha256",
})
_RECORD_KEYS = _BODY_KEYS | {"mac_sha256"}
_ATTEMPT_KEYS = frozenset({
    "profile", "approval_id", "attempt_id", "owner_id", "request_sha256",
    "claimed_at", "mac_sha256",
})
_NETWORK_KEYS = frozenset({
    "profile", "approval_id", "attempt_id", "request_sha256",
    "reserved_at", "mac_sha256",
})
_ACK_KEYS = frozenset({
    "version", "platform_report_id", "state", "created_at",
    "platform_program_id", "program_handle", "reporter_platform_id",
    "reporter_username", "request_sha256", "response_sha256", "source_url",
    "source_authenticity_verified", "local_submission_persistence_confirmed",
    "financial_data", "retrieved_at",
})
_ACK_RECORD_KEYS = frozenset({
    "profile", "approval_id", "attempt_id", "request_sha256",
    "acknowledgement", "acknowledgement_sha256", "recorded_at",
    "mac_sha256",
})
_FAILURE_RECORD_KEYS = frozenset({
    "profile", "approval_id", "attempt_id", "request_sha256", "state",
    "error_code", "recorded_at", "mac_sha256",
})
_FAILURE_CODES = frozenset({"credential_rejected", "owner_control_stopped",
    "transport_failed", "acknowledgement_rejected", "delivery_internal_error"})
_MARKER_BYTES = 16_384
# A supported create-report request may contain 30,000 impact characters.
# The private approval holds those fields plus its bounded binding metadata.
_APPROVAL_BYTES = MAX_REQUEST_BYTES + 4_096


class ScannerSubmissionApprovalHeld(ValueError):
    """Current evidence, owner confirmation, or private approval is unavailable."""


@dataclass(frozen=True)
class StoredScannerSubmissionApproval:
    approval_id: str
    request_sha256: str
    expires_at: int
    status: str = "approved_pending_delivery"
    delivery_attempted: bool = False


@dataclass(frozen=True)
class ScannerSubmissionClaim:
    """One-time claim consumed before the platform writer can run."""

    approval_id: str
    attempt_id: str
    owner_id: str
    request_sha256: str
    request: object


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ScannerSubmissionApprovalHeld("Canonical bounded approval required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _utc(value: datetime | None) -> datetime:
    result = datetime.now(timezone.utc) if value is None else value
    if (type(result) is not datetime or result.tzinfo is None
            or result.utcoffset() is None
            or result.utcoffset().total_seconds() != 0):
        raise ScannerSubmissionApprovalHeld("Current UTC time required")
    return result


def _sha(value: object) -> str:
    if type(value) is not str or _SHA.fullmatch(value) is None:
        raise ScannerSubmissionApprovalHeld("Exact lowercase SHA-256 required")
    return value


def _identifier(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise ScannerSubmissionApprovalHeld("Exact bounded owner identity required")
    return value


def _directory(path: Path, identity: tuple[int, int]) -> int:
    try:
        if (not isinstance(path, Path) or not path.is_absolute()
                or path.is_symlink() or path.resolve(strict=True) != path):
            raise ScannerSubmissionApprovalHeld("Unchanged private approval root required")
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
        info = os.fstat(fd)
    except OSError as exc:
        raise ScannerSubmissionApprovalHeld("Private approval root unavailable") from exc
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or (info.st_dev, info.st_ino) != identity):
        os.close(fd)
        raise ScannerSubmissionApprovalHeld("Private approval root changed")
    return fd


def _read(directory_fd: int, name: str, *, published_stage: bool = False,
          max_bytes: int = _MARKER_BYTES) -> bytes:
    try:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                     dir_fd=directory_fd)
    except OSError as exc:
        raise ScannerSubmissionApprovalHeld("Exact saved approval unavailable") from exc
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or before.st_mode & 0o077
                or before.st_nlink not in ((1, 2) if published_stage else (1,))
                or not 0 < before.st_size <= max_bytes):
            raise ScannerSubmissionApprovalHeld("Saved approval identity changed")
        raw = os.read(fd, max_bytes + 1)
        after = os.fstat(fd)
        try:
            path_info = os.stat(name, dir_fd=directory_fd,
                                follow_symlinks=False)
        except OSError as exc:
            raise ScannerSubmissionApprovalHeld(
                "Saved approval changed during read") from exc
        if (len(raw) != before.st_size or
                (before.st_dev, before.st_ino, before.st_size,
                 before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size,
                 after.st_mtime_ns, after.st_ctime_ns) or
                (before.st_dev, before.st_ino, before.st_size,
                 before.st_mtime_ns, before.st_ctime_ns) !=
                (path_info.st_dev, path_info.st_ino, path_info.st_size,
                 path_info.st_mtime_ns, path_info.st_ctime_ns)):
            raise ScannerSubmissionApprovalHeld("Saved approval changed during read")
        return raw
    finally:
        os.close(fd)


class OfflineScannerSubmissionApprovalStore:
    """Privately retain an exact, expiring owner confirmation once.

    ``review_service`` must reload the verified collector/evidence, current
    policy, same-platform origin, queue, and route from their trusted stores.
    The approval stores only request fields and hashes, not report text or
    credentials. Reuse of an approval never renews its expiry.
    """

    def __init__(self, private_root: Path, *, engine, trust_key: bytes,
                 review_service: ScannerReportReviewService):
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or engine is None
                or type(trust_key) is not bytes or len(trust_key) != 32
                or type(review_service) is not ScannerReportReviewService):
            raise ScannerSubmissionApprovalHeld(
                "Private root, separate trust key, and authenticated review service required")
        try:
            if private_root.is_symlink() or private_root.resolve(strict=True) != private_root:
                raise ScannerSubmissionApprovalHeld("Unchanged private approval root required")
            info = private_root.lstat()
        except OSError as exc:
            raise ScannerSubmissionApprovalHeld("Private approval root unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise ScannerSubmissionApprovalHeld("Owner-private approval root required")
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)
        self.engine = engine
        self._key = trust_key
        self.review_service = review_service

    def _mac(self, body: dict) -> str:
        return hmac.new(self._key, _MAC_PREFIX + _canonical(body),
                        hashlib.sha256).hexdigest()

    @staticmethod
    def _finish_published_stage(directory_fd: int, approval_id: str) -> None:
        """Finish one interrupted publish after the approval MAC was checked."""
        name = approval_id + ".json"
        try:
            final = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            stable = lambda info: (info.st_dev, info.st_ino, info.st_size,
                                   info.st_mtime_ns)
            private = lambda info: (stat.S_ISREG(info.st_mode)
                and info.st_uid == os.geteuid() and not info.st_mode & 0o077)
            if not private(final) or final.st_nlink not in (1, 2):
                raise ScannerSubmissionApprovalHeld("Published approval changed")
            if final.st_nlink == 1:
                return
            matching = []
            for candidate in os.listdir(directory_fd):
                stage = _APPROVAL_STAGE.fullmatch(candidate)
                if stage is None or stage.group(1) != approval_id:
                    continue
                try:
                    info = os.stat(candidate, dir_fd=directory_fd,
                                   follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if private(info) and info.st_nlink == 2 and stable(info) == stable(final):
                    matching.append(candidate)
            if len(matching) != 1:
                latest = os.stat(name, dir_fd=directory_fd,
                                 follow_symlinks=False)
                if private(latest) and latest.st_nlink == 1 and stable(latest) == stable(final):
                    return
                raise ScannerSubmissionApprovalHeld("Published approval stage unavailable")
            try:
                os.unlink(matching[0], dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            os.fsync(directory_fd)
            latest = os.stat(name, dir_fd=directory_fd,
                             follow_symlinks=False)
            if not private(latest) or latest.st_nlink != 1 or stable(latest) != stable(final):
                raise ScannerSubmissionApprovalHeld("Published approval changed during recovery")
        except OSError as exc:
            raise ScannerSubmissionApprovalHeld("Published approval recovery failed") from exc

    def _current_review(self, owner_id: str, route_id: str,
                        current: datetime) -> dict:
        try:
            review = self.review_service.preview(
                {"id": owner_id, "role": "owner"}, route_id, now=current)
            if (type(review) is not dict or review.get("owner_id") != owner_id
                    or review.get("route_id") != route_id
                    or review.get("status") != "pending_owner_review"
                    or review.get("platform") != "hackerone"
                    or review.get("human_review_confirmed") is not False
                    or review.get("submission_authorized") is not False
                    or review.get("delivery_attempted") is not False
                    or review.get("external_requests_performed") is not False):
                raise ScannerSubmissionApprovalHeld("Current verified HackerOne review required")
            return review
        except ScannerSubmissionApprovalHeld:
            raise
        except Exception as exc:
            raise ScannerSubmissionApprovalHeld("Current verified review unavailable") from exc

    def _active_owner_session(self, owner_id: str, session_digest: str,
                              current: datetime) -> None:
        owner_id = _identifier(owner_id)
        session_digest = _sha(session_digest)
        with self.engine.connect() as conn:
            active = conn.execute(select(sessions.c.digest).select_from(
                sessions.join(users, sessions.c.user_id == users.c.id)).where(
                    sessions.c.digest == session_digest,
                    sessions.c.user_id == owner_id,
                    sessions.c.revoked.is_(False),
                    sessions.c.expires_at > int(current.timestamp()),
                    users.c.role == "owner",
                    users.c.active.is_(True))).first()
        if active is None:
            raise ScannerSubmissionApprovalHeld(
                "Approval requires its current authenticated owner session")

    @staticmethod
    def _request(review: dict, fields: dict, current: datetime):
        try:
            return build_scanner_hackerone_request_draft(
                review, title=fields["title"], impact=fields["impact"],
                severity_rating=fields["severity_rating"],
                weakness_id=fields["weakness_id"], now=current)
        except (ScannerHackerOneSubmissionHeld, KeyError, TypeError, ValueError) as exc:
            raise ScannerSubmissionApprovalHeld("Exact current HackerOne report required") from exc

    def approve(self, actor: dict, route_id: str, *, review_sha256: str,
                request_sha256: str, title: str, impact: str,
                severity_rating: str, weakness_id: int | None = None,
                session_digest: str,
                now: datetime | None = None) -> StoredScannerSubmissionApproval:
        """Record one exact owner confirmation after reloading its preview."""
        current = _utc(now)
        if type(actor) is not dict or actor.get("role") != "owner":
            raise ScannerSubmissionApprovalHeld("Authenticated owner approval required")
        owner_id = _identifier(actor.get("id"))
        session_digest = _sha(session_digest)
        self._active_owner_session(owner_id, session_digest, current)
        route_id = _sha(route_id)
        expected_review = _sha(review_sha256)
        expected_request = _sha(request_sha256)
        fields = {"title": title, "impact": impact,
                  "severity_rating": severity_rating,
                  "weakness_id": weakness_id}
        review = self._current_review(owner_id, route_id, current)
        request = self._request(review, fields, current)
        if (review.get("review_sha256") != expected_review
                or request.sha256 != expected_request):
            raise ScannerSubmissionApprovalHeld("Owner preview changed; review it again")
        created_at = int(current.timestamp())
        expires_at = min(int(review["expires_at"]), created_at + 600)
        if not created_at < expires_at:
            raise ScannerSubmissionApprovalHeld("Verified report review expired")
        approval_id = _digest({"owner_id": owner_id, "route_id": route_id,
            "review_sha256": expected_review, "request_sha256": expected_request,
            "session_digest": session_digest})
        body = {"profile": PROFILE, "approval_id": approval_id,
            "owner_id": owner_id, "route_id": route_id,
            "review_sha256": expected_review, "request_sha256": expected_request,
            "report_content_sha256": review["report_content_sha256"],
            "request_fields": fields, "created_at": created_at,
            "expires_at": expires_at, "approved_by": owner_id,
            "session_digest": session_digest}
        body["approval_sha256"] = _digest(body)
        record = {**body, "mac_sha256": self._mac(body)}
        raw = _canonical(record)
        if not 0 < len(raw) <= _APPROVAL_BYTES:
            raise ScannerSubmissionApprovalHeld("Bounded private approval required")
        fd = _directory(self.private_root, self._root_identity)
        name = approval_id + ".json"
        stage_name = f".{approval_id}-{os.urandom(16).hex()}.stage"
        file_fd = None

        def existing_approval() -> StoredScannerSubmissionApproval:
            # A response retry cannot change the request, time, or expiry.
            saved = self._load_record(fd, approval_id, owner_id, current)
            if (saved["review_sha256"] != expected_review
                    or saved["request_sha256"] != expected_request
                    or saved["request_fields"] != fields):
                raise ScannerSubmissionApprovalHeld("Approval replay differs")
            return StoredScannerSubmissionApproval(approval_id,
                expected_request, saved["expires_at"])

        try:
            file_fd = os.open(stage_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=fd)
            remaining = memoryview(raw)
            while remaining:
                written = os.write(file_fd, remaining)
                if written <= 0:
                    raise ScannerSubmissionApprovalHeld("Private approval write incomplete")
                remaining = remaining[written:]
            os.fsync(file_fd)
            completed_fd = file_fd
            file_fd = None
            os.close(completed_fd)
            try:
                os.link(stage_name, name, src_dir_fd=fd, dst_dir_fd=fd,
                        follow_symlinks=False)
            except FileExistsError:
                saved = existing_approval()
                os.fsync(fd)
                return saved
            try:
                os.unlink(stage_name, dir_fd=fd)
            except FileNotFoundError:
                # Another exact reader may have authenticated this approval
                # and completed an interrupted hard-link publication.
                saved = existing_approval()
                os.fsync(fd)
                return saved
            stage_name = None
            os.fsync(fd)
        except ScannerSubmissionApprovalHeld:
            raise
        except OSError as exc:
            raise ScannerSubmissionApprovalHeld("Private approval could not be saved") from exc
        finally:
            if file_fd is not None:
                os.close(file_fd)
            if stage_name is not None:
                try:
                    os.unlink(stage_name, dir_fd=fd)
                except FileNotFoundError:
                    pass
                except OSError:
                    # A failed staging cleanup leaves no final approval slot.
                    pass
            os.close(fd)
        return StoredScannerSubmissionApproval(approval_id, request.sha256, expires_at)

    def _load_record(self, directory_fd: int, approval_id: str,
                     owner_id: str, current: datetime, *,
                     allow_expired: bool = False) -> dict:
        _sha(approval_id)
        owner_id = _identifier(owner_id)
        try:
            raw = _read(directory_fd, approval_id + ".json",
                        published_stage=True, max_bytes=_APPROVAL_BYTES)
            saved = json.loads(raw.decode("ascii"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ScannerSubmissionApprovalHeld("Saved approval is invalid") from exc
        if (type(saved) is not dict or set(saved) != _RECORD_KEYS
                or _canonical(saved) != raw):
            raise ScannerSubmissionApprovalHeld("Saved approval shape changed")
        body = {key: value for key, value in saved.items() if key != "mac_sha256"}
        if (saved["profile"] != PROFILE or saved["approval_id"] != approval_id
                or saved["owner_id"] != owner_id or saved["approved_by"] != owner_id
                or _digest({key: body[key] for key in body if key != "approval_sha256"})
                   != body["approval_sha256"]
                or type(saved["mac_sha256"]) is not str
                or _SHA.fullmatch(saved["mac_sha256"]) is None
                or not hmac.compare_digest(saved["mac_sha256"], self._mac(body))
                or type(saved["created_at"]) is not int
                or type(saved["expires_at"]) is not int
                or not 0 < saved["created_at"] <= int(current.timestamp())
                or (not allow_expired and int(current.timestamp())
                    >= saved["expires_at"])
                or saved["expires_at"] - saved["created_at"] > 600
                or type(saved["route_id"]) is not str
                or _SHA.fullmatch(saved["route_id"]) is None
                or type(saved["session_digest"]) is not str
                or _SHA.fullmatch(saved["session_digest"]) is None
                or type(saved["request_fields"]) is not dict
                or set(saved["request_fields"]) != _FIELDS):
            raise ScannerSubmissionApprovalHeld("Approval is invalid, stale, or expired")
        for key in ("review_sha256", "request_sha256", "report_content_sha256"):
            _sha(saved[key])
        self._active_owner_session(owner_id, saved["session_digest"], current)
        if _digest({"owner_id": owner_id, "route_id": saved["route_id"],
                "review_sha256": saved["review_sha256"],
                "request_sha256": saved["request_sha256"],
                "session_digest": saved["session_digest"]}) != approval_id:
            raise ScannerSubmissionApprovalHeld("Approval identity changed")
        self._finish_published_stage(directory_fd, approval_id)
        return saved

    def delivery_status(self, approval_id: str, *, owner_id: str,
                        now: datetime | None = None) -> dict:
        """Read the owner-bound terminal delivery receipt without resubmitting.

        Historical status is recoverable after the short approval expires, but
        only from the original MAC-authenticated approval and its one-use
        attempt markers. A platform create-report acknowledgement is reported
        as an acknowledgement only; it is not a current report-state read,
        bounty award, or payment receipt.
        """
        current = _utc(now)
        owner_id = _identifier(owner_id)
        fd = _directory(self.private_root, self._root_identity)
        try:
            saved = self._load_record(fd, approval_id, owner_id, current,
                                      allow_expired=True)
            request_sha = saved["request_sha256"]
            attempt = network = ack = failure = None
            for suffix, target in ((".attempt.json", "attempt"),
                                   (".network.json", "network"),
                                   (".ack.json", "ack"),
                                   (".failure.json", "failure")):
                try:
                    raw = _read(fd, approval_id + suffix)
                except ScannerSubmissionApprovalHeld as exc:
                    # Missing is a valid lifecycle state; malformed or unsafe
                    # existing entries remain a hold.
                    try:
                        os.stat(approval_id + suffix, dir_fd=fd,
                                follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    raise exc
                try:
                    value = json.loads(raw.decode("ascii"))
                except (UnicodeError, json.JSONDecodeError) as exc:
                    raise ScannerSubmissionApprovalHeld(
                        "Saved delivery status is invalid") from exc
                if type(value) is not dict or _canonical(value) != raw:
                    raise ScannerSubmissionApprovalHeld(
                        "Saved delivery status shape changed")
                body = {key: item for key, item in value.items()
                        if key != "mac_sha256"}
                if (type(value.get("mac_sha256")) is not str
                        or not hmac.compare_digest(value["mac_sha256"],
                                                    self._mac(body))):
                    raise ScannerSubmissionApprovalHeld(
                        "Saved delivery status authentication failed")
                if target == "attempt":
                    if (set(value) != _ATTEMPT_KEYS
                            or body.get("profile") != PROFILE
                            or body.get("approval_id") != approval_id
                            or body.get("owner_id") != owner_id
                            or body.get("request_sha256") != request_sha
                            or type(body.get("attempt_id")) is not str
                            or type(body.get("claimed_at")) is not int
                            or not saved["created_at"] <= body["claimed_at"]
                               <= saved["expires_at"]):
                        raise ScannerSubmissionApprovalHeld(
                            "Saved one-use claim differs")
                    attempt = value
                elif target == "network":
                    if (set(value) != _NETWORK_KEYS
                            or body.get("profile") != PROFILE
                            or body.get("approval_id") != approval_id
                            or body.get("request_sha256") != request_sha
                            or type(body.get("attempt_id")) is not str
                            or type(body.get("reserved_at")) is not int
                            or not saved["created_at"] <= body["reserved_at"]
                               <= saved["expires_at"]):
                        raise ScannerSubmissionApprovalHeld(
                            "Saved network reservation differs")
                    network = value
                elif target == "ack":
                    if (set(value) != _ACK_RECORD_KEYS
                            or body.get("profile") != PROFILE
                            or body.get("approval_id") != approval_id
                            or body.get("request_sha256") != request_sha
                            or type(body.get("attempt_id")) is not str
                            or type(body.get("recorded_at")) is not int
                            or not saved["created_at"] <= body["recorded_at"]
                               <= saved["expires_at"]
                            or type(body.get("acknowledgement")) is not dict
                            or _digest(body["acknowledgement"])
                               != body.get("acknowledgement_sha256")):
                        raise ScannerSubmissionApprovalHeld(
                            "Saved platform acknowledgement differs")
                    ack = value
                else:
                    if (set(value) != _FAILURE_RECORD_KEYS
                            or body.get("profile") != PROFILE
                            or body.get("approval_id") != approval_id
                            or body.get("request_sha256") != request_sha
                            or type(body.get("attempt_id")) is not str
                            or type(body.get("recorded_at")) is not int
                            or not saved["created_at"] <= body["recorded_at"]
                               <= saved["expires_at"]
                            or body.get("state") not in {
                                "uncertain", "blocked_before_network"}
                            or body.get("error_code") not in _FAILURE_CODES):
                        raise ScannerSubmissionApprovalHeld(
                            "Saved terminal failure differs")
                    failure = value

            if attempt is None:
                if network is not None or ack is not None or failure is not None:
                    raise ScannerSubmissionApprovalHeld(
                        "Delivery status has no authenticated claim")
                return {"approval_id": approval_id,
                    "state": ("expired" if int(current.timestamp())
                              >= saved["expires_at"] else
                              "approved_pending_delivery"),
                    "delivery_attempted": False,
                    "platform_report_id": None,
                    "platform_state_at_acknowledgement": None,
                    "platform_acknowledgement_verified": False,
                    "current_platform_state_observed": False,
                    "award_observed": False, "payment_observed": False}

            attempt_body = {key: item for key, item in attempt.items()
                            if key != "mac_sha256"}
            attempt_id = attempt_body["attempt_id"]
            if any(item is not None and item.get("attempt_id") != attempt_id
                   for item in (network, ack, failure)):
                raise ScannerSubmissionApprovalHeld(
                    "Delivery records refer to different attempts")
            if (ack is not None and failure is not None
                    or ack is not None and network is None
                    or failure is not None
                       and (failure["state"] == "uncertain") !=
                           (network is not None)):
                raise ScannerSubmissionApprovalHeld(
                    "Conflicting terminal delivery records")
            if ack is not None:
                acknowledgement = ack["acknowledgement"]
                if (set(acknowledgement) != _ACK_KEYS
                        or acknowledgement.get("version") != HACKERONE_ACK_VERSION
                        or acknowledgement.get("request_sha256") != request_sha
                        or acknowledgement.get("source_authenticity_verified") is not True
                        or acknowledgement.get("local_submission_persistence_confirmed") is not False
                        or acknowledgement.get("financial_data") is not None
                        or acknowledgement.get("state") not in HACKERONE_REPORT_STATES
                        or type(acknowledgement.get("retrieved_at")) is not int
                        or acknowledgement["retrieved_at"] > ack["recorded_at"]
                        or timestamp(acknowledgement.get("created_at"), required=True)
                           is None):
                    raise ScannerSubmissionApprovalHeld(
                        "Authenticated acknowledgement fields differ")
                try:
                    report = report_id(acknowledgement.get("platform_report_id"))
                    program = report_id(acknowledgement.get("platform_program_id"))
                except (TypeError, ValueError) as exc:
                    raise ScannerSubmissionApprovalHeld(
                        "Acknowledgement report identity differs") from exc
                return {"approval_id": approval_id, "state": "acknowledged",
                    "delivery_attempted": True, "platform_report_id": report,
                    "platform_program_id": program,
                    "platform_state_at_acknowledgement": acknowledgement["state"],
                    "acknowledgement_recorded_at": ack["recorded_at"],
                    "platform_acknowledgement_verified": True,
                    "current_platform_state_observed": False,
                    "award_observed": False, "payment_observed": False}
            if failure is not None:
                return {"approval_id": approval_id,
                    "state": failure["state"],
                    "delivery_attempted": network is not None,
                    "error_code": failure["error_code"],
                    "platform_report_id": None,
                    "platform_acknowledgement_verified": False,
                    "current_platform_state_observed": False,
                    "award_observed": False, "payment_observed": False}
            return {"approval_id": approval_id,
                "state": ("delivery_uncertain" if network is not None
                          else "interrupted_before_network"),
                "delivery_attempted": network is not None,
                "platform_report_id": None,
                "platform_acknowledgement_verified": False,
                "current_platform_state_observed": False,
                "award_observed": False, "payment_observed": False}
        finally:
            os.close(fd)

    def load(self, approval_id: str, *, owner_id: str,
             now: datetime | None = None):
        """Re-authenticate a saved approval; never return stale report text."""
        current = _utc(now)
        fd = _directory(self.private_root, self._root_identity)
        try:
            saved = self._load_record(fd, approval_id, owner_id, current)
        finally:
            os.close(fd)
        review = self._current_review(owner_id, saved["route_id"], current)
        request = self._request(review, saved["request_fields"], current)
        if (review["review_sha256"] != saved["review_sha256"]
                or review["report_content_sha256"] != saved["report_content_sha256"]
                or request.sha256 != saved["request_sha256"]):
            raise ScannerSubmissionApprovalHeld("Approved report or job policy changed")
        return {"approval_id": approval_id, "owner_id": owner_id,
            "route_id": saved["route_id"], "review_sha256": saved["review_sha256"],
            "request_sha256": request.sha256, "request": request,
            "request_fields": dict(saved["request_fields"]),
            "expires_at": saved["expires_at"], "delivery_attempted": False}

    def pending(self, *, owner_ids: frozenset[str],
                now: datetime | None = None) -> tuple[dict, ...]:
        """List only current, owner-bound approvals not already consumed."""
        current = _utc(now)
        if (type(owner_ids) is not frozenset or not 1 <= len(owner_ids) <= 16
                or any(type(value) is not str or _ID.fullmatch(value) is None
                       for value in owner_ids)):
            raise ScannerSubmissionApprovalHeld("Bounded configured owner set required")
        fd = _directory(self.private_root, self._root_identity)
        try:
            names = os.listdir(fd)
            if len(names) > 4096:
                raise ScannerSubmissionApprovalHeld("Approval directory exceeds its bound")
            candidates = sorted(name[:-5] for name in names
                if type(name) is str and re.fullmatch(r"[0-9a-f]{64}\.json", name))
        except OSError as exc:
            raise ScannerSubmissionApprovalHeld("Private approval queue unavailable") from exc
        finally:
            os.close(fd)
        result = []
        for approval_id in candidates:
            try:
                record = self.load_record_current(approval_id, current)
                if record["owner_id"] not in owner_ids:
                    continue
                check_fd = _directory(self.private_root, self._root_identity)
                try:
                    terminal = False
                    for suffix in (".attempt.json", ".network.json",
                                   ".ack.json", ".failure.json"):
                        try:
                            os.stat(approval_id + suffix, dir_fd=check_fd,
                                    follow_symlinks=False)
                            terminal = True
                            break
                        except FileNotFoundError:
                            continue
                    if terminal:
                        continue
                finally:
                    os.close(check_fd)
                result.append({"approval_id": approval_id,
                    "owner_id": record["owner_id"],
                    "request_sha256": record["request_sha256"],
                    "created_at": record["created_at"],
                    "expires_at": record["expires_at"]})
            except ScannerSubmissionApprovalHeld:
                # A stale or malformed item must not become dispatchable and
                # must not prevent independent, current approvals from running.
                continue
        return tuple(sorted(result,
            key=lambda row: (row["created_at"], row["approval_id"])))

    def load_record_current(self, approval_id: str, current: datetime) -> dict:
        """Recheck private record integrity before filtering the queue."""
        _sha(approval_id)
        fd = _directory(self.private_root, self._root_identity)
        try:
            raw = _read(fd, approval_id + ".json",
                        published_stage=True, max_bytes=_APPROVAL_BYTES)
            saved = json.loads(raw.decode("ascii"))
            if type(saved) is not dict or _canonical(saved) != raw:
                raise ScannerSubmissionApprovalHeld("Saved approval is invalid")
            owner_id = _identifier(saved.get("owner_id"))
            record = self._load_record(fd, approval_id, owner_id, current)
        except ScannerSubmissionApprovalHeld:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ScannerSubmissionApprovalHeld("Saved approval is invalid") from exc
        finally:
            os.close(fd)
        self.load(approval_id, owner_id=owner_id, now=current)
        return record

    def claim(self, approval_id: str, *, owner_id: str,
              now: datetime | None = None) -> ScannerSubmissionClaim:
        """Consume this approval once, then return its freshly rebuilt request.

        A process crash after this durable claim is treated as uncertain and
        cannot be retried automatically. The network reservation remains a
        separate one-way marker immediately before a future POST.
        """
        current = _utc(now)
        approved = self.load(approval_id, owner_id=owner_id, now=current)
        attempt_id = hashlib.sha256(os.urandom(32)).hexdigest()
        body = {"profile": PROFILE, "approval_id": approval_id,
            "attempt_id": attempt_id, "owner_id": owner_id,
            "request_sha256": approved["request_sha256"],
            "claimed_at": int(current.timestamp())}
        record = {**body, "mac_sha256": self._mac(body)}
        raw = _canonical(record)
        fd = _directory(self.private_root, self._root_identity)
        try:
            try:
                file_fd = os.open(approval_id + ".attempt.json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=fd)
            except FileExistsError as exc:
                raise ScannerSubmissionApprovalHeld(
                    "This owner approval is already consumed; no retry is allowed") from exc
            with os.fdopen(file_fd, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(fd)
        except ScannerSubmissionApprovalHeld:
            raise
        except OSError as exc:
            raise ScannerSubmissionApprovalHeld("One-use submission claim failed") from exc
        finally:
            os.close(fd)
        return ScannerSubmissionClaim(approval_id, attempt_id, owner_id,
            approved["request_sha256"], approved["request"])

    def reserve_network(self, claim: ScannerSubmissionClaim, *,
                        now: datetime | None = None) -> dict:
        """Durably mark the only permitted point just before one platform POST."""
        current = _utc(now)
        if type(claim) is not ScannerSubmissionClaim:
            raise ScannerSubmissionApprovalHeld("Exact one-use submission claim required")
        if type(claim.request) is not CreateReportRequest:
            raise ScannerSubmissionApprovalHeld("Canonical HackerOne request required")
        approved = self.load(claim.approval_id, owner_id=claim.owner_id, now=current)
        if claim.request_sha256 != approved["request_sha256"] or \
                claim.request.sha256 != approved["request_sha256"]:
            raise ScannerSubmissionApprovalHeld("Claim request changed")
        fd = _directory(self.private_root, self._root_identity)
        try:
            attempt_raw = _read(fd, claim.approval_id + ".attempt.json")
            attempt = json.loads(attempt_raw.decode("ascii"))
            body = {key: value for key, value in attempt.items() if key != "mac_sha256"}
            if (set(attempt) != _ATTEMPT_KEYS or _canonical(attempt) != attempt_raw
                    or body["profile"] != PROFILE
                    or body["approval_id"] != claim.approval_id
                    or body["attempt_id"] != claim.attempt_id
                    or body["owner_id"] != claim.owner_id
                    or body["request_sha256"] != claim.request_sha256
                    or type(body["claimed_at"]) is not int
                    or not hmac.compare_digest(attempt["mac_sha256"], self._mac(body))):
                raise ScannerSubmissionApprovalHeld("One-use claim changed")
            marker = {"profile": PROFILE, "approval_id": claim.approval_id,
                "attempt_id": claim.attempt_id,
                "request_sha256": claim.request_sha256,
                "reserved_at": int(current.timestamp())}
            record = {**marker, "mac_sha256": self._mac(marker)}
            try:
                file_fd = os.open(claim.approval_id + ".network.json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=fd)
            except FileExistsError as exc:
                raise ScannerSubmissionApprovalHeld(
                    "Network reservation already exists; no retry is allowed") from exc
            with os.fdopen(file_fd, "wb") as output:
                output.write(_canonical(record))
                output.flush()
                os.fsync(output.fileno())
            os.fsync(fd)
            return {"approval_id": claim.approval_id,
                "attempt_id": claim.attempt_id,
                "request_sha256": claim.request_sha256,
                "reserved_at": marker["reserved_at"],
                "external_request_performed": False}
        except ScannerSubmissionApprovalHeld:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ScannerSubmissionApprovalHeld("Network reservation unavailable") from exc
        finally:
            os.close(fd)

    def record_acknowledgement(self, claim: ScannerSubmissionClaim, ack: dict, *,
                               now: datetime | None = None) -> dict:
        """Persist one authenticated writer acknowledgement, never earnings."""
        current = _utc(now)
        if type(claim) is not ScannerSubmissionClaim or type(ack) is not dict:
            raise ScannerSubmissionApprovalHeld("Exact claim and platform acknowledgement required")
        if type(claim.request) is not CreateReportRequest:
            raise ScannerSubmissionApprovalHeld("Canonical HackerOne request required")
        approved = self.load(claim.approval_id, owner_id=claim.owner_id, now=current)
        try:
            ack_identity_valid = (
                set(ack) == _ACK_KEYS
                and ack.get("version") == HACKERONE_ACK_VERSION
                and report_id(ack.get("platform_report_id")) == ack.get("platform_report_id")
                and report_id(ack.get("platform_program_id")) == claim.request.platform_program_id
                and report_id(ack.get("reporter_platform_id")) == ack.get("reporter_platform_id")
                and ack.get("program_handle") == claim.request.team_handle
                and ack.get("source_url") == claim.request.url
                and ack.get("state") in HACKERONE_REPORT_STATES
                and timestamp(ack.get("created_at"), required=True)
                and ack.get("request_sha256") == approved["request_sha256"]
                and ack.get("source_authenticity_verified") is True
                and ack.get("local_submission_persistence_confirmed") is False
                and ack.get("financial_data") is None
                and type(ack.get("response_sha256")) is str
                and _SHA.fullmatch(ack["response_sha256"]) is not None
                and type(ack.get("retrieved_at")) is int
                and 0 < ack["retrieved_at"] <= int(current.timestamp()))
        except (TypeError, ValueError, KeyError) as exc:
            raise ScannerSubmissionApprovalHeld(
                "Authenticated platform acknowledgement required") from exc
        if (claim.request_sha256 != approved["request_sha256"]
                or claim.request.sha256 != approved["request_sha256"]
                or not ack_identity_valid):
            raise ScannerSubmissionApprovalHeld("Exact authenticated acknowledgement required")
        fd = _directory(self.private_root, self._root_identity)
        try:
            raw = _read(fd, claim.approval_id + ".network.json")
            marker = json.loads(raw.decode("ascii"))
            marker_body = {key: value for key, value in marker.items()
                           if key != "mac_sha256"}
            if (set(marker) != _NETWORK_KEYS or _canonical(marker) != raw
                    or marker_body["approval_id"] != claim.approval_id
                    or marker_body["attempt_id"] != claim.attempt_id
                    or marker_body["request_sha256"] != approved["request_sha256"]
                    or not hmac.compare_digest(marker["mac_sha256"],
                                               self._mac(marker_body))):
                raise ScannerSubmissionApprovalHeld("Network reservation does not match claim")
            body = {"profile": PROFILE, "approval_id": claim.approval_id,
                "attempt_id": claim.attempt_id,
                "request_sha256": approved["request_sha256"],
                "acknowledgement": ack,
                "acknowledgement_sha256": _digest(ack),
                "recorded_at": int(current.timestamp())}
            record = {**body, "mac_sha256": self._mac(body)}
            try:
                file_fd = os.open(claim.approval_id + ".ack.json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=fd)
            except FileExistsError as exc:
                raise ScannerSubmissionApprovalHeld(
                    "Acknowledgement already recorded") from exc
            with os.fdopen(file_fd, "wb") as output:
                output.write(_canonical(record))
                output.flush()
                os.fsync(output.fileno())
            os.fsync(fd)
            return {"approval_id": claim.approval_id,
                "attempt_id": claim.attempt_id, "state": "acknowledged",
                "platform_report_id": ack["platform_report_id"],
                "platform_acknowledgement_verified": True,
                "award_observed": False, "payment_observed": False}
        except ScannerSubmissionApprovalHeld:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ScannerSubmissionApprovalHeld("Acknowledgement could not be recorded") from exc
        finally:
            os.close(fd)

    def record_failure(self, claim: ScannerSubmissionClaim, *, code: str,
                       now: datetime | None = None) -> dict:
        """Record a terminal, non-retryable result without saving exception text."""
        current = _utc(now)
        if (type(claim) is not ScannerSubmissionClaim
                or type(claim.request) is not CreateReportRequest
                or code not in _FAILURE_CODES):
            raise ScannerSubmissionApprovalHeld("Bounded submission failure required")
        approved = self.load(claim.approval_id, owner_id=claim.owner_id, now=current)
        if (claim.request_sha256 != approved["request_sha256"]
                or claim.request.sha256 != approved["request_sha256"]):
            raise ScannerSubmissionApprovalHeld("Failure result differs from approved request")
        fd = _directory(self.private_root, self._root_identity)
        try:
            raw = _read(fd, claim.approval_id + ".attempt.json")
            attempt = json.loads(raw.decode("ascii"))
            attempt_body = {key: value for key, value in attempt.items()
                            if key != "mac_sha256"}
            if (set(attempt) != _ATTEMPT_KEYS or _canonical(attempt) != raw
                    or attempt_body["attempt_id"] != claim.attempt_id
                    or attempt_body["owner_id"] != claim.owner_id
                    or attempt_body["request_sha256"] != approved["request_sha256"]
                    or not hmac.compare_digest(attempt["mac_sha256"],
                                               self._mac(attempt_body))):
                raise ScannerSubmissionApprovalHeld("One-use claim changed")
            network_started = False
            try:
                network_raw = _read(fd, claim.approval_id + ".network.json")
                network = json.loads(network_raw.decode("ascii"))
                network_body = {key: value for key, value in network.items()
                                if key != "mac_sha256"}
                if (set(network) != _NETWORK_KEYS or _canonical(network) != network_raw
                        or network_body["approval_id"] != claim.approval_id
                        or network_body["attempt_id"] != claim.attempt_id
                        or network_body["request_sha256"] != approved["request_sha256"]
                        or not hmac.compare_digest(network["mac_sha256"],
                                                   self._mac(network_body))):
                    raise ScannerSubmissionApprovalHeld("Network reservation changed")
                network_started = True
            except ScannerSubmissionApprovalHeld:
                # A missing marker means the writer was not permitted to start
                # its external request. Any malformed marker remains a hold.
                try:
                    os.stat(claim.approval_id + ".network.json", dir_fd=fd,
                            follow_symlinks=False)
                except FileNotFoundError:
                    network_started = False
                else:
                    raise
            try:
                os.stat(claim.approval_id + ".ack.json", dir_fd=fd,
                         follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ScannerSubmissionApprovalHeld("Acknowledged delivery cannot be failed")
            state = "uncertain" if network_started else "blocked_before_network"
            body = {"profile": PROFILE, "approval_id": claim.approval_id,
                "attempt_id": claim.attempt_id,
                "request_sha256": approved["request_sha256"],
                "state": state, "error_code": code,
                "recorded_at": int(current.timestamp())}
            record = {**body, "mac_sha256": self._mac(body)}
            try:
                file_fd = os.open(claim.approval_id + ".failure.json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=fd)
            except FileExistsError as exc:
                raise ScannerSubmissionApprovalHeld("Terminal delivery result already exists") from exc
            with os.fdopen(file_fd, "wb") as output:
                output.write(_canonical(record))
                output.flush()
                os.fsync(output.fileno())
            os.fsync(fd)
            return {"approval_id": claim.approval_id,
                "attempt_id": claim.attempt_id, "state": state,
                "error_code": code, "delivery_attempted": network_started,
                "platform_report_id": None, "award_observed": False,
                "payment_observed": False}
        except ScannerSubmissionApprovalHeld:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ScannerSubmissionApprovalHeld("Terminal delivery result unavailable") from exc
        finally:
            os.close(fd)
