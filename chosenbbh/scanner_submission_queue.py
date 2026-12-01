"""Private, offline handoff of independently verified scanner reports.

The collector's verdict is never a delivery permission. A server-side caller
must independently authenticate the collector and verification receipt hashes,
then supply a fresh program-policy grant for one exact report. This module does
not call a platform, create a report there, or establish a bounty or payment.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_TOOL = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
MAX_REPORT_BYTES = 65_536
MAX_COLLECTOR_BYTES = 512 * 1024
MAX_HANDOFFS = 500
MAX_GRANT_SECONDS = 600
_COLLECTOR_KEYS = frozenset({
    "profile", "owner_id", "program_id", "authorization_id", "policy_sha256",
    "plan_sha256", "scanner_report_sha256s", "candidate_count",
    "verified_handoffs", "rejected_audit", "unresolved", "expires_at",
    "collector_sha256",
})
_HANDOFF_KEYS = frozenset({
    "tool", "tool_report_id", "scanner_receipt_sha256", "candidate_id",
    "owner_id", "program_id", "authorization_id", "policy_sha256",
    "scope_binding_sha256", "verification_receipt_sha256",
    "positive_evidence_sha256", "negative_control_sha256",
    "impact_evidence_sha256", "status", "verification_complete",
    "report_eligible", "submission_authorized", "expires_at", "handoff_id",
})


class SubmissionQueueDenied(ValueError):
    """The checked offline handoff is missing, stale, inconsistent, or replayed."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise SubmissionQueueDenied("Bounded canonical JSON required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha(value: object) -> str:
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise SubmissionQueueDenied("Lowercase SHA-256 identity required")
    return value


def _identifier(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise SubmissionQueueDenied("Exact bounded identity required")
    return value


def _current(value: object) -> datetime:
    if (not isinstance(value, datetime) or value.tzinfo is None
            or value.utcoffset() is None):
        raise SubmissionQueueDenied("Timezone-aware current time required")
    return value


@dataclass(frozen=True)
class SubmissionGrant:
    """Trusted, current policy decision for one independently verified lead.

    Construct this only on the server after checking the platform's current
    rules and scope. The three booleans are an explicit decision, not evidence;
    their provenance must come from the trusted caller. A grant queues an
    offline packet only and cannot authorize an external delivery by itself.
    """

    owner_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    scope_binding_sha256: str
    collector_sha256: str
    handoff_id: str
    verification_receipt_sha256: str
    report_content_sha256: str
    checked_at: datetime
    expires_at: datetime
    in_scope: bool
    report_eligible: bool
    program_api_submission_permitted: bool


def _checked_grant(grant: SubmissionGrant, handoff: dict, collector: dict,
                   report_sha256: str, now: datetime) -> None:
    if type(grant) is not SubmissionGrant:
        raise SubmissionQueueDenied("Trusted exact report grant required")
    for field in ("owner_id", "program_id", "authorization_id"):
        _identifier(getattr(grant, field))
        if (getattr(grant, field) != handoff[field]
                or getattr(grant, field) != collector[field]):
            raise SubmissionQueueDenied("Owner, program, or authorization changed")
    for field in ("policy_sha256", "scope_binding_sha256",
                  "verification_receipt_sha256", "handoff_id"):
        _sha(getattr(grant, field))
        if getattr(grant, field) != handoff[field]:
            raise SubmissionQueueDenied("Current policy or verification binding changed")
    if (grant.policy_sha256 != collector["policy_sha256"]
            or _sha(grant.collector_sha256) != collector["collector_sha256"]
            or _sha(grant.report_content_sha256) != report_sha256
            or grant.in_scope is not True
            or grant.report_eligible is not True
            or grant.program_api_submission_permitted is not True
            or any(type(value) is not bool for value in (
                grant.in_scope, grant.report_eligible,
                grant.program_api_submission_permitted))):
        raise SubmissionQueueDenied("Exact eligible report and delivery permission required")
    checked_at, expires_at = _current(grant.checked_at), _current(grant.expires_at)
    if (checked_at > now or not now < expires_at
            or not 0 < (expires_at - checked_at).total_seconds() <= MAX_GRANT_SECONDS
            or expires_at.timestamp() > collector["expires_at"]):
        raise SubmissionQueueDenied("Fresh finite program-policy grant required")


def _checked_handoff(collector: dict, handoff_id: str,
                     trusted_collector_hashes: frozenset[str],
                     trusted_verification_hashes: frozenset[str],
                     now: datetime) -> dict:
    if (type(collector) is not dict or set(collector) != _COLLECTOR_KEYS
            or collector["profile"] != "offline_campaign_collector_v1"
            or type(collector["verified_handoffs"]) is not list
            or not 1 <= len(collector["verified_handoffs"]) <= MAX_HANDOFFS
            or type(collector["scanner_report_sha256s"]) is not list
            or not 1 <= len(collector["scanner_report_sha256s"]) <= 64
            or type(collector["candidate_count"]) is not int
            or not 1 <= collector["candidate_count"] <= MAX_HANDOFFS
            or type(collector["expires_at"]) is not int
            or collector["expires_at"] <= now.timestamp()
            or type(collector["rejected_audit"]) is not list
            or type(collector["unresolved"]) is not list
            or len(collector["rejected_audit"]) + len(collector["unresolved"])
               + len(collector["verified_handoffs"]) != collector["candidate_count"]):
        raise SubmissionQueueDenied("Exact bounded collector result required")
    for field in ("owner_id", "program_id", "authorization_id"):
        _identifier(collector[field])
    for field in ("policy_sha256", "plan_sha256", "collector_sha256"):
        _sha(collector[field])
    if (any(type(value) is not str or _HEX.fullmatch(value) is None
            for value in collector["scanner_report_sha256s"])
            or type(trusted_collector_hashes) is not frozenset
            or type(trusted_verification_hashes) is not frozenset
            or len(trusted_collector_hashes) > MAX_HANDOFFS
            or len(trusted_verification_hashes) > MAX_HANDOFFS
            or any(type(value) is not str or _HEX.fullmatch(value) is None
                   for value in trusted_collector_hashes | trusted_verification_hashes)):
        raise SubmissionQueueDenied("Authenticated bounded receipt identities required")
    payload = {key: value for key, value in collector.items()
               if key != "collector_sha256"}
    encoded = _canonical(payload)
    if (len(encoded) > MAX_COLLECTOR_BYTES
            or hashlib.sha256(encoded).hexdigest() != collector["collector_sha256"]
            or collector["collector_sha256"] not in trusted_collector_hashes):
        raise SubmissionQueueDenied("Collector integrity or trusted provenance unavailable")
    _sha(handoff_id)
    matches = [row for row in collector["verified_handoffs"]
               if type(row) is dict and row.get("handoff_id") == handoff_id]
    if len(matches) != 1:
        raise SubmissionQueueDenied("One exact verified handoff required")
    handoff = matches[0]
    if set(handoff) != _HANDOFF_KEYS:
        raise SubmissionQueueDenied("Verified handoff shape changed")
    for field in ("owner_id", "program_id", "authorization_id"):
        _identifier(handoff[field])
        if handoff[field] != collector[field]:
            raise SubmissionQueueDenied("Verified owner/program binding changed")
    for field in ("tool_report_id", "scanner_receipt_sha256", "candidate_id",
                  "policy_sha256", "scope_binding_sha256",
                  "verification_receipt_sha256", "positive_evidence_sha256",
                  "negative_control_sha256", "impact_evidence_sha256"):
        _sha(handoff[field])
    if (type(handoff["expires_at"]) is not int
            or handoff["expires_at"] != collector["expires_at"]):
        raise SubmissionQueueDenied("Verified handoff expiry changed")
    if (type(handoff["tool"]) is not str or _TOOL.fullmatch(handoff["tool"]) is None
            or handoff["policy_sha256"] != collector["policy_sha256"]
            or handoff["scanner_receipt_sha256"] not in
               collector["scanner_report_sha256s"]
            or handoff["verification_receipt_sha256"] not in
               trusted_verification_hashes
            or handoff["status"] != "verified"
            or handoff["verification_complete"] is not True
            or handoff["report_eligible"] is not False
            or handoff["submission_authorized"] is not False
            or _digest({key: value for key, value in handoff.items()
                        if key != "handoff_id"}) != handoff_id):
        raise SubmissionQueueDenied("Independent verified-only handoff required")
    return handoff


class OfflineSubmissionQueue:
    """One private, write-once packet per handoff; no platform transport."""

    def __init__(self, private_root: Path):
        if not isinstance(private_root, Path) or not private_root.is_absolute():
            raise SubmissionQueueDenied("Existing absolute private directory required")
        try:
            if (private_root.is_symlink()
                    or private_root.resolve(strict=True) != private_root):
                raise SubmissionQueueDenied("Existing absolute private directory required")
            info = private_root.lstat()
        except OSError as exc:
            raise SubmissionQueueDenied("Private queue directory unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise SubmissionQueueDenied("Owner-only queue directory required")
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)

    def enqueue(self, collector_record: dict, handoff_id: str,
                grant: SubmissionGrant, report_text: str, *,
                trusted_collector_hashes: frozenset[str],
                trusted_verification_hashes: frozenset[str],
                now: datetime | None = None) -> dict:
        """Save a checked packet locally; never call a platform or requeue on replay."""
        current = _current(datetime.now(timezone.utc) if now is None else now)
        if type(report_text) is not str:
            raise SubmissionQueueDenied("Exact bounded report content required")
        try:
            body = report_text.encode("utf-8")
        except UnicodeError as exc:
            raise SubmissionQueueDenied("UTF-8 report content required") from exc
        if (not 1 <= len(body) <= MAX_REPORT_BYTES
                or any(ord(char) < 32 and char not in "\n\t" for char in report_text)):
            raise SubmissionQueueDenied("Exact bounded report content required")
        report_sha256 = hashlib.sha256(body).hexdigest()
        handoff = _checked_handoff(collector_record, handoff_id,
            trusted_collector_hashes, trusted_verification_hashes, current)
        _checked_grant(grant, handoff, collector_record, report_sha256, current)
        # One candidate per owner/program can enter the outbox only once,
        # even if an upstream collection is later repackaged under a new hash.
        identity = {"owner_id": grant.owner_id,
                    "program_id": grant.program_id,
                    "candidate_id": handoff["candidate_id"]}
        queue_id = _digest(identity)
        packet = {"profile": "offline_verified_submission_handoff_v1",
                  "queue_id": queue_id, "status": "pending_offline",
                  "delivery_attempted": False,
                  "collector_sha256": grant.collector_sha256,
                  "handoff": handoff,
                  "grant": {**{key: value for key, value in asdict(grant).items()
                               if key not in {"checked_at", "expires_at"}},
                            "checked_at": grant.checked_at.isoformat(),
                            "expires_at": grant.expires_at.isoformat()},
                  "report_content_sha256": report_sha256,
                  "report_text": report_text}
        payload = _canonical(packet)
        # Opening the existing directory by descriptor and creating O_EXCL with
        # O_NOFOLLOW prevents a same-name replay, including after an interruption.
        try:
            directory_fd = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY
                | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise SubmissionQueueDenied("Private handoff directory unavailable") from exc
        try:
            info = os.fstat(directory_fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or (info.st_dev, info.st_ino) != self._root_identity):
                raise SubmissionQueueDenied("Private queue directory changed")
            try:
                descriptor = os.open(f"{queue_id}.json", os.O_WRONLY | os.O_CREAT
                    | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600,
                    dir_fd=directory_fd)
            except FileExistsError as exc:
                raise SubmissionQueueDenied("Verified handoff already queued") from exc
            with os.fdopen(descriptor, "wb") as output:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory_fd)
        except OSError as exc:
            # A partial packet is retained as a non-replayable hold.
            raise SubmissionQueueDenied("Private handoff could not be saved") from exc
        finally:
            os.close(directory_fd)
        return {"queue_id": queue_id, "status": "pending_offline",
                "delivery_attempted": False,
                "owner_id": grant.owner_id, "program_id": grant.program_id,
                "handoff_id": handoff_id,
                "report_content_sha256": report_sha256}
