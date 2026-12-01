"""Offline routing receipt for one verified scanner report and its source platform.

This module neither creates a platform report nor grants delivery permission.
The caller must authenticate the queue receipt and the job-origin receipt from
separate trusted server records; hashes supplied by an untrusted client are not
provenance. A route remains pending offline until a distinct delivery system
produces and binds an acknowledgement.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re

from .scanner_submission_queue import (
    SubmissionGrant, SubmissionQueueDenied, _checked_grant, _checked_handoff,
)


PROFILE = "offline_verified_platform_route_v2"
MAX_RECEIPT_BYTES = 4096
PLATFORMS = frozenset({"hackerone", "bugcrowd", "intigriti", "yeswehack"})
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_QUEUE_KEYS = frozenset({
    "queue_id", "status", "delivery_attempted", "owner_id", "program_id",
    "handoff_id", "report_content_sha256",
})
_ROUTE_KEYS = frozenset({
    "profile", "route_id", "owner_id", "program_id", "authorization_id",
    "job_id", "platform", "platform_program_id", "policy_sha256",
    "scope_binding_sha256", "queue_id", "queue_receipt_sha256",
    "collector_sha256", "handoff_id", "verification_receipt_sha256",
    "platform_program_handle", "platform_scope_id",
    "report_content_sha256", "job_origin_receipt_sha256", "status",
    "platform_report_id", "platform_report_status", "delivery_attempted",
    "submission_authorized", "external_requests_performed", "award_observed",
    "payment_observed", "recorded_at", "expires_at", "receipt_sha256",
})


class PlatformHandoffDenied(ValueError):
    """A route lacks current authenticated source, queue, or grant provenance."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise PlatformHandoffDenied("Bounded canonical receipt required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha(value: object) -> str:
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise PlatformHandoffDenied("Lowercase SHA-256 identity required")
    return value


def _id(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise PlatformHandoffDenied("Bounded exact identity required")
    return value


def _aware_utc(value: object) -> datetime:
    if (type(value) is not datetime or value.tzinfo is None
            or value.utcoffset() is None or value.utcoffset().total_seconds() != 0):
        raise PlatformHandoffDenied("UTC source and current times required")
    return value


def _trusted_hashes(values: object) -> frozenset[str]:
    if (type(values) is not frozenset or not 1 <= len(values) <= 500):
        raise PlatformHandoffDenied("Separately trusted receipt hashes required")
    for value in values:
        _sha(value)
    return values


@dataclass(frozen=True)
class PlatformJobOrigin:
    """Separately authenticated platform identity for the originating job.

    The trusted caller must derive this from its current job and platform
    inventory records, and commit ``origin_sha256`` before routing. It cannot
    be inferred from a scanner candidate or a queue packet.
    """

    owner_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    scope_binding_sha256: str
    job_id: str
    platform: str
    platform_program_id: str
    source_receipt_sha256: str
    observed_at: datetime
    expires_at: datetime
    origin_sha256: str
    platform_program_handle: str | None = None
    platform_scope_id: str | None = None


def origin_commitment(origin: PlatformJobOrigin) -> str:
    """Canonical commitment for a trusted, independently sourced job origin."""
    if type(origin) is not PlatformJobOrigin:
        raise PlatformHandoffDenied("Exact platform job origin required")
    for value in (origin.owner_id, origin.program_id, origin.authorization_id,
                  origin.job_id, origin.platform_program_id):
        _id(value)
    if type(origin.platform) is not str or origin.platform not in PLATFORMS:
        raise PlatformHandoffDenied("Supported originating platform required")
    if origin.platform == "hackerone":
        from .hackerone_discovery import _handle
        try:
            handle = _handle(origin.platform_program_handle)
        except (TypeError, ValueError) as exc:
            raise PlatformHandoffDenied(
                "Current HackerOne program handle required") from exc
        if (handle != handle.lower()
                or type(origin.platform_scope_id) is not str
                or re.fullmatch(r"[1-9][0-9]{0,29}",
                                origin.platform_scope_id) is None):
            raise PlatformHandoffDenied(
                "Exact HackerOne program and structured-scope IDs required")
    elif ((origin.platform_program_handle is not None
           and (type(origin.platform_program_handle) is not str
                or not 1 <= len(origin.platform_program_handle) <= 100))
          or (origin.platform_scope_id is not None
              and (type(origin.platform_scope_id) is not str
                   or not 1 <= len(origin.platform_scope_id) <= 128))):
        raise PlatformHandoffDenied("Bounded source-platform asset metadata required")
    _sha(origin.policy_sha256)
    _sha(origin.scope_binding_sha256)
    _sha(origin.source_receipt_sha256)
    start, expiry = _aware_utc(origin.observed_at), _aware_utc(origin.expires_at)
    if not start < expiry or (expiry - start).total_seconds() > 86400:
        raise PlatformHandoffDenied("Finite originating job receipt required")
    return _digest({
        "owner_id": origin.owner_id, "program_id": origin.program_id,
        "authorization_id": origin.authorization_id,
        "policy_sha256": origin.policy_sha256,
        "scope_binding_sha256": origin.scope_binding_sha256,
        "job_id": origin.job_id,
        "platform": origin.platform,
        "platform_program_id": origin.platform_program_id,
        "platform_program_handle": origin.platform_program_handle,
        "platform_scope_id": origin.platform_scope_id,
        "source_receipt_sha256": origin.source_receipt_sha256,
        "observed_at": start.isoformat(), "expires_at": expiry.isoformat(),
    })


def prepare_platform_handoff(
    collector_record: dict, handoff_id: str, grant: SubmissionGrant,
    queue_receipt: dict, origin: PlatformJobOrigin, *,
    trusted_collector_hashes: frozenset[str],
    trusted_verification_hashes: frozenset[str],
    trusted_queue_receipt_hashes: frozenset[str],
    trusted_origin_hashes: frozenset[str],
    now: datetime | None = None,
) -> dict:
    """Bind verified evidence to a platform route without delivery or payment."""
    current = _aware_utc(datetime.now(timezone.utc) if now is None else now)
    for hashes in (trusted_collector_hashes, trusted_verification_hashes,
                   trusted_queue_receipt_hashes, trusted_origin_hashes):
        _trusted_hashes(hashes)
    if type(queue_receipt) is not dict or set(queue_receipt) != _QUEUE_KEYS:
        raise PlatformHandoffDenied("Exact local queue receipt required")
    if (queue_receipt["status"] != "pending_offline"
            or queue_receipt["delivery_attempted"] is not False):
        raise PlatformHandoffDenied("Undelivered local queue receipt required")
    for name in ("owner_id", "program_id"):
        _id(queue_receipt[name])
    for name in ("queue_id", "handoff_id", "report_content_sha256"):
        _sha(queue_receipt[name])
    queue_digest = _digest(queue_receipt)
    if queue_digest not in trusted_queue_receipt_hashes:
        raise PlatformHandoffDenied("Queue receipt provenance unavailable")
    try:
        handoff = _checked_handoff(collector_record, handoff_id,
            trusted_collector_hashes, trusted_verification_hashes, current)
        _checked_grant(grant, handoff, collector_record,
                       queue_receipt["report_content_sha256"], current)
    except (SubmissionQueueDenied, TypeError, KeyError, AttributeError) as exc:
        raise PlatformHandoffDenied("Current independently verified report grant required") from exc
    expected_queue_id = _digest({
        "owner_id": grant.owner_id, "program_id": grant.program_id,
        "candidate_id": handoff["candidate_id"],
    })
    if (queue_receipt["queue_id"] != expected_queue_id
            or queue_receipt["owner_id"] != grant.owner_id
            or queue_receipt["program_id"] != grant.program_id
            or queue_receipt["handoff_id"] != handoff_id):
        raise PlatformHandoffDenied("Queue receipt differs from verified report")
    commitment = origin_commitment(origin)
    if (_sha(origin.origin_sha256) != commitment
            or commitment not in trusted_origin_hashes
            or any(getattr(origin, name) != getattr(grant, name)
                   for name in ("owner_id", "program_id", "authorization_id",
                                "policy_sha256", "scope_binding_sha256"))
            or not origin.observed_at <= grant.checked_at <= current
                   < origin.expires_at):
        raise PlatformHandoffDenied("Current source job platform binding required")
    expires_at = min(int(origin.expires_at.timestamp()),
                     int(grant.expires_at.timestamp()),
                     collector_record["expires_at"])
    recorded_at = int(current.timestamp())
    if not recorded_at < expires_at:
        raise PlatformHandoffDenied("Route expired before preparation")
    route_id = _digest({
        "queue_id": queue_receipt["queue_id"],
        "job_origin_receipt_sha256": commitment,
        "platform": origin.platform,
        "platform_program_id": origin.platform_program_id,
        "platform_program_handle": origin.platform_program_handle,
        "platform_scope_id": origin.platform_scope_id,
    })
    receipt = {
        "profile": PROFILE, "route_id": route_id,
        "owner_id": grant.owner_id, "program_id": grant.program_id,
        "authorization_id": grant.authorization_id,
        "job_id": origin.job_id, "platform": origin.platform,
        "platform_program_id": origin.platform_program_id,
        "platform_program_handle": origin.platform_program_handle,
        "platform_scope_id": origin.platform_scope_id,
        "policy_sha256": grant.policy_sha256,
        "scope_binding_sha256": grant.scope_binding_sha256,
        "queue_id": queue_receipt["queue_id"],
        "queue_receipt_sha256": queue_digest,
        "collector_sha256": grant.collector_sha256,
        "handoff_id": handoff_id,
        "verification_receipt_sha256": grant.verification_receipt_sha256,
        "report_content_sha256": grant.report_content_sha256,
        "job_origin_receipt_sha256": commitment,
        "status": "pending_offline", "platform_report_id": None,
        "platform_report_status": "not_observed",
        "delivery_attempted": False, "submission_authorized": False,
        "external_requests_performed": False, "award_observed": False,
        "payment_observed": False, "recorded_at": recorded_at,
        "expires_at": expires_at,
    }
    receipt["receipt_sha256"] = _digest(receipt)
    if len(_canonical(receipt)) > MAX_RECEIPT_BYTES:
        raise PlatformHandoffDenied("Offline route receipt exceeds bound")
    return receipt


def verify_platform_handoff(receipt: dict, *,
                            trusted_route_hashes: frozenset[str],
                            now: datetime | None = None) -> dict:
    """Check a saved route receipt without promoting its pending status."""
    current = _aware_utc(datetime.now(timezone.utc) if now is None else now)
    _trusted_hashes(trusted_route_hashes)
    if (type(receipt) is not dict or set(receipt) != _ROUTE_KEYS
            or len(_canonical(receipt)) > MAX_RECEIPT_BYTES
            or receipt["profile"] != PROFILE
            or type(receipt["platform"]) is not str
            or receipt["platform"] not in PLATFORMS
            or receipt["status"] != "pending_offline"
            or receipt["platform_report_id"] is not None
            or receipt["platform_report_status"] != "not_observed"
            or any(receipt[name] is not False for name in (
                "delivery_attempted", "submission_authorized",
                "external_requests_performed", "award_observed",
                "payment_observed"))):
        raise PlatformHandoffDenied("Pending-only offline route required")
    for name in ("owner_id", "program_id", "authorization_id", "job_id",
                 "platform_program_id"):
        _id(receipt[name])
    if receipt["platform"] == "hackerone":
        from .hackerone_discovery import _handle
        try:
            handle = _handle(receipt["platform_program_handle"])
        except (TypeError, ValueError) as exc:
            raise PlatformHandoffDenied(
                "Current HackerOne program handle required") from exc
        if (handle != handle.lower()
                or type(receipt["platform_scope_id"]) is not str
                or re.fullmatch(r"[1-9][0-9]{0,29}",
                                receipt["platform_scope_id"]) is None):
            raise PlatformHandoffDenied(
                "Exact HackerOne program and structured-scope IDs required")
    elif ((receipt["platform_program_handle"] is not None
           and (type(receipt["platform_program_handle"]) is not str
                or not 1 <= len(receipt["platform_program_handle"]) <= 100))
          or (receipt["platform_scope_id"] is not None
              and (type(receipt["platform_scope_id"]) is not str
                   or not 1 <= len(receipt["platform_scope_id"]) <= 128))):
        raise PlatformHandoffDenied("Bounded source-platform asset metadata required")
    for name in ("route_id", "policy_sha256", "scope_binding_sha256",
                 "queue_id", "queue_receipt_sha256", "collector_sha256",
                 "handoff_id", "verification_receipt_sha256",
                 "report_content_sha256", "job_origin_receipt_sha256",
                 "receipt_sha256"):
        _sha(receipt[name])
    if (type(receipt["recorded_at"]) is not int
            or type(receipt["expires_at"]) is not int
            or not 0 < receipt["recorded_at"] <= int(current.timestamp())
                   < receipt["expires_at"]
            or receipt["route_id"] != _digest({
                "queue_id": receipt["queue_id"],
                "job_origin_receipt_sha256": receipt["job_origin_receipt_sha256"],
                "platform": receipt["platform"],
                "platform_program_id": receipt["platform_program_id"],
                "platform_program_handle": receipt["platform_program_handle"],
                "platform_scope_id": receipt["platform_scope_id"],
            })
            or receipt["receipt_sha256"] != _digest({
                key: value for key, value in receipt.items()
                if key != "receipt_sha256"})
            or receipt["receipt_sha256"] not in trusted_route_hashes):
        raise PlatformHandoffDenied("Offline route receipt integrity differs")
    return dict(receipt)
