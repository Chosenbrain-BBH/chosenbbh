"""Join an independently verified scanner draft to its originating job route.

The result is a private-review handoff only. Both readers must reload their
records from separate trusted stores: the private projector/source readers for
the report draft, and the platform route store with its current job-origin
reader for the route. This module creates no submission authority and performs
no network requests.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from collections.abc import Callable

from .scanner_report_projection import PROFILE as DRAFT_PROFILE, _DRAFT_KEYS
from .scanner_submission_queue import MAX_REPORT_BYTES, _identifier, _sha
from .scanner_platform_handoff import (
    MAX_RECEIPT_BYTES, PlatformHandoffDenied, verify_platform_handoff,
)


PROFILE = "scanner_verified_report_platform_review_v2"


class ScannerReportHandoffHeld(ValueError):
    """The draft, current route, or independent source binding is unavailable."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ScannerReportHandoffHeld("Canonical review material required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _current(value: datetime | None) -> datetime:
    result = datetime.now(timezone.utc) if value is None else value
    if (type(result) is not datetime or result.tzinfo is None
            or result.utcoffset() is None
            or result.utcoffset().total_seconds() != 0):
        raise ScannerReportHandoffHeld("Current UTC time required")
    return result


def bind_verified_scanner_report_review(
    draft: dict, route: dict, *,
    authenticate_draft: Callable[[dict], bool],
    authenticate_route: Callable[[dict], bool],
    now: datetime | None = None,
) -> dict:
    """Prepare an exact same-job phone-review packet without authorizing POST.

    ``authenticate_draft`` must reload the projecter's exact queue, collector,
    independent verification evidence, current policy and draft. The route
    callback must reload the exact route plus its current platform job origin.
    A self-hash or a callback derived from the supplied object is insufficient.
    """
    current = _current(now)
    if (type(draft) is not dict or set(draft) != _DRAFT_KEYS
            or draft.get("profile") != DRAFT_PROFILE
            or draft.get("status") != "pending_owner_review"
            or type(route) is not dict
            or not callable(authenticate_draft)
            or not callable(authenticate_route)):
        raise ScannerReportHandoffHeld("Exact pending scanner draft and route required")
    try:
        if (draft["draft_sha256"] != _digest({
                    key: value for key, value in draft.items()
                    if key != "draft_sha256"})
                or draft["queue_id"] != _digest({
                    "owner_id": draft["owner_id"],
                    "program_id": draft["program_id"],
                    "candidate_id": draft["candidate_id"]})):
            raise ScannerReportHandoffHeld("Scanner draft identity changed")
        for field in ("owner_id", "program_id", "authorization_id"):
            _identifier(draft[field])
        for field in (
            "queue_id", "packet_sha256", "collector_sha256", "handoff_id",
            "candidate_id", "policy_sha256", "scope_binding_sha256",
            "policy_review_receipt_sha256", "verification_receipt_sha256",
            "verification_attestation_sha256", "positive_evidence_sha256",
            "negative_control_sha256", "impact_evidence_sha256",
            "report_content_sha256", "draft_sha256",
        ):
            _sha(draft[field])
        text = draft["unreviewed_report_text"]
        if (type(text) is not str or not 1 <= len(text.encode("utf-8"))
                <= MAX_REPORT_BYTES
                or hashlib.sha256(text.encode("utf-8")).hexdigest()
                   != draft["report_content_sha256"]):
            raise ScannerReportHandoffHeld("Exact bounded report text required")
        if (type(draft["scope_kind"]) is not str
                or draft["scope_kind"] not in {"web", "domain", "reverse", "source"}
                or type(draft["scope_target"]) is not str
                or not 1 <= len(draft["scope_target"]) <= 2048
                or type(draft["drafted_at"]) is not int
                or type(draft["expires_at"]) is not int
                or not 0 < draft["drafted_at"] <= int(current.timestamp())
                   < draft["expires_at"]
                or draft["human_review_confirmed"] is not False
                or draft["submission_authorized"] is not False
                or draft["delivery_attempted"] is not False
                or draft["platform_report_id"] is not None):
            raise ScannerReportHandoffHeld("Pending owner-review state required")
        for field in ("owner_id", "program_id", "authorization_id", "job_id",
                      "platform_program_id", "route_id", "policy_sha256",
                      "scope_binding_sha256", "queue_id", "handoff_id",
                      "verification_receipt_sha256", "report_content_sha256",
                      "job_origin_receipt_sha256", "receipt_sha256",
                      "platform_program_handle", "platform_scope_id"):
            if field not in route:
                raise ScannerReportHandoffHeld("Current source-platform route required")
        verified_route = verify_platform_handoff(route,
            trusted_route_hashes=frozenset({route["receipt_sha256"]}),
            now=current)
        if any(draft[left] != verified_route[right] for left, right in (
            ("owner_id", "owner_id"), ("program_id", "program_id"),
            ("authorization_id", "authorization_id"),
            ("policy_sha256", "policy_sha256"),
            ("scope_binding_sha256", "scope_binding_sha256"),
            ("queue_id", "queue_id"), ("handoff_id", "handoff_id"),
            ("verification_receipt_sha256", "verification_receipt_sha256"),
            ("report_content_sha256", "report_content_sha256"))) \
                or draft["expires_at"] > verified_route["expires_at"]:
            raise ScannerReportHandoffHeld("Draft and originating job route differ")
        if (authenticate_draft(draft) is not True
                or authenticate_route(verified_route) is not True):
            raise ScannerReportHandoffHeld("Independent current source authentication failed")
    except ScannerReportHandoffHeld:
        raise
    except (KeyError, TypeError, ValueError, UnicodeError,
            PlatformHandoffDenied, OverflowError) as exc:
        raise ScannerReportHandoffHeld("Current scanner report handoff is invalid") from exc

    # Use source-record timestamps rather than the wall clock here. The review
    # hash is shown to the owner and then reloaded by approval/delivery workers;
    # recalculating it with the current second would invalidate an unchanged
    # approval every time the worker crossed a second boundary.
    prepared_at = max(draft["drafted_at"], verified_route["recorded_at"])
    expires_at = min(draft["expires_at"], verified_route["expires_at"])
    if not 0 < prepared_at < expires_at:
        raise ScannerReportHandoffHeld("Stable review timestamp is outside its source validity")

    review = {
        "profile": PROFILE,
        "status": "pending_owner_review",
        "owner_id": draft["owner_id"],
        "program_id": draft["program_id"],
        "authorization_id": draft["authorization_id"],
        "job_id": verified_route["job_id"],
        "platform": verified_route["platform"],
        "platform_program_id": verified_route["platform_program_id"],
        "platform_program_handle": verified_route["platform_program_handle"],
        "platform_scope_id": verified_route["platform_scope_id"],
        "scope_kind": draft["scope_kind"],
        "scope_target": draft["scope_target"],
        "candidate_id": draft["candidate_id"],
        "queue_id": draft["queue_id"],
        "draft_sha256": draft["draft_sha256"],
        "route_id": verified_route["route_id"],
        "route_receipt_sha256": verified_route["receipt_sha256"],
        "policy_sha256": draft["policy_sha256"],
        "scope_binding_sha256": draft["scope_binding_sha256"],
        "policy_review_receipt_sha256": draft["policy_review_receipt_sha256"],
        "verification_receipt_sha256": draft["verification_receipt_sha256"],
        "verification_attestation_sha256": draft[
            "verification_attestation_sha256"],
        "positive_evidence_sha256": draft["positive_evidence_sha256"],
        "negative_control_sha256": draft["negative_control_sha256"],
        "impact_evidence_sha256": draft["impact_evidence_sha256"],
        "report_content_sha256": draft["report_content_sha256"],
        "report_text": text,
        "prepared_at": prepared_at,
        "expires_at": expires_at,
        "human_review_confirmed": False,
        "submission_authorized": False,
        "delivery_attempted": False,
        "external_requests_performed": False,
        "platform_report_id": None,
        "award_observed": False,
        "payment_observed": False,
    }
    encoded = _canonical(review)
    if len(encoded) > MAX_RECEIPT_BYTES + MAX_REPORT_BYTES:
        raise ScannerReportHandoffHeld("Phone review packet exceeds bound")
    review["review_sha256"] = _digest(review)
    return review
