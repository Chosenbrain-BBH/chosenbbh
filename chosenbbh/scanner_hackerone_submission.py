"""Build a HackerOne request draft from an authenticated scanner review.

This is a serialization boundary only. It never grants submission authority,
reads credentials, contacts HackerOne, or marks a report as submitted. A caller
must reload the pending review from ``ScannerReportReviewService`` and obtain
the existing explicit owner delivery approval before using ``HackerOneWriter``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re

from .hackerone_discovery import _handle
from .hackerone_reports import report_id
from .hackerone_submission import CreateReportRequest
from .scanner_report_handoff import PROFILE as REVIEW_PROFILE


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_SCOPE_ID = re.compile(r"[1-9][0-9]{0,29}\Z")
_REVIEW_KEYS = frozenset({
    "profile", "status", "owner_id", "program_id", "authorization_id",
    "job_id", "platform", "platform_program_id", "platform_program_handle",
    "platform_scope_id", "scope_kind", "scope_target", "candidate_id",
    "queue_id", "draft_sha256", "route_id", "route_receipt_sha256",
    "policy_sha256", "scope_binding_sha256",
    "policy_review_receipt_sha256", "verification_receipt_sha256",
    "verification_attestation_sha256", "positive_evidence_sha256",
    "negative_control_sha256", "impact_evidence_sha256",
    "report_content_sha256", "report_text", "prepared_at", "expires_at",
    "human_review_confirmed", "submission_authorized", "delivery_attempted",
    "external_requests_performed", "platform_report_id", "award_observed",
    "payment_observed", "review_sha256",
})


class ScannerHackerOneSubmissionHeld(ValueError):
    """The scanner review cannot safely form a HackerOne request draft."""


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()


def build_scanner_hackerone_request_draft(
    review: object, *, title: str, impact: str, severity_rating: str,
    weakness_id: int | None = None, now: datetime | None = None,
) -> CreateReportRequest:
    """Map one current verified review to HackerOne's exact request schema.

    ``title``, ``impact``, ``severity_rating`` and ``weakness_id`` are explicit
    reviewed values supplied by the owner-facing report editor. This function
    only creates a request object for preview; it does not confirm that review,
    authorize it, reserve a POST, or submit it. The source review must still be
    reloaded and authenticated by the caller immediately before delivery.
    """
    current = datetime.now(timezone.utc) if now is None else now
    if (type(current) is not datetime or current.tzinfo is None
            or current.utcoffset() is None or current.utcoffset().total_seconds() != 0
            or type(review) is not dict or set(review) != _REVIEW_KEYS):
        raise ScannerHackerOneSubmissionHeld("Exact current scanner review required")
    try:
        if (review["profile"] != REVIEW_PROFILE
                or review["status"] != "pending_owner_review"
                or review["human_review_confirmed"] is not False
                or review["submission_authorized"] is not False
                or review["delivery_attempted"] is not False
                or review["external_requests_performed"] is not False
                or review["platform_report_id"] is not None
                or review["award_observed"] is not False
                or review["payment_observed"] is not False
                or review["review_sha256"] != _digest({
                    key: value for key, value in review.items()
                    if key != "review_sha256"})
                or review["platform"] != "hackerone"
                or type(review["prepared_at"]) is not int
                or type(review["expires_at"]) is not int
                or not 0 < review["prepared_at"] <= int(current.timestamp())
                   < review["expires_at"]):
            raise ScannerHackerOneSubmissionHeld(
                "Current pending HackerOne review required")
        for name in (
            "draft_sha256", "route_receipt_sha256", "policy_sha256",
            "scope_binding_sha256", "policy_review_receipt_sha256",
            "verification_receipt_sha256", "verification_attestation_sha256",
            "positive_evidence_sha256", "negative_control_sha256",
            "impact_evidence_sha256", "report_content_sha256",
        ):
            if type(review[name]) is not str or _HEX.fullmatch(review[name]) is None:
                raise ScannerHackerOneSubmissionHeld("Review evidence binding is invalid")
        if (type(review["report_text"]) is not str
                or not 1 <= len(review["report_text"].encode("utf-8")) <= 60_000
                or hashlib.sha256(review["report_text"].encode("utf-8")).hexdigest()
                   != review["report_content_sha256"]):
            raise ScannerHackerOneSubmissionHeld("Exact verified report text required")
        handle = _handle(review["platform_program_handle"])
        if handle != handle.lower():
            raise ScannerHackerOneSubmissionHeld("Canonical program handle required")
        platform_program_id = report_id(review["platform_program_id"])
        scope_id = review["platform_scope_id"]
        if type(scope_id) is not str or _SCOPE_ID.fullmatch(scope_id) is None:
            raise ScannerHackerOneSubmissionHeld("Exact structured scope ID required")
        structured_scope_id = int(scope_id)
        request = CreateReportRequest(
            team_handle=handle,
            platform_program_id=platform_program_id,
            title=title,
            vulnerability_information=review["report_text"],
            impact=impact,
            structured_scope_id=structured_scope_id,
            severity_rating=severity_rating,
            weakness_id=weakness_id,
        )
        return request
    except ScannerHackerOneSubmissionHeld:
        raise
    except (KeyError, TypeError, ValueError, UnicodeError, OverflowError,
            RecursionError) as exc:
        raise ScannerHackerOneSubmissionHeld(
            "HackerOne report request draft is invalid") from exc
