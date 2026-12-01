"""Rebuild the current HackerOne policy receipt used by report projection.

This adapter joins existing retained sources only.  A report-accepting
program status is not a scanner grant, a verified finding, or approval to
deliver a report; the independent scanner grant and one-use owner submission
approval remain separate gates.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json

from .scanner_campaign_plan import ReviewedAuthorization, ReviewedScope, _scope_binding
from .scanner_hackerone_job_seeker import (
    HackerOneScannerJob, find_hackerone_scanner_job,
)
from .scanner_report_projection import CurrentProgramReview
from .scanner_policy_focus import PolicyFocusProjection
from .scanner_platform_route_store import OriginSource
from .scanner_platform_handoff import PlatformJobOrigin


class CurrentHackerOneReviewHeld(ValueError):
    """The current program, scanner grant, scope, or policy receipt changed."""


def _utc(value: datetime | None) -> datetime:
    current = datetime.now(timezone.utc) if value is None else value
    if (type(current) is not datetime or current.tzinfo is None
            or current.utcoffset() is None
            or current.utcoffset().total_seconds() != 0):
        raise CurrentHackerOneReviewHeld("Current UTC policy clock required")
    return current


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise CurrentHackerOneReviewHeld("Canonical current policy receipt required") from exc


class CurrentHackerOneProgramReviewReader:
    """Read and reauthenticate a report-projection policy receipt from DB state."""

    def __init__(self, engine, actor: dict, *, method_review_store,
                 grant_authority, origin_root, origin_key: bytes):
        from pathlib import Path
        from .scanner_grant_authority import PrivateScannerGrantAuthority
        from .scanner_hackerone_method_review_store import (
            PrivateHackerOneMethodReviewStore,
        )

        if (engine is None or type(actor) is not dict
                or actor.get("role") != "owner"
                or type(actor.get("id")) is not str
                or type(method_review_store) is not PrivateHackerOneMethodReviewStore
                or method_review_store.engine is not engine
                or type(grant_authority) is not PrivateScannerGrantAuthority
                or grant_authority.engine is not engine
                or grant_authority.method_review_store is not method_review_store
                or not isinstance(origin_root, Path) or not origin_root.is_absolute()
                or type(origin_key) is not bytes or len(origin_key) != 32):
            raise CurrentHackerOneReviewHeld("Current protected job sources required")
        self.engine = engine
        self.actor = dict(actor)
        self.method_review_store = method_review_store
        self.grant_authority = grant_authority
        self.origin_root = origin_root
        self.origin_key = origin_key

    def _current_job(self, program_id: str, target_url: str,
                     current: datetime) -> HackerOneScannerJob:
        job = find_hackerone_scanner_job(
            self.engine, self.actor, program_id, target_url,
            method_review_store=self.method_review_store,
            grant_authority=self.grant_authority,
            origin_root=self.origin_root, origin_key=self.origin_key,
            now=current)
        if type(job) is not HackerOneScannerJob:
            raise CurrentHackerOneReviewHeld("Current authorized scanner job unavailable")
        return job

    @staticmethod
    def _project(job: HackerOneScannerJob) -> CurrentProgramReview:
        intake = job.intake
        authorization = intake.authorization
        matches = [scope for scope in authorization.scopes
                   if type(scope) is ReviewedScope
                   and scope.kind == "web" and scope.target == intake.target_url
                   and _scope_binding(scope) == intake.scope_binding_sha256]
        if (type(job) is not HackerOneScannerJob
                or type(authorization) is not ReviewedAuthorization
                or type(job.policy_focus) is not PolicyFocusProjection
                or type(job.origin) is not OriginSource
                or type(job.origin.origin) is not PlatformJobOrigin
                or len(matches) != 1
                or authorization.owner_id != intake.owner_id
                or authorization.policy_sha256 != intake.policy_sha256
                or job.policy_focus.owner_id != intake.owner_id
                or job.policy_focus.program_id != intake.program_id
                or job.policy_focus.review_id != intake.review_id
                or job.policy_focus.target_url != intake.target_url
                or job.policy_focus.policy_sha256 != intake.policy_sha256
                or job.policy_focus.source_bundle_sha256 is None
                or job.origin.origin.owner_id != intake.owner_id
                or job.origin.origin.program_id != intake.program_id
                or job.origin.origin.authorization_id != authorization.authorization_id
                or job.origin.origin.policy_sha256 != intake.policy_sha256):
            raise CurrentHackerOneReviewHeld("Current program and exact reviewed scope differ")
        scope = matches[0]
        receipt_source = {
            "profile": "chosenbbh_current_hackerone_program_review_v1",
            "owner_id": intake.owner_id,
            "program_id": intake.program_id,
            "review_id": intake.review_id,
            "authorization_id": authorization.authorization_id,
            "authorization_policy_sha256": authorization.policy_sha256,
            "scope_binding_sha256": intake.scope_binding_sha256,
            "scope": {
                "kind": scope.kind, "target": scope.target,
                "allowed_tools": list(scope.allowed_tools),
                "allowed_operations": list(scope.allowed_operations),
                "max_requests": scope.max_requests,
                "expected_artifact_sha256": scope.expected_artifact_sha256,
            },
            "inventory_context_sha256": intake.inventory_context_sha256,
            "scope_rules_sha256": intake.scope_rules_sha256,
            "policy_focus_source_bundle_sha256":
                job.policy_focus.source_bundle_sha256,
            "platform_origin_sha256": job.origin.origin.origin_sha256,
            # find_hackerone_scanner_job accepts only a current open bounty
            # program with current scope, exclusions, and method review.
            "submission_state": "open",
        }
        review_digest = hashlib.sha256(_canonical(receipt_source)).hexdigest()
        return CurrentProgramReview(
            program_id=intake.program_id,
            review_receipt_sha256=review_digest,
            authorization=authorization,
            scope=scope,
            report_submission_allowed=True,
        )

    def load(self, job: HackerOneScannerJob,
             now: datetime | None = None) -> CurrentProgramReview:
        """Return a current policy projection only for the unchanged job."""
        current = _utc(now)
        if type(job) is not HackerOneScannerJob:
            raise CurrentHackerOneReviewHeld("Exact current scanner job required")
        rebuilt = self._current_job(job.intake.program_id,
                                    job.intake.target_url, current)
        if rebuilt != job:
            raise CurrentHackerOneReviewHeld("Scanner job changed during policy read")
        return self._project(rebuilt)

    def authenticate(self, review: CurrentProgramReview, *,
                     now: datetime | None = None) -> bool:
        """Rebuild the same receipt from current DB, grant, focus, and origin."""
        current = _utc(now)
        if (type(review) is not CurrentProgramReview
                or type(review.program_id) is not str
                or not review.program_id
                or type(review.authorization) is not ReviewedAuthorization
                or review.authorization.owner_id != self.actor["id"]
                or type(review.scope) is not ReviewedScope
                or review.report_submission_allowed is not True):
            return False
        try:
            rebuilt = self._current_job(review.program_id, review.scope.target,
                                        current)
            return self._project(rebuilt) == review
        except Exception:
            return False
