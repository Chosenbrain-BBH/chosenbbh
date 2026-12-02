"""Owner-authenticated scanner report review and one-time approval endpoints."""

from __future__ import annotations

import json
from typing import Literal, Optional

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from .scanner_report_review import (
    ScannerReportReviewHeld, ScannerReportReviewService,
)
from .scanner_hackerone_submission import (
    ScannerHackerOneSubmissionHeld,
    build_scanner_hackerone_request_draft,
)
from .scanner_submission_approval_store import (
    OfflineScannerSubmissionApprovalStore,
    ScannerSubmissionApprovalHeld,
)
from .scanner_hackerone_outcomes import (
    ScannerHackerOneOutcomeHeld, ScannerHackerOneOutcomeReader,
)
from .accounts import digest


class SubmissionPreviewInput(BaseModel):
    """Owner-supplied report fields for a preview; never a submit command."""

    model_config = ConfigDict(extra="forbid")
    title: StrictStr = Field(min_length=1, max_length=500)
    impact: StrictStr = Field(min_length=1, max_length=30000)
    severity_rating: Literal["none", "low", "medium", "high", "critical"]
    weakness_id: Optional[StrictInt] = Field(default=None, gt=0, le=2**63 - 1)


class SubmissionApprovalInput(SubmissionPreviewInput):
    """Explicit owner confirmation tied to one exact preview."""

    review_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    request_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")


def install_routes(app, actor, service: ScannerReportReviewService | None,
                   approval_store: OfflineScannerSubmissionApprovalStore | None = None,
                   outcome_reader: ScannerHackerOneOutcomeReader | None = None,
                   token=None):
    if service is not None and type(service) is not ScannerReportReviewService:
        raise ValueError("Trusted scanner report review service required")
    if (approval_store is not None
            and (type(approval_store) is not OfflineScannerSubmissionApprovalStore
                 or approval_store.review_service is not service)):
        raise ValueError("Approval store must use the current report review service")
    if (outcome_reader is not None
            and (type(outcome_reader) is not ScannerHackerOneOutcomeReader
                 or outcome_reader.approval_store is not approval_store)):
        raise ValueError("Outcome reader must use the current submission store")

    from .scanner_runtime_status import install_routes as install_runtime_status
    install_runtime_status(app, actor)

    @app.get("/scanner/submission-approvals/{approval_id}")
    def delivery_status(approval_id: str, user=Depends(actor)):
        """Read the saved one-use delivery outcome; never trigger a retry."""
        if service is None or approval_store is None:
            raise HTTPException(
                503, "Scanner submission tracking is not configured on this server")
        try:
            if outcome_reader is None:
                return approval_store.delivery_status(
                    approval_id, owner_id=user["id"])
            return outcome_reader.read(user, approval_id)
        except (ScannerSubmissionApprovalHeld, ScannerHackerOneOutcomeHeld):
            # Hide whether a different owner's approval identifier exists.
            raise HTTPException(
                404, "Owned scanner submission status is unavailable") from None

    @app.get("/scanner/report-reviews")
    def pending_reviews(limit: int = Query(default=50, ge=1, le=100),
                        offset: int = Query(default=0, ge=0, le=512),
                        user=Depends(actor)):
        """List current evidence-backed reports awaiting owner review."""
        if service is None:
            raise HTTPException(
                503, "Scanner report review is not configured on this server")
        try:
            return service.list_pending(user, limit=limit, offset=offset)
        except ScannerReportReviewHeld:
            raise HTTPException(
                404, "Current owned scanner report review queue is unavailable") from None

    @app.get("/scanner/report-reviews/{route_id}")
    def preview(route_id: str, user=Depends(actor)):
        if service is None:
            raise HTTPException(
                503, "Scanner report review is not configured on this server")
        try:
            review = service.preview(user, route_id)
            return {**review,
                "submission_approval_configured": approval_store is not None}
        except ScannerReportReviewHeld:
            # Do not reveal whether another owner's route or draft exists.
            raise HTTPException(
                404, "Current owned scanner report review is unavailable") from None

    @app.post("/scanner/report-reviews/{route_id}/submission-preview")
    def submission_preview(route_id: str, body: SubmissionPreviewInput,
                           user=Depends(actor)):
        """Render the exact H1 request for owner review, without authorizing POST."""
        if service is None:
            raise HTTPException(
                503, "Scanner report review is not configured on this server")
        try:
            review = service.preview(user, route_id)
            request = build_scanner_hackerone_request_draft(
                review, title=body.title, impact=body.impact,
                severity_rating=body.severity_rating,
                weakness_id=body.weakness_id)
            return {
                "profile": "hackerone_scanner_submission_preview_v1",
                "status": "preview_only",
                "route_id": route_id,
                "review_sha256": review["review_sha256"],
                "request_sha256": request.sha256,
                "request": {"method": request.method, "url": request.url,
                    "body": json.loads(request.body.decode("utf-8"))},
                "human_review_confirmed": False,
                "submission_authorized": False,
                "delivery_attempted": False,
                "external_requests_performed": False,
                "platform_report_id": None,
                "award_observed": False,
                "payment_observed": False,
            }
        except ScannerReportReviewHeld:
            raise HTTPException(
                404, "Current owned scanner report review is unavailable") from None
        except ScannerHackerOneSubmissionHeld:
            raise HTTPException(
                409, "A current HackerOne submission preview is unavailable") from None

    @app.post("/scanner/report-reviews/{route_id}/approve-submission")
    def approve_submission(route_id: str, body: SubmissionApprovalInput,
                           user=Depends(actor), access_token=Depends(token)):
        """Record an expiring one-use owner approval; do not submit here."""
        if service is None or approval_store is None:
            raise HTTPException(
                503, "Scanner submission approval is not configured on this server")
        try:
            # Rebuild the preview before recording approval so the owner cannot
            # confirm a stale or tampered request from an earlier screen.
            review = service.preview(user, route_id)
            request = build_scanner_hackerone_request_draft(
                review, title=body.title, impact=body.impact,
                severity_rating=body.severity_rating,
                weakness_id=body.weakness_id)
            if (review["review_sha256"] != body.review_sha256
                    or request.sha256 != body.request_sha256):
                raise ScannerSubmissionApprovalHeld(
                    "Owner preview changed; review it again")
            stored = approval_store.approve(user, route_id,
                review_sha256=body.review_sha256,
                request_sha256=body.request_sha256, title=body.title,
                impact=body.impact, severity_rating=body.severity_rating,
                weakness_id=body.weakness_id,
                session_digest=digest(access_token))
            return {"profile": "scanner_submission_approval_receipt_v1",
                "approval_id": stored.approval_id,
                "request_sha256": stored.request_sha256,
                "status": stored.status,
                "expires_at": stored.expires_at,
                "human_review_confirmed": True,
                "submission_authorized": True,
                "delivery_attempted": stored.delivery_attempted,
                "external_requests_performed": False,
                "platform_report_id": None,
                "award_observed": False, "payment_observed": False}
        except ScannerReportReviewHeld:
            raise HTTPException(
                404, "Current owned scanner report review is unavailable") from None
        except (ScannerHackerOneSubmissionHeld, ScannerSubmissionApprovalHeld):
            raise HTTPException(
                409, "A current owner approval could not be recorded") from None
