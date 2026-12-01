"""Authenticated, read-only owner review of a verified scanner report.

The service joins an independently reloaded private draft to a current saved
source-platform route. It cannot approve, deliver, submit, or observe payment.
"""

from __future__ import annotations

from datetime import datetime, timezone
from collections.abc import Callable

from .scanner_platform_route_store import (
    OfflinePlatformRouteStore, PlatformRouteStoreHeld,
)
from .scanner_report_handoff import (
    ScannerReportHandoffHeld, bind_verified_scanner_report_review,
)
from .scanner_report_projection import (
    ScannerReportProjector,
)
from .scanner_submission_queue import _identifier


class ScannerReportReviewHeld(ValueError):
    """Current owner-bound draft or same-platform route is unavailable."""


class ScannerReportReviewService:
    """Expose a current verified report packet to its authenticated owner.

    ``read_authenticated_draft`` must independently reload the private
    projector record, verified collector/evidence, and current policy receipt
    for the supplied queue and owner. Returning caller-supplied JSON or checking
    only its self-hash is not sufficient.
    """

    def __init__(self, route_store: OfflinePlatformRouteStore, *,
                 read_authenticated_draft: Callable[[str, str, datetime], dict],
                 authenticate_completed_job: Callable[[dict, datetime], bool]):
        if (type(route_store) is not OfflinePlatformRouteStore
                or not callable(read_authenticated_draft)
                or not callable(authenticate_completed_job)):
            raise ScannerReportReviewHeld(
                "Authenticated route, completed-job, and draft readers are required")
        self.route_store = route_store
        self._read_authenticated_draft = read_authenticated_draft
        self._authenticate_completed_job = authenticate_completed_job
        # Keep the projector identity available to deployment preflight. A
        # correct-looking review callback can still be wired to a different
        # queue than the scanner writes, which would strand verified reports.
        self._projector = None

    @property
    def projector(self) -> ScannerReportProjector | None:
        return self._projector

    @classmethod
    def from_projector(cls, route_store: OfflinePlatformRouteStore, *,
                       projector: ScannerReportProjector,
                       authenticate_current_sources: Callable[
                           [dict, datetime], bool],
                       authenticate_completed_job: Callable[
                           [dict, datetime], bool]):
        """Bind a persistent projector to the review API's trusted reader.

        The source authenticator must reload the campaign collector, signed
        verifier evidence and current program policy independently.
        The completion authenticator must rebuild the exact current job from
        trusted sources and validate its private completion receipt. This
        prevents an early web-lane draft from being approved while another
        configured lane for that job is still running or held.
        """
        if (type(projector) is not ScannerReportProjector
                or not callable(authenticate_current_sources)
                or not callable(authenticate_completed_job)):
            raise ScannerReportReviewHeld(
                "Trusted projector, current sources, and completed-job authenticator required")

        def read_draft(queue_id: str, owner_id: str,
                       current: datetime) -> dict:
            draft = projector.load_authenticated(queue_id,
                authenticate_current_sources=authenticate_current_sources,
                now=current)
            if draft.get("owner_id") != owner_id:
                raise ScannerReportReviewHeld(
                    "Scanner draft belongs to another owner")
            return draft

        service = cls(route_store, read_authenticated_draft=read_draft,
                      authenticate_completed_job=authenticate_completed_job)
        service._projector = projector
        return service

    def preview(self, actor: dict, route_id: str, *,
                now: datetime | None = None) -> dict:
        current = datetime.now(timezone.utc) if now is None else now
        if (type(current) is not datetime or current.tzinfo is None
                or current.utcoffset() is None
                or current.utcoffset().total_seconds() != 0
                or type(actor) is not dict or actor.get("role") != "owner"):
            raise ScannerReportReviewHeld("Authenticated owner and UTC time required")
        try:
            _identifier(actor.get("id"))
            route = self.route_store.load(route_id, owner_id=actor["id"],
                                          now=current)
            if route.get("owner_id") != actor["id"]:
                raise ScannerReportReviewHeld("Owned current platform route required")
            if self._authenticate_completed_job(route, current) is not True:
                raise ScannerReportReviewHeld(
                    "The complete current scanner job is not authenticated")

            def read_draft(at: datetime) -> dict:
                value = self._read_authenticated_draft(
                    route["queue_id"], actor["id"], at)
                if type(value) is not dict:
                    raise ScannerReportReviewHeld(
                        "Authenticated private scanner draft required")
                return value

            draft = read_draft(current)

            def fresh_time() -> datetime:
                value = current if now is not None else datetime.now(timezone.utc)
                if (type(value) is not datetime or value.tzinfo is None
                        or value.utcoffset() is None
                        or value.utcoffset().total_seconds() != 0):
                    raise ScannerReportReviewHeld("Current UTC time required")
                return value

            def authenticate_draft(candidate: dict) -> bool:
                try:
                    latest = fresh_time()
                    return (type(candidate) is dict
                            and type(candidate.get("expires_at")) is int
                            and int(latest.timestamp()) < candidate["expires_at"]
                            and read_draft(latest) == candidate)
                except Exception:
                    return False

            def authenticate_route(candidate: dict) -> bool:
                try:
                    latest = fresh_time()
                    return (self.route_store.load(
                        route_id, owner_id=actor["id"], now=latest) == candidate
                        and self._authenticate_completed_job(candidate, latest) is True)
                except Exception:
                    return False

            review = bind_verified_scanner_report_review(
                draft, route,
                authenticate_draft=authenticate_draft,
                authenticate_route=authenticate_route,
                now=current)
            if int(fresh_time().timestamp()) >= review["expires_at"]:
                raise ScannerReportReviewHeld("Scanner report review expired")
            return review
        except ScannerReportReviewHeld:
            raise
        except (PlatformRouteStoreHeld, ScannerReportHandoffHeld,
                KeyError, TypeError, ValueError, OSError) as exc:
            raise ScannerReportReviewHeld(
                "Current verified report review is unavailable") from exc
        except Exception as exc:
            # Trusted readers may fail because a backing source is offline or
            # malformed; surface a uniform hold instead of a server error.
            raise ScannerReportReviewHeld(
                "Current verified report review is unavailable") from exc

    def list_pending(self, actor: dict, *, limit: int = 50, offset: int = 0,
                     now: datetime | None = None) -> dict:
        """Return current verified report reviews for the authenticated owner.

        Route-index entries are only candidates. The route store reauthenticates
        each against independent sources, and ``preview`` reloads the signed
        report evidence and current program policy before exposing its text.
        """
        current = datetime.now(timezone.utc) if now is None else now
        if (type(current) is not datetime or current.tzinfo is None
                or current.utcoffset() is None
                or current.utcoffset().total_seconds() != 0
                or type(actor) is not dict or actor.get("role") != "owner"):
            raise ScannerReportReviewHeld("Authenticated owner and UTC time required")
        try:
            _identifier(actor.get("id"))
            routes, has_more = self.route_store.list_current(
                owner_id=actor["id"], limit=limit, offset=offset, now=current)
            reviews = []
            for route in routes:
                try:
                    review = self.preview(actor, route["route_id"], now=current)
                except ScannerReportReviewHeld:
                    continue
                if (review.get("status") == "pending_owner_review"
                        and review.get("submission_authorized") is False
                        and review.get("delivery_attempted") is False):
                    reviews.append(review)
            return {"profile": "scanner_report_review_queue_v1",
                "items": reviews, "has_more": has_more,
                "listed": len(reviews), "limit": limit,
                "next_offset": offset + limit if has_more else None,
                "external_requests_performed": False}
        except ScannerReportReviewHeld:
            raise
        except (PlatformRouteStoreHeld, KeyError, TypeError, ValueError, OSError) as exc:
            raise ScannerReportReviewHeld(
                "Current owner scanner review queue is unavailable") from exc
        except Exception as exc:
            raise ScannerReportReviewHeld(
                "Current owner scanner review queue is unavailable") from exc
