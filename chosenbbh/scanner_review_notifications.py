"""Durable generic iPhone alerts for current owner-reviewed scanner reports.

This service only alerts an opted-in owner.  It does not scan, verify, approve,
or submit a report.  The report review is reloaded from its independent sources
before a notification is queued and again immediately before APNs delivery.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
import secrets
import uuid

from cryptography.fernet import InvalidToken
from sqlalchemy import func, insert, or_, select, update

from .accounts import AccessDenied
from .database import (
    push_attempts, push_devices, scanner_review_push_attempts,
    scanner_review_push_jobs, scanner_review_push_state, system_controls, users,
)
from .discovery_access import _now_ms
from .notifications import ALERT_LIFETIME, LEASE_SECONDS, _active, _release
from .persistence import conflict_insert
from .scanner_report_review import ScannerReportReviewHeld, ScannerReportReviewService


_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,35}\Z")


class ScannerReviewNotifications:
    """A separate queue sharing the existing opt-in devices and daily limits."""

    def __init__(self, notifications, review_service: ScannerReportReviewService,
                 owner_id: str):
        from .notifications import Notifications
        if (type(notifications) is not Notifications
                or type(review_service) is not ScannerReportReviewService
                or type(owner_id) is not str
                or _ID.fullmatch(owner_id) is None
                or review_service.projector is None):
            raise ValueError("Trusted scanner review alert dependencies required")
        self.notifications = notifications
        self.service = review_service
        self.owner_id = owner_id
        self.engine = notifications.engine
        self.environment = notifications.environment

    def _current_review(self, route_id: str) -> dict:
        if type(route_id) is not str or _SHA.fullmatch(route_id) is None:
            raise AccessDenied("Current scanner review unavailable")
        try:
            review = self.service.preview(
                {"id": self.owner_id, "role": "owner"}, route_id)
            now = int(datetime.now(timezone.utc).timestamp())
            if (type(review) is not dict or review.get("owner_id") != self.owner_id
                    or review.get("route_id") != route_id
                    or review.get("profile") != "scanner_verified_report_platform_review_v2"
                    or review.get("status") != "pending_owner_review"
                    or review.get("submission_authorized") is not False
                    or review.get("delivery_attempted") is not False
                    or review.get("external_requests_performed") is not False
                    or type(review.get("review_sha256")) is not str
                    or _SHA.fullmatch(review["review_sha256"]) is None
                    or type(review.get("expires_at")) is not int
                    or review["expires_at"] <= now):
                raise AccessDenied("Current scanner review unavailable")
            return review
        except ScannerReportReviewHeld:
            raise AccessDenied("Current scanner review unavailable") from None

    def enqueue(self, *, limit: int = 50) -> int:
        if type(limit) is not int or not 1 <= limit <= 50:
            raise ValueError("Bounded review alert batch required")
        self.expire()
        with self.engine.begin() as conn:
            _active(conn, {"id": self.owner_id, "role": "owner"})
            conn.execute(conflict_insert(conn, scanner_review_push_state).values(
                environment=self.environment, owner_id=self.owner_id,
                next_offset=0).on_conflict_do_nothing(index_elements=[
                    scanner_review_push_state.c.environment,
                    scanner_review_push_state.c.owner_id]))
            conn.execute(update(scanner_review_push_state).where(
                scanner_review_push_state.c.environment == self.environment,
                scanner_review_push_state.c.owner_id == self.owner_id).values(
                    next_offset=scanner_review_push_state.c.next_offset))
            offset = conn.execute(select(scanner_review_push_state.c.next_offset).where(
                scanner_review_push_state.c.environment == self.environment,
                scanner_review_push_state.c.owner_id == self.owner_id)).scalar_one()
        if not 0 <= offset <= 512:
            raise AccessDenied("Review alert cursor unavailable")
        try:
            page = self.service.list_pending(
                {"id": self.owner_id, "role": "owner"}, limit=limit, offset=offset)
        except ScannerReportReviewHeld:
            return 0
        rows = page.get("items") if type(page) is dict else None
        if (type(page) is not dict or page.get("profile") != "scanner_report_review_queue_v1"
                or page.get("external_requests_performed") is not False
                or type(rows) is not list or len(rows) > limit
                or type(page.get("has_more")) is not bool):
            raise AccessDenied("Current scanner review queue unavailable")
        next_offset = offset + limit if page["has_more"] and offset + limit <= 512 else 0
        with self.engine.begin() as conn:
            conn.execute(update(scanner_review_push_state).where(
                scanner_review_push_state.c.environment == self.environment,
                scanner_review_push_state.c.owner_id == self.owner_id,
                scanner_review_push_state.c.next_offset == offset).values(
                    next_offset=next_offset))
        added = 0
        for candidate in rows:
            route_id = candidate.get("route_id") if type(candidate) is dict else None
            try:
                review = self._current_review(route_id)
            except AccessDenied:
                continue
            if review != candidate:
                continue
            with self.engine.begin() as conn:
                actor = {"id": self.owner_id, "role": "owner"}
                try:
                    _active(conn, actor, lock=True)
                except AccessDenied:
                    continue
                now = _now_ms(conn) // 1000
                for device in conn.execute(select(push_devices).where(
                        push_devices.c.owner_id == self.owner_id,
                        push_devices.c.active.is_(True),
                        push_devices.c.environment == self.environment,
                        push_devices.c.expires_at > now)).mappings():
                    expires = min(review["expires_at"], device["expires_at"],
                                  now + ALERT_LIFETIME)
                    if expires <= now:
                        continue
                    inserted = conn.execute(conflict_insert(conn,
                        scanner_review_push_jobs).values(
                            id=str(uuid.uuid4()), device_id=device["id"],
                            route_id=route_id,
                            review_sha256=review["review_sha256"],
                            state="queued", attempts=0, available_at=now,
                            expires_at=expires, created_at=now)
                        .on_conflict_do_nothing(index_elements=[
                            scanner_review_push_jobs.c.device_id,
                            scanner_review_push_jobs.c.route_id,
                            scanner_review_push_jobs.c.review_sha256])
                        .returning(scanner_review_push_jobs.c.id))
                    added += int(inserted.scalar_one_or_none() is not None)
        return added

    def expire(self) -> None:
        with self.engine.begin() as conn:
            now = _now_ms(conn) // 1000
            conn.execute(update(scanner_review_push_jobs).where(
                scanner_review_push_jobs.c.expires_at <= now,
                scanner_review_push_jobs.c.state.in_(("queued", "retry", "leased")))
                .values(state="held", lease_token=None, lease_until=None))
            conn.execute(update(scanner_review_push_attempts).where(
                scanner_review_push_attempts.c.outcome == "reserved",
                scanner_review_push_attempts.c.job_id.in_(select(
                    scanner_review_push_jobs.c.id).where(
                    scanner_review_push_jobs.c.state == "held")))
                .values(outcome="unknown"))

    def claim(self) -> dict | None:
        jobs, attempts, devices = (scanner_review_push_jobs,
            scanner_review_push_attempts, push_devices)
        with self.engine.begin() as conn:
            if conn.execute(update(system_controls).where(
                    system_controls.c.id == "global",
                    system_controls.c.emergency_stopped.is_(False))
                    .values(emergency_stopped=False)).rowcount != 1:
                return None
            now = _now_ms(conn) // 1000
            conn.execute(update(jobs).where(jobs.c.state == "leased",
                jobs.c.lease_until <= now, jobs.c.attempts >= 3)
                .values(state="held", lease_token=None, lease_until=None))
            conn.execute(update(attempts).where(attempts.c.outcome == "reserved",
                attempts.c.job_id.in_(select(jobs.c.id).where(jobs.c.state == "held")))
                .values(outcome="unknown"))
            candidates = list(conn.execute(select(jobs).join(devices,
                devices.c.id == jobs.c.device_id).where(
                or_(jobs.c.state.in_(("queued", "retry")),
                    (jobs.c.state == "leased") & (jobs.c.lease_until <= now)),
                jobs.c.available_at <= now, jobs.c.expires_at > now,
                jobs.c.attempts < 3, devices.c.owner_id == self.owner_id,
                devices.c.active.is_(True),
                devices.c.environment == self.environment,
                devices.c.expires_at > now, devices.c.next_send_at <= now)
                .order_by(jobs.c.available_at, jobs.c.id).limit(100)).mappings())
            for row in candidates:
                device = conn.execute(select(devices).where(
                    devices.c.id == row["device_id"])).mappings().one()
                try:
                    _active(conn, {"id": self.owner_id, "role": "owner"}, lock=True)
                except AccessDenied:
                    continue
                conn.execute(update(devices).where(devices.c.id == device["id"])
                    .values(next_send_at=devices.c.next_send_at))
                used = (conn.execute(select(func.count()).select_from(push_attempts)
                    .where(push_attempts.c.device_id == device["id"],
                        push_attempts.c.reserved_at > now - 86400)).scalar_one()
                    + conn.execute(select(func.count()).select_from(attempts)
                    .where(attempts.c.device_id == device["id"],
                        attempts.c.reserved_at > now - 86400)).scalar_one())
                if used >= 12:
                    continue
                token = secrets.token_hex(32)
                conn.execute(update(attempts).where(attempts.c.job_id == row["id"],
                    attempts.c.outcome == "reserved").values(outcome="unknown"))
                conn.execute(update(jobs).where(jobs.c.id == row["id"]).values(
                    state="leased", attempts=row["attempts"] + 1,
                    lease_token=token, lease_until=now + LEASE_SECONDS))
                conn.execute(insert(attempts).values(id=str(uuid.uuid4()),
                    job_id=row["id"], device_id=device["id"],
                    number=row["attempts"] + 1, reserved_at=now,
                    outcome="reserved"))
                conn.execute(update(devices).where(devices.c.id == device["id"])
                    .values(next_send_at=now + 300))
                return dict(row, state="leased", attempts=row["attempts"] + 1,
                            lease_token=token)
        return None

    def deliver(self, claim: dict, transport) -> bool:
        if getattr(transport, "environment", None) != self.environment:
            raise ValueError("Push transport environment differs")
        jobs, attempts, devices = (scanner_review_push_jobs,
            scanner_review_push_attempts, push_devices)
        outcome = "held"
        with self.engine.begin() as conn:
            try:
                if conn.execute(update(system_controls).where(
                        system_controls.c.id == "global",
                        system_controls.c.emergency_stopped.is_(False))
                        .values(emergency_stopped=False)).rowcount != 1:
                    raise AccessDenied("Notifications stopped")
                device = conn.execute(select(devices).where(
                    devices.c.id == claim["device_id"],
                    devices.c.owner_id == self.owner_id)).mappings().one_or_none()
                if device is None:
                    raise AccessDenied("Owned push device unavailable")
                _active(conn, {"id": self.owner_id, "role": "owner"}, lock=True)
                conn.execute(update(devices).where(devices.c.id == device["id"])
                    .values(active=devices.c.active))
                device = conn.execute(select(devices).where(
                    devices.c.id == device["id"])).mappings().one()
                conn.execute(update(jobs).where(jobs.c.id == claim["id"])
                    .values(state=jobs.c.state))
                job = conn.execute(select(jobs).where(
                    jobs.c.id == claim["id"],
                    jobs.c.device_id == device["id"])).mappings().one_or_none()
                now = _now_ms(conn) // 1000
                if (job is None or job["state"] != "leased"
                        or job["lease_token"] != claim["lease_token"]
                        or job["lease_until"] <= now):
                    return False
                if (not device["active"] or device["expires_at"] <= now
                        or device["environment"] != self.environment
                        or job["expires_at"] <= now):
                    raise AccessDenied("Notification consent expired")
                review = self._current_review(job["route_id"])
                if (review["review_sha256"] != job["review_sha256"]
                        or review["expires_at"] <= now):
                    raise AccessDenied("Scanner report review changed")
                try:
                    secret = json.loads(self.notifications.cipher.decrypt(
                        device["token_ciphertext"].encode()))
                except (InvalidToken, ValueError, AttributeError):
                    raise AccessDenied("Notification token unavailable") from None
                if (type(secret) is not dict
                        or secret.get("device_id") != device["id"]
                        or secret.get("owner_id") != self.owner_id
                        or secret.get("environment") != self.environment
                        or type(secret.get("token")) is not str
                        or hashlib.sha256(secret["token"].encode()).hexdigest()
                           != device["token_sha256"]):
                    raise AccessDenied("Notification token binding differs")
                try:
                    outcome = transport.send(device_token=secret["token"],
                        notification_id=job["id"], kind="scanner_report_review")
                except Exception:
                    outcome = "unknown"
                if outcome not in ("accepted", "invalid_device", "retry",
                                   "rejected", "unknown"):
                    outcome = "unknown"
            except AccessDenied:
                outcome = "held"
            changed = conn.execute(update(jobs).where(jobs.c.id == claim["id"],
                jobs.c.state == "leased", jobs.c.lease_token == claim["lease_token"])
                .values(state=("retry" if outcome in ("unknown", "retry")
                               and claim["attempts"] < 3 else
                               "held" if outcome == "held" else
                               "accepted" if outcome == "accepted" else "failed"),
                        available_at=_now_ms(conn) // 1000 + 300,
                        lease_token=None, lease_until=None)).rowcount
            if changed:
                conn.execute(update(attempts).where(attempts.c.job_id == claim["id"],
                    attempts.c.number == claim["attempts"]).values(outcome=outcome))
                if outcome == "invalid_device":
                    _release(conn, claim["device_id"])
        return bool(changed)
