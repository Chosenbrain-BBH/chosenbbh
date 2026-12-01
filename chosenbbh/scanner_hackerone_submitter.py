"""One-report HackerOne submitter for independently verified scanner reports.

This module consumes only an exact owner-approved review. It uses the fixed
HackerOne create-report transport once, reserves network access immediately
before the POST, and persists either its validated acknowledgement or a
terminal no-retry outcome. It does not discover jobs, verify bugs, or infer
awards and payments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import re

from sqlalchemy import select, update, func

from .accounts import AccessDenied, audit
from .database import (
    audit_events, discovery_credential_owners, discovery_rate_limits,
)
from .discovery_access import _now_ms
from .hackerone_discovery import _handle
from .hackerone_submission import CreateReportRequest
from .hackerone_submission_transport import HackerOneWriter
from .hackerone_transport import credential_metadata, DiscoveryTransportFailed
from .migrations import require_current
from .report_delivery import ReportDelivery
from .persistence import conflict_insert
from .scanner_submission_approval_store import (
    OfflineScannerSubmissionApprovalStore, ScannerSubmissionApprovalHeld,
)


_SHA = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class ScannerSubmissionCredential:
    """Protected owner binding supplied by worker configuration."""

    owner_id: str
    credential_path: Path = field(repr=False)
    credential_sha256: str
    credential_identifier_sha256: str
    expected_reporter: str
    daily_submission_limit: int = 1


class ScannerSubmissionWorker:
    """One bounded polling tick over current owner-approved HackerOne reports."""

    def __init__(self, engine,
            approval_store: OfflineScannerSubmissionApprovalStore,
            credentials: dict[str, ScannerSubmissionCredential]):
        if (type(approval_store) is not OfflineScannerSubmissionApprovalStore
                or type(credentials) is not dict or not 1 <= len(credentials) <= 16
                or any(type(owner) is not str
                    or type(binding) is not ScannerSubmissionCredential
                    or binding.owner_id != owner
                    for owner, binding in credentials.items())):
            raise ScannerSubmissionApprovalHeld(
                "Exact current approval store and bounded owner credential map required")
        self.engine = engine
        self.approval_store = approval_store
        self.credentials = dict(credentials)

    def run_once(self) -> dict:
        """Submit at most one current approved report; never scan for jobs here."""
        rows = self.approval_store.pending(owner_ids=frozenset(self.credentials))
        if not rows:
            return {"state": "idle", "delivery_attempted": False,
                "external_request_performed": False,
                "platform_report_id": None, "award_observed": False,
                "payment_observed": False}
        row = rows[0]
        return submit_approved_hackerone_report(self.engine,
            self.approval_store, row["approval_id"],
            self.credentials[row["owner_id"]])


def _validate_credential(engine, binding: ScannerSubmissionCredential) -> dict:
    if type(binding) is not ScannerSubmissionCredential:
        raise AccessDenied("Exact protected scanner credential binding required")
    try:
        if (type(binding.owner_id) is not str
                or not isinstance(binding.credential_path, Path)
                or not binding.credential_path.is_absolute()
                or _SHA.fullmatch(binding.credential_sha256) is None
                or _SHA.fullmatch(binding.credential_identifier_sha256) is None
                or type(binding.daily_submission_limit) is not int
                or not 1 <= binding.daily_submission_limit <= 10
                or _handle(binding.expected_reporter) != binding.expected_reporter.lower()
                or hashlib.sha256(binding.expected_reporter.encode("ascii")).hexdigest()
                   != binding.credential_identifier_sha256):
            raise ValueError
        actual = credential_metadata(binding.credential_path)
        if (actual["credential_sha256"] != binding.credential_sha256
                or actual["credential_identifier_sha256"]
                   != binding.credential_identifier_sha256):
            raise ValueError
        with engine.connect() as conn:
            owner = conn.execute(select(discovery_credential_owners.c.owner_id).where(
                discovery_credential_owners.c.identifier_sha256
                == binding.credential_identifier_sha256)).scalar_one_or_none()
        if owner != binding.owner_id:
            raise ValueError
        return actual
    except (KeyError, TypeError, ValueError, UnicodeError, DiscoveryTransportFailed):
        raise AccessDenied("Protected HackerOne credential binding unavailable") from None


def _checkpoint(engine, approval_store, approval_id, binding, delivery):
    actor = {"id": binding.owner_id, "role": "owner"}
    require_current(engine)
    actual = _validate_credential(engine, binding)
    with engine.begin() as conn:
        delivery._owner(conn, actor, lock=True)
    approved = approval_store.load(approval_id, owner_id=binding.owner_id)
    if (actual["credential_sha256"] != binding.credential_sha256
            or approved["owner_id"] != binding.owner_id):
        raise AccessDenied("Current report or owner credential changed")
    return approved


def submit_approved_hackerone_report(engine,
        approval_store: OfflineScannerSubmissionApprovalStore,
        approval_id: str, credential: ScannerSubmissionCredential) -> dict:
    """Consume and send one owner-approved HackerOne report exactly once.

    A local approval, current program route/grant, owner credential binding,
    operation pause controls, and emergency stop are rechecked before and at
    the transport boundary. A reserved or uncertain request is never retried.
    """
    require_current(engine)
    if type(approval_store) is not OfflineScannerSubmissionApprovalStore:
        raise ScannerSubmissionApprovalHeld("Current approval store required")
    current_approval = approval_store.load(approval_id,
        owner_id=credential.owner_id if type(credential) is ScannerSubmissionCredential else "")
    if current_approval["owner_id"] != credential.owner_id:
        raise AccessDenied("Approval belongs to another owner")
    _validate_credential(engine, credential)
    delivery = ReportDelivery(engine)
    actor = {"id": credential.owner_id, "role": "owner"}
    with engine.begin() as conn:
        delivery._owner(conn, actor, lock=True)

    claim = approval_store.claim(approval_id, owner_id=credential.owner_id)
    phase = "before_network"

    def checkpoint():
        _checkpoint(engine, approval_store, approval_id, credential, delivery)

    def reserve(request):
        nonlocal phase
        checkpoint()
        if type(request) is not CreateReportRequest or request.sha256 != claim.request_sha256:
            raise AccessDenied("Submission request changed after owner approval")
        while True:
            reserved = False
            with engine.begin() as conn:
                delivery._owner(conn, actor, lock=True)
                now_ms = _now_ms(conn)
                day_start = now_ms // 86_400_000 * 86_400_000
                day_start_s = day_start // 1000
                submitted_today = conn.execute(select(func.count()).select_from(
                    audit_events).where(audit_events.c.actor_id == credential.owner_id,
                    audit_events.c.event == "scanner_submission_network_reserved",
                    audit_events.c.created_at >= day_start_s)).scalar_one()
                if submitted_today >= credential.daily_submission_limit:
                    raise AccessDenied("Daily scanner submission limit reached")
                conn.execute(conflict_insert(conn, discovery_rate_limits).values(
                    platform="hackerone", next_request_at_ms=0)
                    .on_conflict_do_nothing(index_elements=[
                        discovery_rate_limits.c.platform]))
                rate_slot = conn.execute(update(discovery_rate_limits).where(
                    discovery_rate_limits.c.platform == "hackerone",
                    discovery_rate_limits.c.next_request_at_ms <= now_ms)
                    .values(next_request_at_ms=now_ms + 1250)).rowcount
                if rate_slot == 1:
                    audit(conn, credential.owner_id,
                        "scanner_submission_network_reserved", claim.attempt_id)
                    reserved = True
            if reserved:
                break
            checkpoint()
            import time
            time.sleep(.05)
        approval_store.reserve_network(claim)
        phase = "after_network_reservation"

    try:
        writer = HackerOneWriter(
            credential_path=credential.credential_path,
            credential_sha256=credential.credential_sha256,
            expected_reporter=credential.expected_reporter,
            checkpoint=checkpoint, before_request=reserve,
            timeout=5, request_timeout=15)
        acknowledgement = writer.post(claim.request)
        phase = "acknowledgement_validation"
        saved = approval_store.record_acknowledgement(claim, acknowledgement)
        return {**saved, "delivery_attempted": True,
            "external_request_performed": True}
    except Exception as exc:
        if phase == "after_network_reservation" or phase == "acknowledgement_validation":
            code = ("transport_failed" if isinstance(exc, DiscoveryTransportFailed)
                    else "owner_control_stopped" if isinstance(exc, AccessDenied)
                    else "acknowledgement_rejected" if phase == "acknowledgement_validation"
                    else "delivery_internal_error")
        else:
            code = "owner_control_stopped" if isinstance(exc, AccessDenied) \
                else "delivery_internal_error"
        # The claim is already consumed. If network was reserved, preserve an
        # uncertain state so a restart cannot send the report a second time.
        try:
            return approval_store.record_failure(claim, code=code)
        except ScannerSubmissionApprovalHeld:
            raise exc

