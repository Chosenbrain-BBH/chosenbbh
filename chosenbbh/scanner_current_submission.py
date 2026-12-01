"""Current, proof-backed report preparation and HackerOne route-source wiring.

This module only builds private pending records. It never calls a platform and
never treats a model answer, scanner lead, or saved MAC as a verifier verdict.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import re
from pathlib import Path
from typing import Callable

from .scanner_current_campaign_reader import (
    CurrentHackerOneCollectorArchiveReader, CurrentVerifiedEvidence,
)
from .scanner_platform_route_store import (
    OfflinePlatformRouteStore, OriginSource, RouteLookup,
)
from .scanner_queue_receipt_store import (
    AuthenticatedQueueReceiptReader, OfflineQueueReceiptStore, QueueLookup,
)
from .scanner_report_projection import CurrentProgramReview, EvidencePreimages
from .scanner_submission_grant_store import (
    AuthenticatedSubmissionGrantReader, OfflineSubmissionGrantStore,
    GrantLookup, ReportTextSource,
)
from .scanner_submission_queue import MAX_REPORT_BYTES, MAX_GRANT_SECONDS, SubmissionGrant, _digest
from .scanner_hackerone_job_seeker import HackerOneScannerJob


_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


class CurrentSubmissionPreparationHeld(ValueError):
    """Current job, verifier, report or policy source did not match."""


def _now(clock: Callable[[], datetime] | None) -> datetime:
    current = datetime.now(timezone.utc) if clock is None else clock()
    if (type(current) is not datetime or current.tzinfo is None
            or current.utcoffset() is None
            or current.utcoffset().total_seconds() != 0):
        raise CurrentSubmissionPreparationHeld("Current UTC timestamp required")
    return current


def _route_lookup(lookup: GrantLookup) -> RouteLookup:
    if (type(lookup) is not GrantLookup
            or any(type(getattr(lookup, name)) is not str
                   or _ID.fullmatch(getattr(lookup, name)) is None
                   for name in ("owner_id", "program_id", "job_id"))
            or any(type(getattr(lookup, name)) is not str
                   or _SHA.fullmatch(getattr(lookup, name)) is None
                   for name in ("queue_id", "handoff_id", "collector_sha256"))):
        raise CurrentSubmissionPreparationHeld("Exact persisted report identity required")
    return RouteLookup(lookup.owner_id, lookup.program_id, lookup.job_id,
        lookup.queue_id, lookup.handoff_id, lookup.collector_sha256)


@dataclass(frozen=True)
class CurrentReportTextReader:
    """Rebuild a report from the exact current signed proof and evidence."""

    campaign_reader: CurrentHackerOneCollectorArchiveReader
    render_report: Callable[[dict, dict, object, EvidencePreimages], str]
    clock: Callable[[], datetime] | None = None

    def __post_init__(self) -> None:
        if (type(self.campaign_reader) is not CurrentHackerOneCollectorArchiveReader
                or not callable(self.render_report)
                or self.clock is not None and not callable(self.clock)):
            raise CurrentSubmissionPreparationHeld(
                "Current proof reader and report renderer required")

    def read_verified(self, lookup: GrantLookup) -> tuple[CurrentVerifiedEvidence, str]:
        route = _route_lookup(lookup)
        current = _now(self.clock)
        verified = self.campaign_reader.read_verified_evidence(route)
        collector = verified.collector.record
        if (collector.get("collector_sha256") != lookup.collector_sha256
                or lookup.collector_sha256 not in
                   verified.collector.trusted_collector_hashes
                or verified.receipt.decision != "verified"
                or verified.receipt.basis != "independent_reproduction"
                or verified.receipt.receipt_sha256 not in
                   verified.verification.trusted_verification_hashes):
            raise CurrentSubmissionPreparationHeld(
                "Current independent proof is not report-eligible")
        matches = [row for row in collector.get("verified_handoffs", ())
            if type(row) is dict and row.get("handoff_id") == lookup.handoff_id]
        if (len(matches) != 1 or matches[0].get("verification_receipt_sha256")
                != verified.receipt.receipt_sha256
                or matches[0].get("candidate_id") != verified.receipt.candidate_id
                or matches[0].get("tool_report_id") != verified.receipt.tool_report_id
                or matches[0].get("positive_evidence_sha256") !=
                   verified.receipt.positive_evidence_sha256
                or matches[0].get("negative_control_sha256") !=
                   verified.receipt.negative_control_sha256
                or matches[0].get("impact_evidence_sha256") !=
                   verified.receipt.impact_evidence_sha256):
            raise CurrentSubmissionPreparationHeld(
                "Current proof does not match the exact verified handoff")
        expected_queue = _digest({"owner_id": lookup.owner_id,
            "program_id": lookup.program_id,
            "candidate_id": verified.receipt.candidate_id})
        if expected_queue != lookup.queue_id:
            raise CurrentSubmissionPreparationHeld(
                "Queue identity does not match the verified candidate")
        try:
            report = self.render_report(matches[0], collector,
                verified.receipt, verified.evidence)
        except Exception as exc:
            raise CurrentSubmissionPreparationHeld(
                "Evidence-bound report rendering failed") from exc
        if type(report) is not str:
            raise CurrentSubmissionPreparationHeld(
                "Bounded UTF-8 report text required")
        try:
            body = report.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CurrentSubmissionPreparationHeld(
                "Bounded UTF-8 report text required") from exc
        if (not 1 <= len(body) <= MAX_REPORT_BYTES
                or any(ord(char) < 32 and char not in "\n\t"
                       for char in report)):
            raise CurrentSubmissionPreparationHeld(
                "Bounded UTF-8 report text required")
        # Ensure the source did not change while the report was rendered.
        latest = self.campaign_reader.read_verified_evidence(route)
        if latest != verified or _now(self.clock) < current:
            raise CurrentSubmissionPreparationHeld(
                "Current verifier evidence changed during report rendering")
        return verified, report

    def read_sources(self, lookup: GrantLookup) -> tuple:
        """Return coherent grant inputs from one freshly checked evidence read.

        Nothing survives the call. read_verified fences rendering with fresh
        independent campaign/proof reads; the grant store then independently
        checks the exact handoff, report digest, expiry and current policy.
        """
        verified, report = self.read_verified(lookup)
        digest = hashlib.sha256(report.encode("utf-8")).hexdigest()
        return (verified.collector, verified.verification,
                ReportTextSource(report, frozenset({digest})))

    def __call__(self, lookup: GrantLookup) -> ReportTextSource:
        _verified, report = self.read_verified(lookup)
        digest = hashlib.sha256(report.encode("utf-8")).hexdigest()
        return ReportTextSource(report, frozenset({digest}))


@dataclass(frozen=True)
class CurrentProgramPolicyAuthenticator:
    """Rebuild the current job and owner-reviewed program policy on every read."""

    campaign_reader: CurrentHackerOneCollectorArchiveReader
    load_current_program_review: Callable[[HackerOneScannerJob, datetime],
                                          CurrentProgramReview]
    authenticate_current_policy: Callable[[CurrentProgramReview], bool]

    def __post_init__(self) -> None:
        if (type(self.campaign_reader) is not CurrentHackerOneCollectorArchiveReader
                or not callable(self.load_current_program_review)
                or not callable(self.authenticate_current_policy)):
            raise CurrentSubmissionPreparationHeld(
                "Current campaign and authenticated policy readers required")

    def review_for_job(self, job: HackerOneScannerJob,
                       now: datetime) -> CurrentProgramReview:
        if (type(job) is not HackerOneScannerJob
                or type(now) is not datetime or now.tzinfo is None
                or now.utcoffset() is None or now.utcoffset().total_seconds() != 0
                or job.planning_only is not True):
            raise CurrentSubmissionPreparationHeld("Exact current job required")
        try:
            current = self.load_current_program_review(job, now)
        except Exception as exc:
            raise CurrentSubmissionPreparationHeld(
                "Current program policy unavailable") from exc
        if (type(current) is not CurrentProgramReview
                or current.program_id != job.intake.program_id
                or current.authorization != job.intake.authorization
                or current.report_submission_allowed is not True
                or current.scope not in job.intake.authorization.scopes
                or not job.intake.authorization.reviewed_at <= now <
                   job.intake.authorization.expires_at
                or self.authenticate_current_policy(current) is not True):
            raise CurrentSubmissionPreparationHeld(
                "Current program policy does not authorize a report")
        return current

    def __call__(self, grant: SubmissionGrant, lookup: GrantLookup,
                 now: datetime) -> bool:
        try:
            if (type(grant) is not SubmissionGrant
                    or type(lookup) is not GrantLookup
                    or type(now) is not datetime or now.tzinfo is None
                    or now.utcoffset() is None
                    or now.utcoffset().total_seconds() != 0
                    or lookup.job_id is None or lookup.queue_id is None):
                return False
            route_lookup = _route_lookup(GrantLookup(lookup.owner_id,
                lookup.program_id, lookup.handoff_id,
                lookup.collector_sha256, lookup.job_id, lookup.queue_id))
            job = self.campaign_reader.load_current_job(route_lookup, now)
            if (type(job) is not HackerOneScannerJob
                    or job.job_id != lookup.job_id
                    or job.intake.owner_id != lookup.owner_id
                    or job.intake.program_id != lookup.program_id
                    or job.intake.authorization.authorization_id !=
                       grant.authorization_id
                    or job.intake.policy_sha256 != grant.policy_sha256):
                return False
            review = self.review_for_job(job, now)
            from .scanner_campaign_plan import _scope_binding
            return (_scope_binding(review.scope) == grant.scope_binding_sha256
                    and grant.collector_sha256 == lookup.collector_sha256
                    and now < grant.expires_at)
        except Exception:
            return False


@dataclass(frozen=True)
class CurrentHackerOneSubmissionPreparer:
    """Create and persist an exact short-lived offline grant for one job."""

    report_reader: CurrentReportTextReader
    grant_store: OfflineSubmissionGrantStore
    policy_authenticator: CurrentProgramPolicyAuthenticator
    clock: Callable[[], datetime] | None = None

    def __post_init__(self) -> None:
        if (type(self.report_reader) is not CurrentReportTextReader
                or type(self.grant_store) is not OfflineSubmissionGrantStore
                or type(self.policy_authenticator) is not
                   CurrentProgramPolicyAuthenticator
                or self.report_reader.campaign_reader is not
                   self.policy_authenticator.campaign_reader
                or self.grant_store._read_collector !=
                   self.report_reader.campaign_reader.read_store_collector
                or self.grant_store._read_verification !=
                   self.report_reader.campaign_reader.read_store_verification
                or self.grant_store._read_report_text is not self.report_reader
                or self.grant_store._read_sources != self.report_reader.read_sources
                or self.grant_store._authentication_scope !=
                   self.report_reader.campaign_reader.authentication_scope
                or self.grant_store._authenticate_policy is not
                   self.policy_authenticator
                or self.clock is not None and not callable(self.clock)):
            raise CurrentSubmissionPreparationHeld(
                "Current report, grant, and program policy stores required")

    def prepare_for_job(self, job: HackerOneScannerJob,
                        revalidate_job: Callable[[], HackerOneScannerJob],
                        handoff: dict, collector: dict) -> tuple[SubmissionGrant, str]:
        from .scanner_campaign_plan import _scope_binding

        current = _now(self.clock)
        if (type(job) is not HackerOneScannerJob or job.planning_only is not True
                or not callable(revalidate_job)
                or type(handoff) is not dict or type(collector) is not dict
                or collector.get("collector_sha256") is None):
            raise CurrentSubmissionPreparationHeld("Exact current job required")
        expected_queue = _digest({"owner_id": job.intake.owner_id,
            "program_id": job.intake.program_id,
            "candidate_id": handoff.get("candidate_id")})
        lookup = GrantLookup(job.intake.owner_id, job.intake.program_id,
            handoff.get("handoff_id"), collector.get("collector_sha256"),
            job.job_id, expected_queue)
        current_job = self.report_reader.campaign_reader.load_current_job(
            _route_lookup(lookup), current)
        if current_job != job or revalidate_job() != job:
            raise CurrentSubmissionPreparationHeld("Current job changed")
        verified, report = self.report_reader.read_verified(lookup)
        if verified.collector.record != collector or verified.receipt.decision != "verified":
            raise CurrentSubmissionPreparationHeld(
                "Report preparation differs from the current verified collector")
        review = self.policy_authenticator.review_for_job(job, current)
        if (type(review) is not CurrentProgramReview
                or not _scope_binding(review.scope) ==
                   handoff.get("scope_binding_sha256")
                or handoff.get("tool") not in review.scope.allowed_tools):
            raise CurrentSubmissionPreparationHeld(
                "Current reviewed scope does not allow this report")
        expires_at = min(current + timedelta(seconds=MAX_GRANT_SECONDS),
            job.intake.authorization.expires_at,
            datetime.fromtimestamp(collector["expires_at"], timezone.utc))
        if not current < expires_at:
            raise CurrentSubmissionPreparationHeld("Report authorization expired")
        report_sha = hashlib.sha256(report.encode("utf-8")).hexdigest()
        grant = SubmissionGrant(job.intake.owner_id, job.intake.program_id,
            job.intake.authorization.authorization_id,
            job.intake.policy_sha256, handoff["scope_binding_sha256"],
            collector["collector_sha256"], handoff["handoff_id"],
            verified.receipt.receipt_sha256, report_sha, current, expires_at,
            True, True, True)
        persist_at = _now(self.clock)
        latest_review = self.policy_authenticator.review_for_job(job, persist_at)
        if (persist_at >= expires_at or revalidate_job() != job
                or type(latest_review) is not CurrentProgramReview
                or latest_review != review
                or self.policy_authenticator.authenticate_current_policy(
                    latest_review) is not True):
            raise CurrentSubmissionPreparationHeld(
                "Job or policy changed before grant persistence")
        self.grant_store.put(grant, job_id=job.job_id,
            queue_id=expected_queue, now=persist_at)
        return grant, report

    def __call__(self, handoff: dict, collector: dict):
        raise CurrentSubmissionPreparationHeld(
            "Bind this preparer to the current HackerOne job before use")


@dataclass(frozen=True)
class HackerOneRouteSourceGraph:
    grant_store: OfflineSubmissionGrantStore
    grant_reader: AuthenticatedSubmissionGrantReader
    queue_receipt_store: OfflineQueueReceiptStore
    queue_reader: AuthenticatedQueueReceiptReader
    route_store: OfflinePlatformRouteStore


def build_hackerone_route_source_graph(*, campaign_reader:
        CurrentHackerOneCollectorArchiveReader,
        queue: object, grant_root: Path, grant_key: bytes,
        queue_receipt_root: Path, queue_receipt_key: bytes,
        route_root: Path,
        report_reader: CurrentReportTextReader,
        policy_authenticator: CurrentProgramPolicyAuthenticator,
        read_origin: Callable[[RouteLookup], OriginSource],
        clock: Callable[[], datetime] | None = None) -> HackerOneRouteSourceGraph:
    """Build the persisted proof→grant→queue→same-platform route chain."""
    from .scanner_submission_queue import OfflineSubmissionQueue
    from .scanner_source_proof_dispatch import SourceProofDispatchHeld

    if (type(campaign_reader) is not CurrentHackerOneCollectorArchiveReader
            or type(queue) is not OfflineSubmissionQueue
            or type(grant_key) is not bytes or len(grant_key) != 32
            or type(queue_receipt_key) is not bytes
            or len(queue_receipt_key) != 32
            or grant_key == queue_receipt_key
            or not all(isinstance(path, Path) and path.is_absolute()
                       for path in (grant_root, queue_receipt_root, route_root,
                                    queue.private_root))
            or len({path.resolve(strict=True) for path in
                    (grant_root, queue_receipt_root, route_root,
                     queue.private_root)}) != 4
            or type(report_reader) is not CurrentReportTextReader
            or report_reader.campaign_reader is not campaign_reader
            or type(policy_authenticator) is not
               CurrentProgramPolicyAuthenticator
            or policy_authenticator.campaign_reader is not campaign_reader
            or not callable(read_origin)
            or clock is not None and not callable(clock)):
        raise CurrentSubmissionPreparationHeld(
            "Distinct private stores, independent keys, and exact readers required")
    grant_store = OfflineSubmissionGrantStore(grant_root,
        trust_key=grant_key,
        read_collector=campaign_reader.read_store_collector,
        read_verification=campaign_reader.read_store_verification,
        read_report_text=report_reader,
        authenticate_policy=policy_authenticator,
        read_sources=report_reader.read_sources,
        authentication_scope=campaign_reader.authentication_scope)
    grant_reader = AuthenticatedSubmissionGrantReader(grant_store, clock=clock)

    def read_grant(queue_lookup: QueueLookup) -> SubmissionGrant:
        if (type(queue_lookup) is not QueueLookup
                or type(queue_lookup.job_id) is not str
                or _ID.fullmatch(queue_lookup.job_id) is None
                or type(queue_lookup.collector_sha256) is not str
                or _SHA.fullmatch(queue_lookup.collector_sha256) is None):
            raise CurrentSubmissionPreparationHeld(
                "Job-bound queue grant lookup required")
        lookup = RouteLookup(queue_lookup.owner_id, queue_lookup.program_id,
            queue_lookup.job_id, queue_lookup.queue_id,
            queue_lookup.handoff_id, queue_lookup.collector_sha256)
        return grant_reader(lookup)

    queue_store = OfflineQueueReceiptStore(queue_receipt_root, queue,
        trust_key=queue_receipt_key,
        read_collector=campaign_reader.read_store_collector,
        read_verification=campaign_reader.read_store_verification,
        read_grant=read_grant,
        authentication_scope=campaign_reader.authentication_scope)
    queue_reader = AuthenticatedQueueReceiptReader(queue_store, clock=clock)
    route_store = OfflinePlatformRouteStore(route_root,
        read_collector=campaign_reader.read_collector,
        read_verification=campaign_reader.read_verification,
        read_grant=grant_reader, read_queue=queue_reader,
        read_origin=read_origin,
        authentication_scope=campaign_reader.authentication_scope)
    return HackerOneRouteSourceGraph(grant_store, grant_reader,
        queue_store, queue_reader, route_store)
