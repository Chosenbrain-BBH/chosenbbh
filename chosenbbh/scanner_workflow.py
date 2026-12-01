"""One bounded offline scanner-to-verifier-to-outbox workflow.

The workflow coordinates already reviewed local stages. It does not discover
targets, grant testing authority, or contact a bounty platform. An optional
model callback may supply a separately permitted hypothesis; each verifier and
policy grant must come from a separately trusted component.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from typing import Callable, Mapping

from .scanner_campaign_execution import (
    CampaignExecutionDenied, MAX_REPORT_BYTES, PrivateToolReportStore, StageResult,
    _stage_shape, execute_campaign,
)
from .scanner_campaign_plan import CampaignPlan, PlannedStage
from .scanner_collector import (
    MAX_CANDIDATES, CollectionBinding, IndependentVerificationReceipt,
    _checked_plan, collect_scanner_reports, verification_receipt_digest,
)
from .scanner_submission_queue import OfflineSubmissionQueue, SubmissionGrant
from .scanner_disposition_store import OfflineDispositionStore
from .scanner_collector_archive import (
    CollectorArchiveReceipt, ScannerCollectorArchive,
)
from .scanner_native_evidence_handoff import NativeEvidenceHandoff
from .scanner_native_evidence_store import (
    MAX_NATIVE_REPORT_BYTES, NativeEvidenceLease,
)
from .scanner_verification_dispatch import MissingVerificationAdapter


MAX_VERIFIER_NATIVE_BUNDLE_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class CandidateNativeReportForVerifier:
    """One candidate's exact native report, released to the admitted verifier.

    Raw bytes are excluded from repr/logging. The containing tuple is ordered
    by campaign stage and candidate ID and is complete for every suspected
    candidate in that campaign.
    """

    tool_id: str
    report_id: str
    report_receipt_sha256: str
    scanner_report_sha256: str
    candidate_id: str
    native_report_sha256: str
    native_report: bytes = field(repr=False)


@dataclass(frozen=True)
class CampaignNativeReportForVerifier:
    """One complete, persisted redacted tool report from a campaign stage."""

    tool_id: str
    report_id: str
    report_receipt_sha256: str
    scanner_report_sha256: str
    native_report_sha256: str
    native_report: bytes = field(repr=False)


class ScannerWorkflowHeld(ValueError):
    """The complete reviewed workflow could not safely advance."""


@dataclass(frozen=True)
class ScannerWorkflowOutcome:
    status: str
    tool_reports: tuple[dict, ...]
    collector_result: dict | None
    queued_submissions: tuple[dict, ...]
    rejected_candidates: tuple[dict, ...]
    unresolved_candidates: tuple[dict, ...]
    disposition_receipts: tuple[dict, ...] = ()
    advisory_receipts: tuple[dict, ...] = ()
    collection_archive_receipt: CollectorArchiveReceipt | None = None


def run_verified_scanner_workflow(
    plan: CampaignPlan, *,
    revalidate: Callable[[], CampaignPlan],
    admit_stage: Callable[[PlannedStage], bool],
    runners: Mapping[str, Callable[[PlannedStage], StageResult]],
    report_store: PrivateToolReportStore,
    checkpoint: Callable[[], None],
    binding: CollectionBinding,
    verify_candidate: Callable[
        [PlannedStage, dict, str], IndependentVerificationReceipt | None],
    authenticate_verification: Callable[[IndependentVerificationReceipt], bool],
    discard_rejected: Callable[[dict], bool],
    quarantine_unresolved: Callable[[dict], bool],
    submission_queue: OfflineSubmissionQueue | None,
    prepare_submission: Callable[[dict, dict], tuple[SubmissionGrant, str]] | None,
    admit_network_stage: Callable[[PlannedStage], bool] | None = None,
    admit_reuse: Callable[[PlannedStage, dict], bool] | None = None,
    admit_network_reuse: Callable[[PlannedStage, dict], bool] | None = None,
    clock: Callable[[], datetime] | None = None,
    disposition_store: OfflineDispositionStore | None = None,
    assess_candidate: Callable[[PlannedStage, dict, str], dict | None] | None = None,
    collector_archive: ScannerCollectorArchive | None = None,
    read_saved_verification: Callable[
        [PlannedStage, dict, str], IndependentVerificationReceipt | None]
        | None = None,
    prepare_source_verification: Callable[
        [CampaignPlan, tuple[dict, ...], CollectionBinding,
         Callable[[], datetime]], None] | None = None,
    prepare_verification_bundle: Callable[
        [CampaignPlan, tuple[dict, ...],
         tuple[CampaignNativeReportForVerifier, ...],
         tuple[CandidateNativeReportForVerifier, ...], CollectionBinding,
         Callable[[], datetime]], None] | None = None,
    native_evidence_handoff: NativeEvidenceHandoff | None = None,
    native_evidence_key: bytes | None = None,
    native_evidence_lease: NativeEvidenceLease | None = None,
    native_evidence_verifier_id: str | None = None,
    authorize_native_evidence_verifier: Callable | None = None,
    verify_candidate_with_native_evidence: Callable | None = None,
    collection_only: bool = False,
) -> ScannerWorkflowOutcome:
    """Run every stage, classify every lead, and queue verified reports only.

    Disposal/quarantine callbacks must be trusted, idempotent persistence
    adapters; a boolean acknowledgement alone is not evidence of deletion.
    Preparation completes before those callbacks run. Partial storage failures
    hold the workflow; outbox identities are write-once. A queued report is
    still offline. ``collection_only`` uses the same scanner and independent
    verifier path for owner test jobs that have no bounty-platform origin; it
    stores the verified collection without preparing or queueing submissions.
    Production evidence adapters and delivery are separate.
    A verifier may return ``None`` when independent evidence is unavailable;
    the collector then quarantines that candidate as unresolved. A model's
    opinion alone must never be returned as an independent receipt. An optional
    model advisory runs before verification and must already be stored by its
    caller; it cannot alter the signed independent verdict.
    If supplied, the concrete collector archive is reloaded before any report
    preparation. Its separate reader must fetch saved authenticated verdicts,
    never run a new target verification. When any source stage completes,
    ``prepare_source_verification`` is required and runs once after every
    report is durably saved and checked, even when there are no candidates.
    It receives the complete ordered report bundle and may persist signed
    raw-evidence proofs, but must return ``None``; the normal verifier
    dispatcher authenticates each proof afterward. The optional general
    ``prepare_verification_bundle`` hook runs once after all reports are saved
    and checked, including when there are no candidates. It receives checked
    receipts, every completed non-source stage's persisted redacted report, and
    every candidate's authenticated native evidence. The first two report
    classes are read through the private report store; candidate evidence is
    read through the separately admitted encrypted evidence store. The bundle
    is bounded by stage count, candidate count, per-report size, and aggregate
    unique bytes. Missing evidence holds the campaign. Completed source stages
    also require their separate full source-report bundle handoff; the general
    hook supplements that source handoff.
    """
    evidence_configuration = (native_evidence_handoff, native_evidence_key,
        native_evidence_lease, native_evidence_verifier_id,
        authorize_native_evidence_verifier,
        verify_candidate_with_native_evidence)
    evidence_configured = any(item is not None for item in evidence_configuration)
    callbacks = (revalidate, admit_stage, checkpoint, verify_candidate,
                 authenticate_verification, discard_rejected,
                 quarantine_unresolved)
    if not collection_only:
        callbacks = (*callbacks, prepare_submission)
    if (type(plan) is not CampaignPlan or not plan.stages
            or type(collection_only) is not bool
            or any(not callable(item) for item in callbacks)
            or clock is not None and not callable(clock)
            or type(binding) is not CollectionBinding
            or type(report_store) is not PrivateToolReportStore
            or (not collection_only
                and type(submission_queue) is not OfflineSubmissionQueue)
            or (collection_only and
                (submission_queue is not None or prepare_submission is not None))
            or disposition_store is not None
               and type(disposition_store) is not OfflineDispositionStore
            or assess_candidate is not None and not callable(assess_candidate)
            or collector_archive is not None
               and type(collector_archive) is not ScannerCollectorArchive
            or prepare_source_verification is not None
               and not callable(prepare_source_verification)
            or prepare_verification_bundle is not None
               and not callable(prepare_verification_bundle)
            or (collector_archive is None) != (read_saved_verification is None)
            or read_saved_verification is not None
               and not callable(read_saved_verification)
            or evidence_configured and (
                type(native_evidence_handoff) is not NativeEvidenceHandoff
                or type(native_evidence_key) is not bytes
                or len(native_evidence_key) != 32
                or type(native_evidence_lease) is not NativeEvidenceLease
                or type(native_evidence_verifier_id) is not str
                or not native_evidence_verifier_id
                or not callable(authorize_native_evidence_verifier)
                or not callable(verify_candidate_with_native_evidence))
            or any(not _stage_shape(stage) or stage.order != index
                   for index, stage in enumerate(plan.stages, 1))):
        raise ScannerWorkflowHeld("Exact bounded scanner workflow required")
    clock = clock or (lambda: datetime.now(timezone.utc))
    if (any(stage.runnable and stage.kind == "source" for stage in plan.stages)
            and prepare_source_verification is None):
        raise ScannerWorkflowHeld(
            "Raw source verifier must be configured before scanner execution")
    if (any(stage.runnable and stage.kind != "source" for stage in plan.stages)
            and prepare_verification_bundle is None):
        raise ScannerWorkflowHeld(
            "Raw campaign verifier must be configured before scanner execution")

    def boundary() -> datetime:
        checkpoint()
        current = clock()
        if (not isinstance(current, datetime) or current.tzinfo is None
                or current.utcoffset() is None
                or current.timestamp() >= plan.expires_at
                or revalidate() != plan):
            raise ScannerWorkflowHeld("Reviewed campaign expired or changed")
        return current
    if any(stage.status == "held" for stage in plan.stages):
        checkpoint()
        if revalidate() != plan:
            raise ScannerWorkflowHeld("Reviewed campaign changed during preflight")
        return ScannerWorkflowOutcome("held", (), None, (), (), ())
    try:
        _checked_plan(plan, binding, boundary())
    except (ValueError, AttributeError, TypeError) as exc:
        raise ScannerWorkflowHeld("Campaign binding preflight was denied") from exc
    reports = execute_campaign(plan, revalidate=revalidate,
        admit_stage=admit_stage, runners=runners, store=report_store,
        checkpoint=checkpoint, admit_network_stage=admit_network_stage,
        admit_reuse=admit_reuse, admit_network_reuse=admit_network_reuse)
    if (len(reports) != len(plan.stages)
            or any(report["status"] not in {"complete", "skipped"}
                   for report in reports)):
        return ScannerWorkflowOutcome("held", reports, None, (), (), ())
    checked = []
    for stage, report in zip(plan.stages, reports):
        checkpoint()
        saved = report_store.load(stage)
        if saved != report:
            raise ScannerWorkflowHeld("Persisted tool report changed")
        checked.append(saved)
    # Validate global identity/count and the collector binding before any
    # potentially costly verifier callback. Missing verdicts remain unresolved.
    try:
        collect_scanner_reports(plan, tuple(checked), (), binding=binding,
            trusted_verification_hashes=frozenset(), now=boundary())
    except (ValueError, CampaignExecutionDenied) as exc:
        raise ScannerWorkflowHeld("Campaign candidate preflight was denied") from exc
    source_reports_present = any(
        stage.kind == "source" and report["status"] == "complete"
        for stage, report in zip(plan.stages, checked))
    has_candidates = any(report["candidate_ids"] for report in checked)
    if source_reports_present and prepare_source_verification is None:
        raise ScannerWorkflowHeld(
            "Complete source reports must reach the verifier before verdicts")
    if source_reports_present:
        boundary()
        try:
            # Source campaigns have a separate encrypted full-report bundle
            # (including tools with no candidate); keep that handoff mandatory
            # even when the general candidate bundle is also configured.
            prepared = prepare_source_verification(
                plan, copy.deepcopy(tuple(checked)), binding, boundary)
        except ScannerWorkflowHeld:
            raise
        except Exception as exc:
            raise ScannerWorkflowHeld(
                "Complete source-report verification preparation failed") from exc
        if prepared is not None:
            raise ScannerWorkflowHeld(
                "Source verifier must persist proofs, not return verdicts")
        boundary()
        for stage, report in zip(plan.stages, checked):
            if report_store.load(stage) != report:
                raise ScannerWorkflowHeld(
                    "Scanner report changed during source verification")
    if prepare_verification_bundle is not None:
        boundary()
        try:
            if has_candidates and not evidence_configured:
                raise ScannerWorkflowHeld(
                    "Native evidence admission is required for the full report bundle")
            entries = []
            tool_reports = []
            unique_bytes: dict[str, bytes] = {}
            total_unique_bytes = 0
            for stage, report in zip(plan.stages, checked):
                if report["status"] == "complete" and stage.kind != "source":
                    try:
                        raw_report = report_store.load_redacted_native_report(
                            stage, report["native_report_sha256"])
                    except Exception as exc:
                        raise ScannerWorkflowHeld(
                            "Completed tool report is missing its persisted native report") from exc
                    if (type(raw_report) is not bytes
                            or not 1 <= len(raw_report) <= MAX_REPORT_BYTES
                            or hashlib.sha256(raw_report).hexdigest()
                               != report["native_report_sha256"]):
                        raise ScannerWorkflowHeld(
                            "Completed tool report native bytes differ from its receipt")
                    digest = hashlib.sha256(raw_report).hexdigest()
                    if digest not in unique_bytes:
                        total_unique_bytes += len(raw_report)
                        if total_unique_bytes > MAX_VERIFIER_NATIVE_BUNDLE_BYTES:
                            raise ScannerWorkflowHeld(
                                "Complete verifier report bundle exceeds its byte limit")
                        unique_bytes[digest] = raw_report
                    tool_reports.append(CampaignNativeReportForVerifier(
                        tool_id=stage.tool_id,
                        report_id=report["report_id"],
                        report_receipt_sha256=report["receipt_sha256"],
                        scanner_report_sha256=report["native_report_sha256"],
                        native_report_sha256=digest,
                        native_report=unique_bytes[digest]))
                for candidate_id in report["candidate_ids"]:
                    boundary()
                    raw = native_evidence_handoff.read_for_verifier(
                        stage, report, candidate_id, binding=binding,
                        lease=native_evidence_lease, key=native_evidence_key,
                        verifier_id=native_evidence_verifier_id,
                        authorize_verifier=authorize_native_evidence_verifier,
                        now=int(boundary().timestamp()))
                    if (type(raw) is not bytes or not 1 <= len(raw)
                            <= MAX_NATIVE_REPORT_BYTES):
                        raise ScannerWorkflowHeld(
                            "A candidate native report is missing or unbounded")
                    digest = hashlib.sha256(raw).hexdigest()
                    if digest not in unique_bytes:
                        total_unique_bytes += len(raw)
                        if total_unique_bytes > MAX_VERIFIER_NATIVE_BUNDLE_BYTES:
                            raise ScannerWorkflowHeld(
                                "Complete verifier report bundle exceeds its byte limit")
                        unique_bytes[digest] = raw
                    entries.append(CandidateNativeReportForVerifier(
                        tool_id=stage.tool_id,
                        report_id=report["report_id"],
                        report_receipt_sha256=report["receipt_sha256"],
                        scanner_report_sha256=report["native_report_sha256"],
                        candidate_id=candidate_id,
                        native_report_sha256=digest,
                        native_report=unique_bytes[digest]))
            if len(entries) > MAX_CANDIDATES:
                raise ScannerWorkflowHeld(
                    "Complete verifier report bundle exceeds its candidate limit")
            native_bundle = tuple(entries)
            # The trusted hook receives the complete campaign report index
            # even when no tool found a candidate. When leads exist, its batch
            # also includes each lead's admitted native evidence. The hook may
            # persist independent proofs, but cannot return verdicts.
            prepared = prepare_verification_bundle(
                plan, copy.deepcopy(tuple(checked)), tuple(tool_reports),
                native_bundle, binding, boundary)
        except ScannerWorkflowHeld:
            raise
        except Exception as exc:
            raise ScannerWorkflowHeld(
                "Raw campaign verification preparation failed") from exc
        if prepared is not None:
            raise ScannerWorkflowHeld(
                "Raw-report verifier must persist proofs, not return verdicts")
        boundary()
        for stage, report in zip(plan.stages, checked):
            if report_store.load(stage) != report:
                raise ScannerWorkflowHeld(
                    "Scanner report changed during raw campaign verification")
    receipts = []
    advisories = []
    trusted = set()
    for stage, report in zip(plan.stages, checked):
        for candidate_id in report["candidate_ids"]:
            boundary()
            if assess_candidate is not None:
                try:
                    advisory = assess_candidate(stage, report, candidate_id)
                except Exception as exc:
                    raise ScannerWorkflowHeld("Candidate advisory failed") from exc
                boundary()
                if advisory is not None:
                    expected_binding = {"owner_id": binding.owner_id,
                        "program_id": binding.program_id,
                        "policy_sha256": binding.policy_sha256,
                        "tool_report_id": report["report_id"],
                        "candidate_id": candidate_id, "tool": stage.tool_id}
                    received_binding = advisory.get("binding") if type(advisory) is dict else None
                    if (type(received_binding) is not dict
                            or any(received_binding.get(name) != value
                                   for name, value in expected_binding.items())
                            or advisory.get("interpretation_status") !=
                               "unverified_model_hypothesis"
                            or any(advisory.get(name) is not False for name in (
                                "validation_performed", "report_eligible",
                                "submission_authorized"))):
                        raise ScannerWorkflowHeld("Advisory cannot promote a candidate")
                    advisories.append(advisory)
            try:
                # A previous attempt may already have durably saved its
                # independently authenticated verdict and then removed the
                # encrypted raw bytes for a rejected candidate. Reload that
                # exact verdict first so a restart does not require evidence
                # which the workflow intentionally discarded. This callback
                # is available only alongside the durable collector archive.
                receipt = None
                if read_saved_verification is not None:
                    receipt = read_saved_verification(stage, report, candidate_id)
                boundary()
                if receipt is None:
                    if evidence_configured:
                        raw_evidence = native_evidence_handoff.read_for_verifier(
                            stage, report, candidate_id, binding=binding,
                            lease=native_evidence_lease, key=native_evidence_key,
                            verifier_id=native_evidence_verifier_id,
                            authorize_verifier=authorize_native_evidence_verifier,
                            now=int(boundary().timestamp()))
                    else:
                        raw_evidence = None
                    if evidence_configured and raw_evidence is None:
                        # Once the workflow is configured to verify native reports,
                        # a missing encrypted report must remain unresolved. Do not
                        # silently downgrade to a verifier that sees only a summary.
                        receipt = None
                    elif raw_evidence is None:
                        receipt = verify_candidate(stage, report, candidate_id)
                    else:
                        receipt = verify_candidate_with_native_evidence(
                            stage, report, candidate_id, raw_evidence)
            except MissingVerificationAdapter:
                # A missing independent proof route is a candidate-level
                # unresolved result. The reports have already been persisted
                # and handed to the verifier hooks; without an authenticated
                # proof this candidate cannot reach report preparation.
                receipt = None
            except Exception as exc:
                raise ScannerWorkflowHeld("Candidate verification failed") from exc
            boundary()
            if receipt is None:
                continue
            if (type(receipt) is not IndependentVerificationReceipt
                    or receipt.candidate_id != candidate_id
                    or receipt.tool_report_id != report["report_id"]
                    or receipt.scanner_receipt_sha256 != report["receipt_sha256"]
                    or receipt.receipt_sha256 != verification_receipt_digest(receipt)
                    or authenticate_verification(receipt) is not True):
                raise ScannerWorkflowHeld("Authenticated candidate verdict required")
            receipts.append(receipt)
            trusted.add(receipt.receipt_sha256)
    checkpoint()
    if revalidate() != plan:
        raise ScannerWorkflowHeld("Reviewed campaign changed before collection")
    try:
        collected = collect_scanner_reports(plan, tuple(checked), tuple(receipts),
            binding=binding, trusted_verification_hashes=frozenset(trusted),
            now=boundary())
    except (ValueError, CampaignExecutionDenied) as exc:
        raise ScannerWorkflowHeld("Verified collection was denied") from exc
    rejected = tuple(collected["rejected_audit"])
    unresolved = tuple(collected["unresolved"])
    archive_receipt = None
    if collector_archive is not None:
        boundary()
        try:
            archive_receipt = collector_archive.save(plan, tuple(checked),
                tuple(receipts), collected, binding, report_store=report_store,
                revalidate_plan=revalidate,
                verify_candidate=read_saved_verification,
                authenticate_verification=authenticate_verification,
                now=boundary())
            archived_collector, archived_receipts = collector_archive.load(
                collected["collector_sha256"], plan=plan, binding=binding,
                report_store=report_store, revalidate_plan=revalidate,
                verify_candidate=read_saved_verification,
                authenticate_verification=authenticate_verification,
                now=boundary())
        except Exception as exc:
            raise ScannerWorkflowHeld("Collector archive failed before report queueing") from exc
        if (type(archive_receipt) is not CollectorArchiveReceipt
                or archive_receipt.status != "stored_offline"
                or archive_receipt.collector_sha256 !=
                   collected["collector_sha256"]
                or archived_collector != collected
                or archived_receipts != tuple(receipts)):
            raise ScannerWorkflowHeld("Authenticated collector archive required")
        boundary()
    queued = []
    if not collection_only:
        grants, texts = {}, {}
        for handoff in collected["verified_handoffs"]:
            boundary()
            prepared = prepare_submission(handoff, collected)
            if (type(prepared) is not tuple or len(prepared) != 2
                    or type(prepared[0]) is not SubmissionGrant
                    or type(prepared[1]) is not str):
                raise ScannerWorkflowHeld("Exact verified report grant required")
            grants[handoff["handoff_id"]], texts[handoff["handoff_id"]] = prepared
        for handoff in collected["verified_handoffs"]:
            identifier = handoff["handoff_id"]
            queued.append(submission_queue.enqueue(collected, identifier,
                grants[identifier], texts[identifier],
                trusted_collector_hashes=frozenset({collected["collector_sha256"]}),
                trusted_verification_hashes=frozenset(trusted), now=boundary()))

    def discard_rejected_raw_evidence(rows: tuple[dict, ...]) -> frozenset[str]:
        # Recovery after deletion requires a durable collector archive, a
        # reader for the separately authenticated saved verdict, and fresh
        # admission to reuse every completed stage. Without all three, retain
        # encrypted bytes until normal expiry cleanup; the rejected candidate
        # is still excluded from the submission queue.
        if (not evidence_configured or not rows or collector_archive is None
                or read_saved_verification is None or admit_reuse is None):
            return frozenset()
        try:
            for stage, report in zip(plan.stages, checked):
                boundary()
                if admit_reuse(stage, report) is not True:
                    return frozenset()
        except Exception:
            return frozenset()
        report_index = {(report["report_id"], report["receipt_sha256"]):
                        (stage, report)
                        for stage, report in zip(plan.stages, checked)}
        verification_index = {(receipt.tool_report_id,
            receipt.scanner_receipt_sha256, receipt.candidate_id): receipt
            for receipt in receipts if receipt.decision == "rejected"}
        removed = set()
        for item in rows:
            boundary()
            key = (item["tool_report_id"], item["scanner_receipt_sha256"])
            pair = report_index.get(key)
            proof = verification_index.get((*key, item["candidate_id"]))
            if pair is None or proof is None:
                raise ScannerWorkflowHeld(
                    "Authenticated rejected evidence binding is unavailable")
            stage, report = pair
            try:
                deleted = native_evidence_handoff.discard_rejected_candidate(
                    stage, report, item["candidate_id"],
                    verification_receipt=proof,
                    authenticate_verification=authenticate_verification,
                    binding=binding, lease=native_evidence_lease,
                    now=int(boundary().timestamp()))
            except Exception as exc:
                raise ScannerWorkflowHeld(
                    "Refuted candidate evidence could not be discarded") from exc
            if deleted is not True:
                raise ScannerWorkflowHeld(
                    "Refuted candidate evidence deletion was not confirmed")
            removed.add(item["candidate_id"])
        return frozenset(removed)

    # Do not discard evidence before report preparation and durable queue writes.
    # Unresolved and verified native evidence remains available until expiry;
    # rejected bytes are removed after durable queueing only when a saved-proof
    # archive makes restart recovery possible.
    # Legacy disposition callbacks remain for existing trusted adapters.
    disposition_receipts: tuple[dict, ...] = ()
    if disposition_store is not None:
        boundary()
        deleted_candidates = discard_rejected_raw_evidence(rejected)
        try:
            disposition_receipts = disposition_store.record(collected,
                trusted_collector_hashes=frozenset({collected["collector_sha256"]}),
                trusted_verification_hashes=frozenset(trusted),
                raw_evidence_deleted_candidates=deleted_candidates)
        except Exception as exc:
            raise ScannerWorkflowHeld(
                "Durable candidate disposition could not be recorded") from exc
        if (len(disposition_receipts) != len(unresolved) + len(rejected)
                or {item["candidate_id"] for item in disposition_receipts}
                   != {item["candidate_id"] for item in (*unresolved, *rejected)}):
            raise ScannerWorkflowHeld("Durable candidate disposition differs")
    else:
        for item in unresolved:
            boundary()
            if quarantine_unresolved(item) is not True:
                raise ScannerWorkflowHeld("Unresolved evidence quarantine was not confirmed")
        for item in rejected:
            boundary()
            if discard_rejected(item) is not True:
                raise ScannerWorkflowHeld("Rejected evidence disposal was not confirmed")
        discard_rejected_raw_evidence(rejected)
    status = ("collection_only" if collection_only else
              "queued" if queued else "collected_no_verified")
    return ScannerWorkflowOutcome(status,
        tuple(checked), collected,
        tuple(queued), rejected, unresolved, disposition_receipts,
        tuple(advisories), archive_receipt)
