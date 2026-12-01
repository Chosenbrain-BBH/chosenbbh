"""Bind reviewed local source targets to exact scanner queue jobs.

The trusted caller supplies an independently authenticated grant and current
review reader. This module cannot create either authority from a queued job.
It plans one or more source stages, checks every queued job before execution,
and delegates the pre-claim and post-claim checks to the existing exact-job
runner. It never performs target network I/O or submits a report.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from .scanner_campaign_execution import (
    PrivateToolReportStore, StageResult, execute_campaign,
)
from .scanner_campaign_plan import (
    AvailableArtifact, CampaignPlan, CampaignPlanDenied,
    ReviewedAuthorization, ReviewedScope, ToolCapability, plan_campaign,
)
from .scanner_collector import CollectionBinding
from .scanner_verification_dispatch import OfflineVerificationDispatcher
from .scanner_platform_handoff import PlatformJobOrigin, origin_commitment
from .scanner_platform_route_store import (
    OfflinePlatformRouteStore, RouteLookup,
)
from .scanner_exact_worker_stage import (
    TrustedExactSourceStageGrant, _OFFLINE_SOURCE_OPERATIONS, _matches,
    exact_source_stage_attestation_sha256, run_exact_source_job_stage,
)
from .scanner_jobs import ScannerQueue
from .scanner_workflow import ScannerWorkflowOutcome, run_verified_scanner_workflow
from .scanner_native_evidence_handoff import (
    NativeEvidenceHandoff, resolve_native_evidence_lease,
)
from .scanner_native_evidence_store import NativeEvidenceLease
from .scanner_tool_registry import registered_tools


class ExactSourceCampaignHeld(ValueError):
    """The reviewed target, runner, or queue job failed an exact binding."""


@dataclass(frozen=True)
class ExactSourceCampaignContext:
    """One trusted program review, source snapshot, and separately issued job grant."""

    program_id: str
    authorization: ReviewedAuthorization
    artifact: AvailableArtifact
    grant: TrustedExactSourceStageGrant


@dataclass(frozen=True)
class ExactSourceCampaignSequenceContext:
    """One reviewed source and ordered, separately approved local tool jobs."""

    program_id: str
    authorization: ReviewedAuthorization
    artifact: AvailableArtifact
    grants: tuple[TrustedExactSourceStageGrant, ...]


@dataclass(frozen=True)
class ExactSourceVerifiedCampaignResult:
    """Saved scanner outputs after collector/verifier processing.

    Any queued submissions remain local and offline. This result does not
    claim platform delivery, report acceptance, awards, or payment.
    """

    plan: CampaignPlan
    scanner_reports: tuple[dict, ...]
    outcome: ScannerWorkflowOutcome
    platform_routes: tuple[dict, ...] = ()
    report_review_drafts: tuple[dict, ...] = ()
    report_review_status: str = "not_configured"
    report_review_holds: tuple[str, ...] = ()


def _planned(context: ExactSourceCampaignContext, *, now: datetime) -> CampaignPlan:
    if type(context) is not ExactSourceCampaignContext:
        raise ExactSourceCampaignHeld("Exact trusted source campaign context required")
    authorization, artifact, grant = (
        context.authorization, context.artifact, context.grant)
    if (type(authorization) is not ReviewedAuthorization
            or type(artifact) is not AvailableArtifact
            or type(grant) is not TrustedExactSourceStageGrant
            or type(context.program_id) is not str
            or context.program_id != grant.program_id
            or type(authorization.scopes) is not tuple
            or len(authorization.scopes) != 1):
        raise ExactSourceCampaignHeld("One exact reviewed source target required")
    scope = authorization.scopes[0]
    if (type(scope) is not ReviewedScope
            or not isinstance(authorization.expires_at, datetime)
            or authorization.expires_at.tzinfo is None
            or authorization.expires_at.utcoffset() is None):
        raise ExactSourceCampaignHeld("Current exact source review required")
    tools = {item.tool_id: item for item in registered_tools()}
    registered = tools.get(grant.tool_id)
    operations = _OFFLINE_SOURCE_OPERATIONS.get(grant.tool_id)
    if (registered is None or registered.kind != "source"
            or registered.execution_surface != "durable_local_worker"
            # The durable worker authenticates support inputs (compiler,
            # contract-test engine, or Trivy DB) through the exact approved
            # job profile and binding. They are runtime dependencies, not
            # additional campaign targets; the campaign scope remains the
            # pinned source artifact.
            or registered.required_artifact_types not in {
                ("source",), ("source", "support")}
            or registered.version != grant.expected_version
            or registered.operations != operations
            or scope.kind != "source"
            or scope.target != artifact.artifact_id
            or scope.allowed_tools != (grant.tool_id,)
            or scope.allowed_operations != operations
            or artifact.kind != "source"
            or artifact.artifact_id != grant.source_artifact_id
            or artifact.sha256 != grant.source_sha256
            or scope.expected_artifact_sha256 != artifact.sha256
            or authorization.authorization_id != grant.campaign_authorization_id
            or authorization.owner_id != grant.owner_id
            or authorization.policy_sha256 != grant.policy_sha256
            or int(authorization.expires_at.timestamp()) != grant.stage_expires_at):
        raise ExactSourceCampaignHeld("Source runner or reviewed scope differs")
    try:
        capability = ToolCapability(grant.tool_id, "source", registered.version,
            exact_source_stage_attestation_sha256(grant), True,
            operations, 0)
        plan = plan_campaign(authorization, (capability,), (artifact,), now=now)
    except (CampaignPlanDenied, TypeError, ValueError) as exc:
        raise ExactSourceCampaignHeld("Current bounded source plan unavailable") from exc
    if (len(plan.stages) != 1 or not plan.stages[0].runnable
            or plan.stages[0].report_id != grant.stage_report_id):
        raise ExactSourceCampaignHeld("Exact source stage is held or changed")
    return plan


def plan_exact_source_campaign(
    context: ExactSourceCampaignContext, *, queue: ScannerQueue,
    actor: dict, authenticate_grant: Callable[[TrustedExactSourceStageGrant], bool],
    now: datetime | None = None,
) -> CampaignPlan:
    """Plan only after checking a separately trusted grant and the exact queued job."""
    if (type(context) is not ExactSourceCampaignContext
            or type(queue) is not ScannerQueue or type(actor) is not dict
            or actor.get("id") != getattr(context.grant, "owner_id", None)
            or not callable(authenticate_grant)
            or authenticate_grant(context.grant) is not True):
        raise ExactSourceCampaignHeld("Trusted owner and source-job grant required")
    current = datetime.now(timezone.utc) if now is None else now
    plan = _planned(context, now=current)
    try:
        pending = queue.pending_job_binding(actor, context.grant.job_id)
    except (KeyError, TypeError, ValueError) as exc:
        raise ExactSourceCampaignHeld("Exact queued source job unavailable") from exc
    if not _matches(plan.stages[0], context.grant, pending):
        raise ExactSourceCampaignHeld("Queued job differs from reviewed source stage")
    return plan


def run_exact_source_campaign(
    context: ExactSourceCampaignContext, *, queue: ScannerQueue,
    actor: dict, authenticate_grant: Callable[[TrustedExactSourceStageGrant], bool],
    load_current_context: Callable[[], ExactSourceCampaignContext],
    store: PrivateToolReportStore, checkpoint: Callable[[], None],
    shutdown=None, native_evidence_sink=None,
) -> tuple[dict, ...]:
    """Run one stage and save its redacted campaign receipt, without delivery.

    ``load_current_context`` and ``authenticate_grant`` must consult separate,
    protected sources of record. They are repeated before and after the runner;
    a queue row alone is never authority. The exact-job runner rechecks the
    queued approval after claim and before the native scanner starts.
    """
    if not callable(load_current_context) or not callable(checkpoint):
        raise ExactSourceCampaignHeld("Current review and checkpoint required")
    if load_current_context() != context:
        raise ExactSourceCampaignHeld("Source campaign review changed")
    plan = plan_exact_source_campaign(context, queue=queue, actor=actor,
        authenticate_grant=authenticate_grant)

    def revalidate() -> CampaignPlan:
        fresh = load_current_context()
        if (type(fresh) is not ExactSourceCampaignContext or fresh != context
                or authenticate_grant(context.grant) is not True):
            raise ExactSourceCampaignHeld("Source campaign review changed")
        return _planned(fresh, now=datetime.now(timezone.utc))

    def admit(stage) -> bool:
        return stage == plan.stages[0] and revalidate() == plan

    def runner(stage) -> StageResult:
        arguments = {"queue": queue, "actor": actor, "grant": context.grant,
                    "shutdown": shutdown}
        if native_evidence_sink is not None:
            arguments["native_evidence_sink"] = native_evidence_sink
        return run_exact_source_job_stage(stage, **arguments)

    return execute_campaign(plan, revalidate=revalidate, admit_stage=admit,
        runners={context.grant.tool_id: runner}, store=store,
        checkpoint=checkpoint)


def _planned_sequence(context: ExactSourceCampaignSequenceContext, *,
                      now: datetime,
                      security_focus=None) -> CampaignPlan:
    if type(context) is not ExactSourceCampaignSequenceContext:
        raise ExactSourceCampaignHeld("Exact trusted source sequence required")
    authorization, artifact, grants = (
        context.authorization, context.artifact, context.grants)
    if (type(authorization) is not ReviewedAuthorization
            or type(artifact) is not AvailableArtifact
            or type(grants) is not tuple or not 2 <= len(grants) <= 64
            or any(type(grant) is not TrustedExactSourceStageGrant
                   for grant in grants)
            or type(context.program_id) is not str
            or type(authorization.scopes) is not tuple
            or len(authorization.scopes) != 1):
        raise ExactSourceCampaignHeld("One reviewed source and multiple exact jobs required")
    scope = authorization.scopes[0]
    if (type(scope) is not ReviewedScope
            or not isinstance(authorization.expires_at, datetime)
            or authorization.expires_at.tzinfo is None
            or authorization.expires_at.utcoffset() is None):
        raise ExactSourceCampaignHeld("Current exact source review required")
    tool_ids = tuple(grant.tool_id for grant in grants)
    if (len(set(tool_ids)) != len(tool_ids)
            or tool_ids != tuple(sorted(tool_ids))
            or scope.allowed_tools != tool_ids):
        raise ExactSourceCampaignHeld("Reviewed tool set and order differ")
    anchor = grants[0]
    shared = ("owner_id", "program_id", "campaign_authorization_id",
              "policy_sha256", "source_artifact_id", "source_path",
              "source_sha256", "stage_expires_at", "approval_expires_at",
              "retained_until")
    if (any(any(getattr(grant, field) != getattr(anchor, field)
                for field in shared) for grant in grants[1:])
            or context.program_id != anchor.program_id
            or authorization.authorization_id != anchor.campaign_authorization_id
            or authorization.owner_id != anchor.owner_id
            or authorization.policy_sha256 != anchor.policy_sha256
            or int(authorization.expires_at.timestamp()) != anchor.stage_expires_at
            or scope.kind != "source"
            or scope.target != artifact.artifact_id
            or artifact.kind != "source"
            or artifact.artifact_id != anchor.source_artifact_id
            or artifact.sha256 != anchor.source_sha256
            or scope.expected_artifact_sha256 != artifact.sha256):
        raise ExactSourceCampaignHeld("Reviewed source or shared grant identity differs")
    tools = {item.tool_id: item for item in registered_tools()}
    capabilities = []
    operations = set()
    for grant in grants:
        registered = tools.get(grant.tool_id)
        required = _OFFLINE_SOURCE_OPERATIONS.get(grant.tool_id)
        if (registered is None or registered.kind != "source"
                or registered.execution_surface != "durable_local_worker"
                # The durable worker authenticates support inputs (compiler,
                # contract-test engine, or Trivy DB) through the exact
                # approved job profile and binding. They are dependencies,
                # not additional campaign targets.
                or registered.required_artifact_types not in {
                    ("source",), ("source", "support")}
                or registered.version != grant.expected_version
                or registered.operations != required):
            raise ExactSourceCampaignHeld("Source runner differs from reviewed grant")
        operations.update(required)
        capabilities.append(ToolCapability(grant.tool_id, "source",
            registered.version, exact_source_stage_attestation_sha256(grant),
            True, required, 0,
                security_categories=(registered.security_categories
                    if security_focus is not None else ())))
    if scope.allowed_operations != tuple(sorted(operations)):
        raise ExactSourceCampaignHeld("Reviewed source operations differ")
    try:
        plan = plan_campaign(authorization, tuple(capabilities), (artifact,),
            security_focus=security_focus,
            security_focus_program_id=(context.program_id
                                       if security_focus is not None else None),
            now=now)
    except (CampaignPlanDenied, TypeError, ValueError) as exc:
        raise ExactSourceCampaignHeld("Current bounded source plan unavailable") from exc
    if (len(plan.stages) != len(grants)
            or any(stage.tool_id != grant.tool_id
                   or stage.report_id != grant.stage_report_id
                   or (not stage.runnable and (security_focus is None
                       or stage.status != "skipped"
                       or stage.reason != "no_supported_security_focus"))
                   for stage, grant in zip(plan.stages, grants))
            or not any(stage.runnable for stage in plan.stages)):
        raise ExactSourceCampaignHeld("Exact source sequence is held or changed")
    return plan


def _authenticate_focus(context: ExactSourceCampaignSequenceContext,
                        security_focus, authenticate_security_focus) -> None:
    if security_focus is None:
        if authenticate_security_focus is not None:
            raise ExactSourceCampaignHeld(
                "Unused policy-focus authenticator is not accepted")
        return
    if (not callable(authenticate_security_focus)
            or authenticate_security_focus(security_focus) is not True
            or getattr(security_focus, "owner_id", None) !=
                context.authorization.owner_id
            or getattr(security_focus, "program_id", None) != context.program_id
            or getattr(security_focus, "policy_sha256", None) !=
                context.authorization.policy_sha256
            or getattr(security_focus, "planning_only", None) is not True):
        raise ExactSourceCampaignHeld(
            "Current same-program policy focus is not authenticated")


def _pending_sequence(plan: CampaignPlan,
                      context: ExactSourceCampaignSequenceContext, *,
                      queue: ScannerQueue, actor: dict, start: int = 0) -> None:
    """Check every still-pending exact job before a native runner can start."""
    policy_record = None
    for stage, grant in zip(plan.stages[start:], context.grants[start:]):
        if not stage.runnable:
            continue
        try:
            pending = queue.pending_job_binding(actor, grant.job_id)
        except (KeyError, TypeError, ValueError) as exc:
            raise ExactSourceCampaignHeld("Exact queued source job unavailable") from exc
        if not _matches(stage, grant, pending):
            raise ExactSourceCampaignHeld("Queued job differs from reviewed source sequence")
        record = tuple(pending[key] for key in (
            "policy_reference", "policy_collected_at", "policy_expires_at"))
        if policy_record is None:
            policy_record = record
        elif record != policy_record:
            raise ExactSourceCampaignHeld("Source jobs use different policy records")


def plan_exact_source_campaign_sequence(
    context: ExactSourceCampaignSequenceContext, *, queue: ScannerQueue,
    actor: dict, authenticate_grant: Callable[[TrustedExactSourceStageGrant], bool],
    security_focus=None,
    authenticate_security_focus: Callable[[object], bool] | None = None,
    now: datetime | None = None,
) -> CampaignPlan:
    """Admit an entire ordered source job set before the first tool runs."""
    if (type(context) is not ExactSourceCampaignSequenceContext
            or type(queue) is not ScannerQueue or type(actor) is not dict
            or not callable(authenticate_grant)
            or type(context.grants) is not tuple
            or not context.grants
            or actor.get("id") != getattr(context.grants[0], "owner_id", None)
            or any(authenticate_grant(grant) is not True
                   for grant in context.grants)):
        raise ExactSourceCampaignHeld("Trusted owner and source-job grants required")
    try:
        _authenticate_focus(context, security_focus, authenticate_security_focus)
    except Exception as exc:
        raise ExactSourceCampaignHeld(
            "Current same-program policy focus is not authenticated") from exc
    current = datetime.now(timezone.utc) if now is None else now
    plan = _planned_sequence(context, now=current,
                             security_focus=security_focus)
    _pending_sequence(plan, context, queue=queue, actor=actor)
    return plan


def run_exact_source_campaign_sequence(
    context: ExactSourceCampaignSequenceContext, *, queue: ScannerQueue,
    actor: dict, authenticate_grant: Callable[[TrustedExactSourceStageGrant], bool],
    load_current_context: Callable[[], ExactSourceCampaignSequenceContext],
    store: PrivateToolReportStore, checkpoint: Callable[[], None],
    security_focus=None,
    authenticate_security_focus: Callable[[object], bool] | None = None,
    shutdown=None, native_evidence_sink=None,
) -> tuple[dict, ...]:
    """Run one exact source tool after another, saving separate redacted receipts."""
    if not callable(load_current_context) or not callable(checkpoint):
        raise ExactSourceCampaignHeld("Current review and checkpoint required")
    if load_current_context() != context:
        raise ExactSourceCampaignHeld("Source campaign review changed")
    _authenticate_focus(context, security_focus, authenticate_security_focus)
    plan = plan_exact_source_campaign_sequence(context, queue=queue, actor=actor,
        authenticate_grant=authenticate_grant, security_focus=security_focus,
        authenticate_security_focus=authenticate_security_focus)

    def revalidate() -> CampaignPlan:
        fresh = load_current_context()
        if (type(fresh) is not ExactSourceCampaignSequenceContext
                or fresh != context
                or any(authenticate_grant(grant) is not True
                       for grant in context.grants)):
            raise ExactSourceCampaignHeld("Source campaign review changed")
        _authenticate_focus(fresh, security_focus, authenticate_security_focus)
        return _planned_sequence(fresh, now=datetime.now(timezone.utc),
                                 security_focus=security_focus)

    def admit(stage) -> bool:
        return (1 <= stage.order <= len(plan.stages)
                and stage == plan.stages[stage.order - 1]
                and revalidate() == plan)

    def runner(stage) -> StageResult:
        index = stage.order - 1
        if not 0 <= index < len(context.grants) or stage != plan.stages[index]:
            raise ExactSourceCampaignHeld("Exact source stage order changed")
        _pending_sequence(plan, context, queue=queue, actor=actor, start=index)
        arguments = {"queue": queue, "actor": actor,
                    "grant": context.grants[index], "shutdown": shutdown}
        if native_evidence_sink is not None:
            arguments["native_evidence_sink"] = native_evidence_sink
        return run_exact_source_job_stage(stage, **arguments)

    active_grants = tuple(grant for stage, grant in
                          zip(plan.stages, context.grants) if stage.runnable)
    return execute_campaign(plan, revalidate=revalidate, admit_stage=admit,
        runners={grant.tool_id: runner for grant in active_grants}, store=store,
        checkpoint=checkpoint)


def run_verified_exact_source_campaign_sequence(
    context: ExactSourceCampaignSequenceContext, *, queue: ScannerQueue,
    actor: dict, authenticate_grant: Callable[[TrustedExactSourceStageGrant], bool],
    load_current_context: Callable[[], ExactSourceCampaignSequenceContext],
    store: PrivateToolReportStore, checkpoint: Callable[[], None],
    workflow_arguments: dict, shutdown=None,
    platform_route_store: OfflinePlatformRouteStore | None = None,
    platform_origin: PlatformJobOrigin | None = None,
    revalidate_platform_origin: Callable[[], PlatformJobOrigin] | None = None,
    verification_dispatcher: OfflineVerificationDispatcher | None = None,
    security_focus=None,
    authenticate_security_focus: Callable[[object], bool] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ExactSourceVerifiedCampaignResult:
    """Run an exact source-tool sequence, then collect and verify its reports.

    The worker sequence runs each already-approved source job once and saves
    one receipt per tool. The second phase reloads those receipts into the
    common collector/verifier/outbox path with an empty runner map, so a
    verification retry cannot silently rerun a scanner. ``admit_reuse`` must
    independently recheck the saved worker evidence and current source grant.
    An optional route store can bind verified queue items to a separately
    reloaded originating platform job. Routes remain pending and offline;
    platform delivery and payment remain outside this workflow.
    """
    required_workflow_fields = {
        "admit_stage", "runners", "report_store", "checkpoint",
        "verify_candidate", "authenticate_verification", "discard_rejected",
        "quarantine_unresolved", "submission_queue", "prepare_submission",
        "admit_reuse", "prepare_source_verification",
    }
    if verification_dispatcher is not None:
        required_workflow_fields -= {
            "verify_candidate", "authenticate_verification",
        }
    optional_workflow_fields = {
        "admit_network_stage", "disposition_store", "assess_candidate",
        "collector_archive", "read_saved_verification",
        "prepare_verification_bundle",
        "native_evidence_handoff", "native_evidence_key",
        "native_evidence_lease", "native_evidence_lease_factory",
        "native_evidence_verifier_id",
        "authorize_native_evidence_verifier",
        "verify_candidate_with_native_evidence",
    }
    if (type(context) is not ExactSourceCampaignSequenceContext
            or type(queue) is not ScannerQueue or type(actor) is not dict
            or type(context.grants) is not tuple
            or not 2 <= len(context.grants) <= 64
            or actor.get("id") != getattr(context.grants[0], "owner_id", None)
            or not callable(authenticate_grant)
            or not callable(load_current_context)
            or type(store) is not PrivateToolReportStore
            or not callable(checkpoint)
            or clock is not None and not callable(clock)
            or ((platform_route_store is None) != (platform_origin is None))
            or ((platform_route_store is None) !=
                (revalidate_platform_origin is None))
            or platform_route_store is not None
               and type(platform_route_store) is not OfflinePlatformRouteStore
            or platform_origin is not None
               and type(platform_origin) is not PlatformJobOrigin
            or revalidate_platform_origin is not None
               and not callable(revalidate_platform_origin)
            or verification_dispatcher is not None
               and type(verification_dispatcher) is not OfflineVerificationDispatcher
            or not isinstance(workflow_arguments, dict)
            or not required_workflow_fields.issubset(workflow_arguments)
            or set(workflow_arguments) -
               (required_workflow_fields | optional_workflow_fields)
            or verification_dispatcher is not None
               and any(name in workflow_arguments for name in (
                   "verify_candidate", "authenticate_verification",
                   "read_saved_verification"))
            or workflow_arguments.get("report_store") is not store
            or not isinstance(workflow_arguments.get("runners"), dict)
            or any(not callable(workflow_arguments.get(name)) for name in (
                "admit_stage", "checkpoint", "discard_rejected",
                "quarantine_unresolved", "prepare_submission", "admit_reuse"))
            or verification_dispatcher is None
               and any(not callable(workflow_arguments.get(name)) for name in (
                   "verify_candidate", "authenticate_verification"))
            or not callable(workflow_arguments.get("admit_reuse"))):
        raise ExactSourceCampaignHeld(
            "Exact source sequence and independent report reuse checks required")

    current_clock = clock or (lambda: datetime.now(timezone.utc))

    def current_origin() -> PlatformJobOrigin | None:
        if platform_origin is None:
            return None
        try:
            refreshed = revalidate_platform_origin()
            current = current_clock()
            if (type(refreshed) is not PlatformJobOrigin
                    or refreshed != platform_origin
                    or type(current) is not datetime
                    or current.tzinfo is None or current.utcoffset() is None
                    or current.utcoffset().total_seconds() != 0
                    or not refreshed.observed_at <= current < refreshed.expires_at
                    or refreshed.origin_sha256 != origin_commitment(refreshed)
                    or refreshed.owner_id != context.grants[0].owner_id
                    or refreshed.program_id != context.program_id
                    or refreshed.authorization_id !=
                       context.authorization.authorization_id
                    or refreshed.policy_sha256 !=
                       context.authorization.policy_sha256):
                raise ExactSourceCampaignHeld(
                    "Current source-platform job origin differs")
            return refreshed
        except ExactSourceCampaignHeld:
            raise
        except Exception as exc:
            raise ExactSourceCampaignHeld(
                "Current source-platform job origin unavailable") from exc

    def current_context() -> ExactSourceCampaignSequenceContext:
        try:
            current_origin()
            fresh = load_current_context()
        except Exception as exc:
            raise ExactSourceCampaignHeld(
                "Current source campaign review unavailable") from exc
        if (type(fresh) is not ExactSourceCampaignSequenceContext
                or fresh != context
                or any(authenticate_grant(grant) is not True
                       for grant in context.grants)):
            raise ExactSourceCampaignHeld("Source campaign review changed")
        _authenticate_focus(fresh, security_focus, authenticate_security_focus)
        return fresh

    current_context()
    plan = plan_exact_source_campaign_sequence(context, queue=queue,
        actor=actor, authenticate_grant=authenticate_grant,
        security_focus=security_focus,
        authenticate_security_focus=authenticate_security_focus)
    eligible_stages = tuple(stage for stage in plan.stages if stage.runnable)
    authorization = context.authorization
    binding = CollectionBinding(authorization.owner_id, context.program_id,
        authorization.authorization_id, authorization.policy_sha256,
        authorization.expires_at)
    if (verification_dispatcher is not None
            and verification_dispatcher.binding != binding):
        raise ExactSourceCampaignHeld(
            "Verifier binding does not match the current source campaign")
    if platform_origin is not None and any(
            stage.scope_binding_sha256 != platform_origin.scope_binding_sha256
            for stage in eligible_stages):
        raise ExactSourceCampaignHeld(
            "Source stages differ from originating platform scope")
    evidence_names = (
        "native_evidence_handoff", "native_evidence_key",
        "native_evidence_lease", "native_evidence_lease_factory",
        "native_evidence_verifier_id",
        "authorize_native_evidence_verifier",
        "verify_candidate_with_native_evidence")
    evidence_values = tuple(workflow_arguments.get(name)
                            for name in evidence_names)
    evidence_configured = any(value is not None for value in evidence_values)
    if evidence_configured and (
            type(evidence_values[0]) is not NativeEvidenceHandoff
            or type(evidence_values[1]) is not bytes
            or len(evidence_values[1]) != 32
            or (evidence_values[2] is None) == (evidence_values[3] is None)
            or evidence_values[2] is not None
               and type(evidence_values[2]) is not NativeEvidenceLease
            or evidence_values[3] is not None
               and not callable(evidence_values[3])
            or type(evidence_values[4]) is not str
            or not evidence_values[4]
            or not callable(evidence_values[5])
            or not callable(evidence_values[6])):
        raise ExactSourceCampaignHeld(
            "Complete encrypted native verifier evidence configuration required")

    native_evidence_sink = None
    resolved_evidence_lease = None
    if evidence_configured:
        evidence_handoff, evidence_key = evidence_values[:2]
        try:
            current_context()
            moment = current_clock()
            if (type(moment) is not datetime or moment.tzinfo is None
                    or moment.utcoffset() is None
                    or moment.utcoffset().total_seconds() != 0):
                raise ValueError("UTC evidence lease clock required")
            resolved_evidence_lease = resolve_native_evidence_lease(binding,
                now=int(moment.timestamp()), lease=evidence_values[2],
                lease_factory=evidence_values[3])
            current_context()
        except Exception as exc:
            raise ExactSourceCampaignHeld(
                "Native-evidence lease is not current for this source job") from exc

        def native_evidence_sink(stage, scanner_report_sha256,
                                 candidate_id, native_report):
            current_context()
            moment = current_clock()
            if (type(moment) is not datetime or moment.tzinfo is None
                    or moment.utcoffset() is None
                    or moment.utcoffset().total_seconds() != 0
                    or not moment.timestamp() < stage.expires_at):
                raise ExactSourceCampaignHeld(
                    "Current evidence retention window is unavailable")
            evidence_handoff.capture_candidate(stage,
                scanner_report_sha256=scanner_report_sha256,
                candidate_id=candidate_id, native_report=native_report,
                binding=binding, lease=resolved_evidence_lease, key=evidence_key,
                now=int(moment.timestamp()))

    reports = run_exact_source_campaign_sequence(context, queue=queue,
        actor=actor, authenticate_grant=authenticate_grant,
        load_current_context=current_context, store=store,
        checkpoint=checkpoint, security_focus=security_focus,
        authenticate_security_focus=authenticate_security_focus,
        shutdown=shutdown, native_evidence_sink=native_evidence_sink)
    if (len(reports) != len(plan.stages)
            or any(report.get("status") !=
                   ("complete" if stage.runnable else "skipped")
                   for stage, report in zip(plan.stages, reports))):
        raise ExactSourceCampaignHeld(
            "Every planned source-tool report must be saved before verification")
    if tuple(store.load(stage) for stage in plan.stages) != reports:
        raise ExactSourceCampaignHeld(
            "Saved source-tool reports changed before verification")

    def revalidate() -> CampaignPlan:
        fresh = current_context()
        return _planned_sequence(fresh, now=datetime.now(timezone.utc),
                                 security_focus=security_focus)

    arguments = dict(workflow_arguments)
    arguments.pop("native_evidence_lease_factory", None)
    if evidence_configured:
        arguments["native_evidence_lease"] = resolved_evidence_lease
    if verification_dispatcher is not None:
        arguments["verify_candidate"] = verification_dispatcher.verify_candidate
        arguments["authenticate_verification"] = (
            verification_dispatcher.authenticate_verification)
        if arguments.get("collector_archive") is not None:
            arguments["read_saved_verification"] = (
                verification_dispatcher.read_saved_verification)
    caller_admit = arguments["admit_stage"]
    caller_reuse = arguments["admit_reuse"]
    if not callable(caller_admit):
        raise ExactSourceCampaignHeld("Independent stage admission required")

    def admit_stage(stage) -> bool:
        try:
            if stage not in plan.stages or revalidate() != plan:
                return False
            return caller_admit(stage) is True
        except Exception:
            return False

    def admit_reuse(stage, report) -> bool:
        try:
            if (stage not in plan.stages or revalidate() != plan
                    or store.load(stage) != report):
                return False
            return caller_reuse(stage, report) is True
        except Exception:
            return False

    arguments["admit_stage"] = admit_stage
    arguments["admit_reuse"] = admit_reuse
    # The complete worker receipts already exist. If one is missing or fails
    # authentication, the collector holds instead of starting a replacement.
    arguments["runners"] = {}
    try:
        outcome = run_verified_scanner_workflow(plan,
            revalidate=revalidate, binding=binding, clock=None,
            **arguments)
    except Exception as exc:
        raise ExactSourceCampaignHeld(
            "Saved source reports could not pass the verifier workflow") from exc
    if outcome.status == "held":
        raise ExactSourceCampaignHeld("Source verifier workflow is held")
    platform_routes = []
    if platform_route_store is not None and outcome.queued_submissions:
        collector = outcome.collector_result
        if (type(collector) is not dict
                or type(collector.get("collector_sha256")) is not str):
            raise ExactSourceCampaignHeld(
                "Authenticated collector archive unavailable")
        try:
            for queued in outcome.queued_submissions:
                origin = current_origin()
                if origin is None:
                    raise ExactSourceCampaignHeld(
                        "Current source-platform job origin unavailable")
                lookup = RouteLookup(queued["owner_id"], queued["program_id"],
                    origin.job_id, queued["queue_id"], queued["handoff_id"],
                    collector["collector_sha256"])
                route = platform_route_store.prepare(lookup, now=current_clock())
                if any(route.get(key) != value for key, value in (
                        ("owner_id", origin.owner_id),
                        ("program_id", origin.program_id),
                        ("authorization_id", origin.authorization_id),
                        ("policy_sha256", origin.policy_sha256),
                        ("scope_binding_sha256", origin.scope_binding_sha256),
                        ("job_id", origin.job_id),
                        ("platform", origin.platform),
                        ("platform_program_id", origin.platform_program_id),
                        ("platform_program_handle",
                         origin.platform_program_handle),
                        ("platform_scope_id", origin.platform_scope_id),
                        ("job_origin_receipt_sha256", origin.origin_sha256),
                        ("queue_id", queued["queue_id"]),
                        ("handoff_id", queued["handoff_id"]))) or (
                            route.get("status") != "pending_offline"):
                    raise ExactSourceCampaignHeld(
                        "Verified report differs from originating platform job")
                if current_origin() != origin:
                    raise ExactSourceCampaignHeld(
                        "Platform job changed before route persistence")
                platform_route_store.put(route, now=current_clock())
                saved = platform_route_store.load(route["route_id"],
                    owner_id=origin.owner_id, now=current_clock())
                if saved != route:
                    raise ExactSourceCampaignHeld(
                        "Saved platform route differs from verified report")
                platform_routes.append(saved)
        except ExactSourceCampaignHeld:
            raise
        except Exception as exc:
            raise ExactSourceCampaignHeld(
                "Verified source report could not be routed to its platform") from exc
    return ExactSourceVerifiedCampaignResult(
        plan, reports, outcome, tuple(platform_routes))
