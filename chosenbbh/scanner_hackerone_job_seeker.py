"""Connect a current HackerOne job to scanner planning and offline workflow.

The job seeker reads retained program rules, the separate owner-granted
scanner authority, and the exact source platform. Its workflow coordinator
carries requested/excluded policy focus into scanner reports and the existing
collector/verifier path. It makes no HackerOne API calls and does not deliver
reports to a platform; submission remains a separately authorized action.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from collections.abc import Callable, Iterable, Mapping

from .scanner_grant_authority import PrivateScannerGrantAuthority
from .scanner_campaign_plan import (
    AvailableArtifact, CampaignPlan, CampaignPlanDenied, PlannedStage,
)
from .scanner_collector import CollectionBinding
from .scanner_collector_archive import (
    CollectorArchiveReceipt, ScannerCollectorArchive,
)
from .scanner_hackerone_method_review_store import (
    PrivateHackerOneMethodReviewStore,
)
from .scanner_hackerone_job_runs import (
    HackerOneJobRunStoreHeld, PrivateHackerOneJobRunStore,
)
from .scanner_hackerone_opportunity import (
    CurrentProgramOpportunity, HackerOneOpportunityHold,
    read_current_hackerone_opportunity,
)
from .scanner_hackerone_policy_source import (
    HackerOnePolicyFocusHold, read_current_hackerone_policy_focus,
)
from .scanner_job_intake import (
    ScannerIntakeHandoff, ScannerIntakeHold, _exact_web_url, _id,
    intake_scanner_job,
)
from .scanner_job_origin_store import (
    HackerOneJobOriginStore,
)
from .scanner_platform_route_store import (
    OfflinePlatformRouteStore, OriginSource, RouteLookup,
)
from .scanner_platform_handoff import PlatformJobOrigin
from .scanner_policy_focus import PolicyFocusProjection
from .scanner_native_evidence_handoff import (
    NativeEvidenceHandoff, resolve_native_evidence_lease,
)
from .scanner_native_evidence_store import NativeEvidenceLease
from .scanner_tool_registry import plan_registered_campaign
from .scanner_workflow import (
    ScannerWorkflowOutcome, run_verified_scanner_workflow,
)
from .scanner_verification_dispatch import OfflineVerificationDispatcher
from .scanner_report_projection import (
    CurrentProgramReview, ScannerReportProjector,
    ScannerReportProjectionHeld,
)
from .scanner_web_client_auth_stage import (
    TOOL_ID as CLIENT_AUTH_WEB_TOOL,
    client_auth_stage_attestation_sha256,
    run_hackerone_client_side_auth_stage,
)


class HackerOneJobSeekerHeld(ValueError):
    """The current job, requested focus, or scanner authority did not verify."""


@dataclass(frozen=True)
class HackerOneJobSeekerHold:
    owner_id: str
    program_id: str
    target_url: str
    reason: str
    stage: str = "job_seeker"
    planning_only: bool = True


@dataclass(frozen=True)
class HackerOneScannerJob:
    """Current scanner input with policy focus and original platform attached."""

    intake: ScannerIntakeHandoff
    policy_focus: PolicyFocusProjection
    origin: OriginSource
    assignment_sha256: str
    planning_only: bool = True

    @property
    def job_id(self) -> str:
        return self.origin.origin.job_id


def _aggregate_scanner_plan_coverage(
        plans: tuple[CampaignPlan, ...]) -> tuple[str, tuple[str, ...]]:
    """Validate and combine policy-topic coverage across scanner lanes.

    A web campaign and an optional source campaign can cover different parts
    of the same program policy. Keep each lane's own declared coverage honest,
    then calculate the combined uncovered set from the union of eligible
    stages. This is planning coverage, not a claim that execution succeeded.
    """
    if type(plans) is not tuple or not plans:
        return "unavailable", ()
    requested_topics: list[str] = []
    covered_topics: set[str] = set()
    for plan in plans:
        if (type(plan) is not CampaignPlan
                or type(plan.stages) is not tuple
                or type(plan.uncovered_security_topics) is not tuple
                or any(type(topic) is not str or not topic or len(topic) > 512
                       for topic in plan.uncovered_security_topics)):
            return "unavailable", ()
        stages = plan.stages
        if not stages:
            # Empty plans occur in diagnostic records. Their explicit
            # uncovered topics remain uncovered; no topic can be inferred as
            # covered without an eligible stage.
            requested_topics.extend(plan.uncovered_security_topics)
            continue
        lane_requested = getattr(stages[0], "requested_security_topics", None)
        if (type(lane_requested) is not tuple
                or any(type(topic) is not str or not topic or len(topic) > 512
                       for topic in lane_requested)
                or any(getattr(stage, "requested_security_topics", None)
                       != lane_requested for stage in stages)):
            return "unavailable", ()
        lane_covered: set[str] = set()
        for stage in stages:
            matched = getattr(stage, "matched_security_topics", None)
            status = getattr(stage, "status", None)
            if (type(matched) is not tuple
                    or type(status) is not str
                    or status not in {"eligible", "skipped", "held"}
                    or any(type(topic) is not str or topic not in lane_requested
                           for topic in matched)):
                return "unavailable", ()
            if status == "eligible":
                lane_covered.update(matched)
        lane_uncovered = tuple(topic for topic in lane_requested
                               if topic not in lane_covered)
        if plan.uncovered_security_topics != lane_uncovered:
            return "unavailable", ()
        requested_topics.extend(lane_requested)
        covered_topics.update(lane_covered)
    unique_topics = tuple(dict.fromkeys(requested_topics))
    uncovered = tuple(topic for topic in unique_topics
                      if topic not in covered_topics)
    return ("partial" if uncovered else "complete"), uncovered


@dataclass(frozen=True)
class HackerOneScannerWorkflowResult:
    """One exact current job, scanner plan, and offline workflow result."""

    job_id: str
    origin: OriginSource
    plan: CampaignPlan
    outcome: ScannerWorkflowOutcome
    platform_submission_performed: bool = False
    bounty_payment_observed: bool = False
    platform_routes: tuple[dict, ...] = ()
    report_review_drafts: tuple[dict, ...] = ()
    report_review_status: str = "not_configured"
    report_review_holds: tuple[str, ...] = ()
    source_campaign_result: object | None = None

    @property
    def coverage_status(self) -> str:
        """Report combined runnable-topic coverage for web and source lanes."""
        plans = [self.plan]
        if self.source_campaign_result is not None:
            source_plan = getattr(self.source_campaign_result, "plan", None)
            if type(source_plan) is not CampaignPlan:
                return "unavailable"
            plans.append(source_plan)
        return _aggregate_scanner_plan_coverage(tuple(plans))[0]

    @property
    def uncovered_security_topics(self) -> tuple[str, ...]:
        """Expose policy topics not covered by eligible stages in either lane."""
        plans = [self.plan]
        if self.source_campaign_result is not None:
            source_plan = getattr(self.source_campaign_result, "plan", None)
            if type(source_plan) is not CampaignPlan:
                return ()
            plans.append(source_plan)
        return _aggregate_scanner_plan_coverage(tuple(plans))[1]


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _scope_record(scope) -> dict:
    return {"kind": scope.kind, "target": scope.target,
            "allowed_tools": list(scope.allowed_tools),
            "allowed_operations": list(scope.allowed_operations),
            "max_requests": scope.max_requests,
            "expected_artifact_sha256": scope.expected_artifact_sha256}


def _assignment_digest(intake: ScannerIntakeHandoff,
                       focus: PolicyFocusProjection,
                       origin: OriginSource) -> str:
    authorization = intake.authorization
    origin_value = origin.origin
    body = {
        "intake": {"owner_id": intake.owner_id,
            "platform": intake.platform, "program_id": intake.program_id,
            "target_url": intake.target_url, "http_method": intake.http_method,
            "review_id": intake.review_id,
            "inventory_context_sha256": intake.inventory_context_sha256,
            "scope_rules_sha256": intake.scope_rules_sha256,
            "selected_scope_id": intake.selected_scope_id,
            "policy_sha256": intake.policy_sha256,
            "grant_binding_sha256": intake.grant_binding_sha256,
            "scope_binding_sha256": intake.scope_binding_sha256,
            "expires_at": intake.expires_at,
            "max_total_requests": intake.max_total_requests,
            "scope_max_requests": intake.scope_max_requests,
            "authorization": {
                "authorization_id": authorization.authorization_id,
                "owner_id": authorization.owner_id,
                "policy_sha256": authorization.policy_sha256,
                "reviewed_at": authorization.reviewed_at.isoformat(),
                "expires_at": authorization.expires_at.isoformat(),
                "active": authorization.active,
                "max_total_requests": authorization.max_total_requests,
                "scopes": [_scope_record(scope)
                            for scope in authorization.scopes]}},
        "policy_focus": asdict(focus),
        "origin": {"owner_id": origin_value.owner_id,
            "program_id": origin_value.program_id,
            "authorization_id": origin_value.authorization_id,
            "policy_sha256": origin_value.policy_sha256,
            "scope_binding_sha256": origin_value.scope_binding_sha256,
            "job_id": origin_value.job_id,
            "platform": origin_value.platform,
            "platform_program_id": origin_value.platform_program_id,
            "platform_program_handle": origin_value.platform_program_handle,
            "platform_scope_id": origin_value.platform_scope_id,
            "source_receipt_sha256": origin_value.source_receipt_sha256,
            "observed_at": origin_value.observed_at.isoformat(),
            "expires_at": origin_value.expires_at.isoformat(),
            "origin_sha256": origin_value.origin_sha256},
    }
    return hashlib.sha256(_canonical(body)).hexdigest()


def _job_sources_match(job: HackerOneScannerJob) -> bool:
    """Bind policy focus and platform origin to the exact scanner intake."""
    intake = job.intake
    focus = job.policy_focus
    origin = job.origin.origin
    authorization = intake.authorization
    return (
        focus.owner_id == intake.owner_id
        and focus.platform == intake.platform
        and focus.program_id == intake.program_id
        and focus.review_id == intake.review_id
        and focus.inventory_context_sha256 == intake.inventory_context_sha256
        and focus.scope_rules_sha256 == intake.scope_rules_sha256
        and focus.selected_scope_id == intake.selected_scope_id
        and focus.policy_sha256 == intake.policy_sha256
        and focus.target_url == intake.target_url
        and origin.owner_id == intake.owner_id
        and origin.platform == intake.platform
        and origin.program_id == intake.program_id
        and origin.platform_program_id == intake.program_id
        and origin.authorization_id == authorization.authorization_id
        and origin.policy_sha256 == intake.policy_sha256
        and origin.scope_binding_sha256 == intake.scope_binding_sha256
        and origin.platform_scope_id == intake.selected_scope_id
        and int(origin.expires_at.timestamp()) == intake.expires_at
    )


def find_hackerone_scanner_job(
    engine, actor: dict, program_id: str, target_url: str, *,
    method_review_store: PrivateHackerOneMethodReviewStore,
    grant_authority: PrivateScannerGrantAuthority,
    origin_root: Path, origin_key: bytes,
    now: datetime | None = None,
) -> HackerOneScannerJob | HackerOneJobSeekerHold:
    """Find one retained current job and give its exact focus to scanner intake.

    The program and target identify a candidate already collected by the job
    finder. This function independently reloads current scope/policy and the
    scanner grant, then pins the source platform. It never promotes a listing
    into permission or performs network I/O.
    """
    owner_id = actor.get("id") if type(actor) is dict else None
    def hold(reason: str) -> HackerOneJobSeekerHold:
        return HackerOneJobSeekerHold(owner_id, program_id, target_url, reason)

    if (type(actor) is not dict or actor.get("role") != "owner"
            or not _id(owner_id) or not _id(program_id)
            or not _exact_web_url(target_url)
            or type(method_review_store) is not PrivateHackerOneMethodReviewStore
            or method_review_store.engine is not engine
            or type(grant_authority) is not PrivateScannerGrantAuthority
            or grant_authority.engine is not engine
            or grant_authority.method_review_store is not method_review_store
            or type(origin_key) is not bytes or len(origin_key) != 32):
        return hold("invalid_or_untrusted_job_inputs")
    current = datetime.now(timezone.utc) if now is None else now
    if (type(current) is not datetime or current.tzinfo is None
            or current.utcoffset() is None or current.utcoffset().total_seconds() != 0):
        return hold("current_utc_time_required")

    from .scanner_hackerone_opportunity import ExactCurrentHackerOneOpportunityReader
    opportunity_reader = ExactCurrentHackerOneOpportunityReader(engine,
        owner_id, program_id, target_url, method_review_store)
    load_opportunity = opportunity_reader.load
    authenticate_opportunity = opportunity_reader.authenticate

    def load_grant(owner: str, platform: str, program: str,
                   target: str):
        if (owner, platform, program, target) != (
                owner_id, "hackerone", program_id, target_url):
            return None
        try:
            return grant_authority.load(owner, platform, program, target)
        except Exception:
            return None

    def authenticate_grant(value) -> bool:
        try:
            return grant_authority.authenticate(value) is True
        except Exception:
            return False

    opportunity = load_opportunity(owner_id, "hackerone", program_id,
                                   target_url)
    if opportunity is None:
        return hold("current_program_opportunity_unavailable")
    try:
        focus = read_current_hackerone_policy_focus(engine,
            {"id": owner_id, "role": "owner"}, opportunity,
            load_trusted_method_review=method_review_store.load,
            authenticate_trusted_method_review=method_review_store.authenticate)
    except Exception:
        return hold("current_policy_focus_unavailable")
    if type(focus) is HackerOnePolicyFocusHold:
        return hold("current_policy_focus_unavailable")
    if (type(focus) is not PolicyFocusProjection
            or focus.owner_id != owner_id
            or focus.program_id != program_id
            or focus.target_url != target_url
            or focus.review_id != opportunity.review_id
            or focus.policy_sha256 != opportunity.policy_sha256
            or focus.selected_scope_id != opportunity.selected_scope_id
            or focus.planning_only is not True):
        return hold("policy_focus_does_not_match_job")

    try:
        intake = intake_scanner_job(owner_id=owner_id, platform="hackerone",
            program_id=program_id, target_url=target_url,
            load_current_opportunity=load_opportunity,
            authenticate_opportunity=authenticate_opportunity,
            load_trusted_scanner_grant=grant_authority.load,
            authenticate_grant=grant_authority.authenticate, now=current)
    except Exception:
        return hold("scanner_intake_unavailable")
    if type(intake) is ScannerIntakeHold:
        return hold("scanner_intake_" + intake.reason)
    if type(intake) is not ScannerIntakeHandoff:
        return hold("scanner_intake_unavailable")

    try:
        origins = HackerOneJobOriginStore(origin_root,
            trust_key=origin_key,
            load_current_opportunity=load_opportunity,
            authenticate_opportunity=authenticate_opportunity,
            load_trusted_scanner_grant=grant_authority.load,
            authenticate_grant=grant_authority.authenticate)
        pin, source = origins.save_with_source(owner_id, program_id, target_url,
                                               now=current)
    except Exception:
        return hold("platform_origin_could_not_be_pinned")
    origin = source.origin
    if (origin.platform != intake.platform
            or origin.platform_program_id != intake.program_id
            or origin.owner_id != intake.owner_id
            or origin.authorization_id != intake.authorization.authorization_id
            or origin.policy_sha256 != intake.policy_sha256
            or origin.scope_binding_sha256 != intake.scope_binding_sha256
            or origin.platform_scope_id != intake.selected_scope_id
            or origin.platform_program_handle !=
                opportunity.platform_program_handle
            or origin.expires_at.timestamp() != intake.expires_at
            or pin.origin_sha256 not in source.trusted_origin_hashes):
        return hold("platform_origin_does_not_match_scanner_job")

    # Re-read all three authorities at the final handoff boundary. This guards
    # against policy, grant, or platform changes while focus was being built.
    latest_opportunity = load_opportunity(owner_id, "hackerone", program_id,
                                          target_url)
    try:
        latest_focus = read_current_hackerone_policy_focus(engine,
            {"id": owner_id, "role": "owner"}, opportunity,
            load_trusted_method_review=method_review_store.load,
            authenticate_trusted_method_review=method_review_store.authenticate)
    except Exception:
        return hold("current_job_changed_before_scanner_handoff")
    latest_grant = load_grant(owner_id, "hackerone", program_id, target_url)
    if (latest_opportunity != opportunity or latest_focus != focus
            or latest_grant is None
            or authenticate_grant(latest_grant) is not True
            or load_opportunity(owner_id, "hackerone", program_id,
                                target_url) != opportunity):
        return hold("current_job_changed_before_scanner_handoff")

    return HackerOneScannerJob(intake, focus, source,
        _assignment_digest(intake, focus, source))


def find_next_hackerone_scanner_job(
    engine, actor: dict, *,
    method_review_store: PrivateHackerOneMethodReviewStore,
    grant_authority: PrivateScannerGrantAuthority,
    origin_root: Path, origin_key: bytes,
    run_store: PrivateHackerOneJobRunStore | None = None,
    now: datetime | None = None,
) -> HackerOneScannerJob | HackerOneJobSeekerHold:
    """Select the next current job from exact owner-issued scanner grants.

    Grants are ordered by expiry so work already approved for testing is
    considered before it expires. A public HackerOne listing or policy review
    without a separate scanner grant is never eligible for selection.
    """
    owner_id = actor.get("id") if type(actor) is dict else None
    if (type(actor) is not dict or actor.get("role") != "owner"
            or type(grant_authority) is not PrivateScannerGrantAuthority
            or type(method_review_store) is not PrivateHackerOneMethodReviewStore
            or method_review_store.engine is not engine
            or run_store is not None
               and type(run_store) is not PrivateHackerOneJobRunStore
            or not isinstance(origin_root, Path)
            or type(origin_key) is not bytes):
        return HackerOneJobSeekerHold(
            owner_id or "", "", "", "trusted_job_finder_sources_required",
            stage="job_finder")
    try:
        grants = grant_authority.current_grants(owner_id)
    except Exception:
        return HackerOneJobSeekerHold(
            owner_id, "", "", "current_scanner_grants_unavailable",
            stage="job_finder")
    if not grants:
        return HackerOneJobSeekerHold(
            owner_id, "", "", "no_current_owner_granted_hackerone_jobs",
            stage="job_finder")
    first_hold = None
    for selected in grants:
        job = find_hackerone_scanner_job(engine, actor, selected.program_id,
            selected.target_url, method_review_store=method_review_store,
            grant_authority=grant_authority, origin_root=origin_root,
            origin_key=origin_key, now=now)
        if type(job) is HackerOneJobSeekerHold:
            # One stale policy/review must not starve another independently
            # granted current job. Keep the first hold for a useful terminal
            # diagnostic if no later assignment can be selected.
            if first_hold is None:
                first_hold = job
            continue
        if run_store is None:
            return job
        try:
            if run_store.is_completed(job, now=now):
                continue
            if run_store.is_claimed(job, now=now):
                if first_hold is None:
                    first_hold = HackerOneJobSeekerHold(
                        job.intake.owner_id, job.intake.program_id,
                        job.intake.target_url,
                        "scanner_job_already_in_progress", stage="job_finder")
                continue
            return job
        except HackerOneJobRunStoreHeld:
            if first_hold is None:
                first_hold = HackerOneJobSeekerHold(job.intake.owner_id,
                    job.intake.program_id, job.intake.target_url,
                    "job_completion_state_unavailable", stage="job_finder")
    if first_hold is not None:
        return first_hold
    return HackerOneJobSeekerHold(owner_id, "", "",
        "all_current_hackerone_jobs_already_completed",
        stage="job_finder")


def completed_hackerone_job_authenticator(
    engine, owner_id: str, *,
    method_review_store: PrivateHackerOneMethodReviewStore,
    grant_authority: PrivateScannerGrantAuthority,
    origin_root: Path, origin_key: bytes,
    run_store: PrivateHackerOneJobRunStore,
) -> Callable[[dict, datetime], bool]:
    """Build a read-only report-review gate for an exact current completed job.

    The route is only an identity lookup. Before accepting its completion, the
    callback enumerates the owner's authenticated current HackerOne grants,
    rebuilds each matching program assignment from current policy and origin
    sources, and matches the route's owner, job, authorization, policy, scope,
    and origin receipt. The signed completion receipt is then re-read against
    that rebuilt assignment. No route field or caller-retained job object is a
    completion assertion.
    """
    if (engine is None or not _id(owner_id)
            or type(method_review_store) is not PrivateHackerOneMethodReviewStore
            or method_review_store.engine is not engine
            or type(grant_authority) is not PrivateScannerGrantAuthority
            or grant_authority.engine is not engine
            or grant_authority.method_review_store is not method_review_store
            or not isinstance(origin_root, Path) or not origin_root.is_absolute()
            or type(origin_key) is not bytes or len(origin_key) != 32
            or type(run_store) is not PrivateHackerOneJobRunStore):
        raise HackerOneJobSeekerHeld(
            "Current HackerOne authorities and private completion store required")

    def authenticate(route: dict, current: datetime) -> bool:
        if (type(route) is not dict or route.get("owner_id") != owner_id
                or route.get("platform") != "hackerone"
                or not _id(route.get("program_id"))
                or not _id(route.get("job_id"))
                or route.get("status") != "pending_offline"
                or route.get("submission_authorized") is not False
                or route.get("delivery_attempted") is not False):
            return False
        try:
            grants = grant_authority.current_grants(owner_id)
            if type(grants) is not tuple:
                return False
            matches: list[HackerOneScannerJob] = []
            for grant in grants:
                if (grant.platform != "hackerone"
                        or grant.program_id != route["program_id"]):
                    continue
                rebuilt = find_hackerone_scanner_job(
                    engine, {"id": owner_id, "role": "owner"},
                    grant.program_id, grant.target_url,
                    method_review_store=method_review_store,
                    grant_authority=grant_authority,
                    origin_root=origin_root, origin_key=origin_key,
                    now=current)
                if type(rebuilt) is not HackerOneScannerJob:
                    continue
                intake = rebuilt.intake
                origin = rebuilt.origin.origin
                if (rebuilt.job_id == route["job_id"]
                        and intake.owner_id == route["owner_id"]
                        and intake.program_id == route["program_id"]
                        and intake.authorization.authorization_id
                            == route.get("authorization_id")
                        and intake.policy_sha256 == route.get("policy_sha256")
                        and intake.scope_binding_sha256
                            == route.get("scope_binding_sha256")
                        and origin.platform_program_id
                            == route.get("platform_program_id")
                        and origin.platform_program_handle
                            == route.get("platform_program_handle")
                        and origin.platform_scope_id
                            == route.get("platform_scope_id")
                        and origin.origin_sha256
                            == route.get("job_origin_receipt_sha256")):
                    matches.append(rebuilt)
            if len(matches) != 1:
                return False
            return run_store.is_completed(matches[0], now=current) is True
        except Exception:
            # Report review fails closed and does not expose local store errors.
            return False

    return authenticate


def plan_hackerone_scanner_job(
    job: HackerOneScannerJob, *,
    revalidate: Callable[[], HackerOneScannerJob | HackerOneJobSeekerHold],
    artifacts: tuple[AvailableArtifact, ...],
    trusted_attestations: Mapping[str, str] | None = None,
    installed_tools: Iterable[str] | None = None,
    now: datetime | None = None,
) -> CampaignPlan | HackerOneJobSeekerHold:
    """Build an ordered scanner plan carrying the job's requested security focus.

    The current job must be independently reloaded immediately before and
    after planning. Unsupported or unverified tools remain held in the plan;
    an empty runnable set returns a hold instead of pretending a scan ran.
    """
    if (type(job) is not HackerOneScannerJob
            or type(job.intake) is not ScannerIntakeHandoff
            or type(job.policy_focus) is not PolicyFocusProjection
            or type(job.origin) is not OriginSource
            or type(job.origin.origin) is not PlatformJobOrigin
            or type(job.origin.trusted_origin_hashes) is not frozenset):
        return HackerOneJobSeekerHold("", "", "", "current_scanner_job_required")
    identity = (job.intake.owner_id, job.intake.program_id,
                job.intake.target_url)
    hold = lambda reason: HackerOneJobSeekerHold(*identity, reason,
                                                stage="scanner_planner")
    try:
        if (job.planning_only is not True
                or job.origin.origin.origin_sha256 not in
                   job.origin.trusted_origin_hashes
                or not _job_sources_match(job)
                or job.assignment_sha256 != _assignment_digest(
                    job.intake, job.policy_focus, job.origin)
                or not callable(revalidate)):
            return hold("scanner_job_binding_invalid")
        if revalidate() != job:
            return hold("current_scanner_job_changed")
        current = datetime.now(timezone.utc) if now is None else now
        attestations = ({} if trusted_attestations is None else
                        dict(trusted_attestations))
        built_in_attestation = client_auth_stage_attestation_sha256()
        if (CLIENT_AUTH_WEB_TOOL in attestations
                and attestations[CLIENT_AUTH_WEB_TOOL] != built_in_attestation):
            return hold("built_in_web_scanner_attestation_changed")
        attestations[CLIENT_AUTH_WEB_TOOL] = built_in_attestation
        plan = plan_registered_campaign(job.intake.authorization, artifacts,
            trusted_attestations=attestations,
            installed_tools=installed_tools,
            security_focus=job.policy_focus, now=current)
        if not any(stage.status == "eligible" for stage in plan.stages):
            return hold("no_verified_scanner_stage_available")
        if revalidate() != job:
            return hold("current_scanner_job_changed")
        return plan
    except Exception:
        return hold("scanner_campaign_plan_unavailable")


_WORKFLOW_REQUIRED = frozenset({
    "admit_stage", "runners", "report_store", "checkpoint",
    "verify_candidate", "authenticate_verification", "discard_rejected",
    "quarantine_unresolved", "submission_queue", "prepare_submission",
})
_WORKFLOW_OPTIONAL = frozenset({
    "admit_network_stage", "admit_reuse", "admit_network_reuse", "disposition_store",
    "assess_candidate", "collector_archive", "read_saved_verification",
    "queue_receipt_store",
    "prepare_source_verification", "prepare_verification_bundle",
    "sql_source_roots",
    "native_evidence_handoff", "native_evidence_key", "native_evidence_lease",
    "native_evidence_lease_factory",
    "native_evidence_verifier_id", "authorize_native_evidence_verifier",
    "verify_candidate_with_native_evidence",
})


def run_hackerone_scanner_workflow(
    job: HackerOneScannerJob, *,
    revalidate_job: Callable[[], HackerOneScannerJob | HackerOneJobSeekerHold],
    artifacts: tuple[AvailableArtifact, ...],
    workflow_arguments: Mapping[str, object],
    trusted_attestations: Mapping[str, str] | None = None,
    installed_tools: Iterable[str] | None = None,
    clock: Callable[[], datetime] | None = None,
    route_store: OfflinePlatformRouteStore | None = None,
    verification_dispatcher: OfflineVerificationDispatcher | None = None,
    grant_authority: PrivateScannerGrantAuthority | None = None,
    report_projector: ScannerReportProjector | None = None,
    load_current_program_review: Callable[
        [HackerOneScannerJob, datetime], CurrentProgramReview] | None = None,
    authenticate_current_policy: Callable[[CurrentProgramReview], bool] | None = None,
) -> HackerOneScannerWorkflowResult | HackerOneJobSeekerHold:
    """Connect one current HackerOne job through scanner and offline verifier.

    ``revalidate_job`` must reload the opportunity, policy, method review,
    scanner grant, and pinned platform origin. It is checked before planning,
    at every workflow boundary, and immediately before stage admission. The
    resulting submission queue remains offline. If a route store is supplied,
    each verified outbox item is additionally bound to the independently
    reloaded source-platform origin and saved as pending offline; this does not
    deliver a report or observe payment.
    """
    dispatcher_type = OfflineVerificationDispatcher
    from .scanner_queue_receipt_store import OfflineQueueReceiptStore
    required = (_WORKFLOW_REQUIRED if verification_dispatcher is None else
                _WORKFLOW_REQUIRED - {"verify_candidate",
                                      "authenticate_verification"})
    required_callables = {"admit_stage", "checkpoint", "verify_candidate",
        "authenticate_verification", "discard_rejected",
        "quarantine_unresolved", "prepare_submission"}
    if verification_dispatcher is not None:
        required_callables -= {"verify_candidate", "authenticate_verification"}
    if (type(job) is not HackerOneScannerJob
            or type(job.intake) is not ScannerIntakeHandoff
            or type(job.policy_focus) is not PolicyFocusProjection
            or type(job.origin) is not OriginSource
            or type(job.origin.origin) is not PlatformJobOrigin
            or not callable(revalidate_job)
            or type(artifacts) is not tuple
            or not isinstance(workflow_arguments, Mapping)
            or not required.issubset(workflow_arguments)
            or set(workflow_arguments) -
               (_WORKFLOW_REQUIRED | _WORKFLOW_OPTIONAL)
            or verification_dispatcher is not None
               and type(verification_dispatcher) is not dispatcher_type
            or verification_dispatcher is not None
               and any(name in workflow_arguments for name in (
                   "verify_candidate", "authenticate_verification"))
            or any(not callable(workflow_arguments.get(key))
                   for key in required_callables)
            or not isinstance(workflow_arguments.get("runners"), Mapping)
            or route_store is not None
               and type(route_store) is not OfflinePlatformRouteStore
            or grant_authority is not None
               and type(grant_authority) is not PrivateScannerGrantAuthority
            or clock is not None and not callable(clock)):
        return HackerOneJobSeekerHold("", "", "",
            "exact_hackerone_scanner_workflow_required", stage="scanner_workflow")

    projection_configured = any(value is not None for value in (
        report_projector, load_current_program_review,
        authenticate_current_policy))
    if projection_configured:
        archive = workflow_arguments.get("collector_archive")
        queue = workflow_arguments.get("submission_queue")
        queue_receipt_store = workflow_arguments.get("queue_receipt_store")
        if (type(report_projector) is not ScannerReportProjector
                or not callable(load_current_program_review)
                or not callable(authenticate_current_policy)
                or type(verification_dispatcher) is not OfflineVerificationDispatcher
                or type(route_store) is not OfflinePlatformRouteStore
                or queue is not report_projector.queue
                or type(archive) is not ScannerCollectorArchive
                or queue_receipt_store is not None
                   and (type(queue_receipt_store) is not
                        OfflineQueueReceiptStore
                        or queue_receipt_store.queue is not queue)):
            return HackerOneJobSeekerHold(job.intake.owner_id,
                job.intake.program_id, job.intake.target_url,
                "verified_report_projection_sources_required",
                stage="report_projection")

    identity = (job.intake.owner_id, job.intake.program_id,
                job.intake.target_url)
    def hold(reason: str) -> HackerOneJobSeekerHold:
        return HackerOneJobSeekerHold(*identity, reason,
                                      stage="scanner_workflow")

    now = clock or (lambda: datetime.now(timezone.utc))
    sql_source_roots = workflow_arguments.get("sql_source_roots")
    if sql_source_roots is not None and (
            not isinstance(sql_source_roots, Mapping)
            or any(type(artifact_id) is not str
                   or not isinstance(root, Path)
                   or not root.is_absolute() or root.is_symlink()
                   for artifact_id, root in sql_source_roots.items())):
        return hold("exact_private_sql_source_roots_required")
    planning_attestations = ({} if trusted_attestations is None else
                             dict(trusted_attestations)
                             if isinstance(trusted_attestations, Mapping) else
                             trusted_attestations)
    if sql_source_roots is not None:
        from .scanner_campaign_execution import sql_stage_attestation_sha256
        expected_sql_attestation = sql_stage_attestation_sha256()
        if (not isinstance(planning_attestations, Mapping)
                or planning_attestations.get("sql_lexical_review",
                    expected_sql_attestation) != expected_sql_attestation):
            return hold("built_in_sql_scanner_attestation_changed")
        planning_attestations = dict(planning_attestations)
        planning_attestations["sql_lexical_review"] = expected_sql_attestation
    plan = plan_hackerone_scanner_job(job, revalidate=revalidate_job,
        artifacts=artifacts, trusted_attestations=planning_attestations,
        installed_tools=installed_tools, now=now())
    if type(plan) is HackerOneJobSeekerHold:
        return plan
    binding = CollectionBinding(job.intake.owner_id, job.intake.program_id,
        job.intake.authorization.authorization_id, job.intake.policy_sha256,
        datetime.fromtimestamp(job.intake.expires_at, timezone.utc))
    if (verification_dispatcher is not None
            and verification_dispatcher.binding != binding):
        return HackerOneJobSeekerHold(job.intake.owner_id,
            job.intake.program_id, job.intake.target_url,
            "verifier_binding_does_not_match_current_job", stage="verifier")
    evidence_options = {}

    evidence_names = (
        "native_evidence_handoff", "native_evidence_key", "native_evidence_lease",
        "native_evidence_lease_factory",
        "native_evidence_verifier_id", "authorize_native_evidence_verifier",
        "verify_candidate_with_native_evidence")
    evidence_values = tuple(workflow_arguments.get(name) for name in evidence_names)
    evidence_configured = any(value is not None for value in evidence_values)
    if evidence_configured and (
            type(workflow_arguments.get("native_evidence_handoff")) is not NativeEvidenceHandoff
            or type(workflow_arguments.get("native_evidence_key")) is not bytes
            or len(workflow_arguments["native_evidence_key"]) != 32
            or (workflow_arguments.get("native_evidence_lease") is None) ==
               (workflow_arguments.get("native_evidence_lease_factory") is None)
            or workflow_arguments.get("native_evidence_lease") is not None
               and type(workflow_arguments.get("native_evidence_lease")) is not NativeEvidenceLease
            or workflow_arguments.get("native_evidence_lease_factory") is not None
               and not callable(workflow_arguments.get("native_evidence_lease_factory"))
            or type(workflow_arguments.get("native_evidence_verifier_id")) is not str
            or not workflow_arguments["native_evidence_verifier_id"]
            or not callable(workflow_arguments.get("authorize_native_evidence_verifier"))
            or not callable(workflow_arguments.get("verify_candidate_with_native_evidence"))):
        return hold("native_evidence_verifier_configuration_incomplete")

    def current_plan() -> CampaignPlan:
        try:
            current_job = revalidate_job()
        except Exception as exc:
            raise CampaignPlanDenied("Current HackerOne job unavailable") from exc
        if type(current_job) is not HackerOneScannerJob or current_job != job:
            raise CampaignPlanDenied("Current HackerOne job changed")
        refreshed = plan_hackerone_scanner_job(job,
            revalidate=lambda: current_job, artifacts=artifacts,
            trusted_attestations=planning_attestations,
            installed_tools=installed_tools, now=now())
        if type(refreshed) is HackerOneJobSeekerHold or refreshed != plan:
            raise CampaignPlanDenied("Current scanner plan changed")
        return refreshed

    if evidence_configured:
        try:
            current_plan()
            lease_clock = now()
            if (type(lease_clock) is not datetime or lease_clock.tzinfo is None
                    or lease_clock.utcoffset() is None
                    or lease_clock.utcoffset().total_seconds() != 0):
                raise ValueError("UTC evidence lease clock required")
            resolved_lease = resolve_native_evidence_lease(binding,
                now=int(lease_clock.timestamp()),
                lease=workflow_arguments.get("native_evidence_lease"),
                lease_factory=workflow_arguments.get(
                    "native_evidence_lease_factory"))
            if revalidate_job() != job:
                raise ValueError("Current HackerOne job changed")
        except Exception:
            return hold("native_evidence_lease_not_current_for_job")
    arguments = dict(workflow_arguments)
    queue_receipt_store = arguments.pop("queue_receipt_store", None)
    if queue_receipt_store is not None and (
            type(queue_receipt_store) is not OfflineQueueReceiptStore
            or queue_receipt_store.queue is not arguments["submission_queue"]
            or route_store is None):
        return hold("exact_persisted_queue_route_sources_required")
    from .scanner_current_submission import CurrentHackerOneSubmissionPreparer
    if type(arguments["prepare_submission"]) is CurrentHackerOneSubmissionPreparer:
        current_preparer = arguments["prepare_submission"]
        arguments["prepare_submission"] = lambda handoff, collected: (
            current_preparer.prepare_for_job(
                job, revalidate_job, handoff, collected))
    if evidence_configured:
        evidence_options = {name: arguments.pop(name, None)
                            for name in evidence_names}
        evidence_options["native_evidence_lease"] = resolved_lease
    # The first built-in live web runner is deliberately narrow: it is
    # available only when the fresh owner grant explicitly names this tool and
    # HTTP_GET for the exact target. The campaign executor still requires its
    # separate current network-admission callback before any request.
    runners = dict(arguments["runners"])
    if CLIENT_AUTH_WEB_TOOL not in runners:
        def run_client_auth_web_stage(stage: PlannedStage):
            scope = next((item for item in job.intake.authorization.scopes
                          if item.kind == "web" and item.target == stage.target), None)
            if scope is None:
                raise CampaignPlanDenied("Exact reviewed web scope unavailable")

            def web_checkpoint() -> None:
                if revalidate_job() != job:
                    raise CampaignPlanDenied("Current web job or grant changed")
                arguments["checkpoint"]()

            native_evidence_sink = None
            if evidence_configured:
                def native_evidence_sink(stage, scanner_report_sha256,
                                         candidate_id, native_report):
                    return evidence_options["native_evidence_handoff"].capture_candidate(
                        stage, scanner_report_sha256=scanner_report_sha256,
                        candidate_id=candidate_id, native_report=native_report,
                        binding=binding,
                        lease=evidence_options["native_evidence_lease"],
                        key=evidence_options["native_evidence_key"],
                        now=int(now().timestamp()))

            return run_hackerone_client_side_auth_stage(stage,
                authorization=job.intake.authorization, reviewed_scope=scope,
                owner_id=job.intake.owner_id, program_id=job.intake.program_id,
                checkpoint=web_checkpoint, report_store=arguments["report_store"],
                clock=now, native_evidence_sink=native_evidence_sink)

        runners[CLIENT_AUTH_WEB_TOOL] = run_client_auth_web_stage
    if sql_source_roots is not None and "sql_lexical_review" not in runners:
        from .scanner_campaign_execution import run_pinned_sql_stage

        def run_sql_source_stage(stage: PlannedStage):
            def sql_checkpoint() -> None:
                if revalidate_job() != job:
                    raise CampaignPlanDenied(
                        "Current HackerOne job changed during SQL review")
                arguments["checkpoint"]()

            native_evidence_sink = None
            if evidence_configured:
                def native_evidence_sink(stage, scanner_report_sha256,
                                         candidate_id, native_report):
                    return evidence_options["native_evidence_handoff"].capture_candidate(
                        stage, scanner_report_sha256=scanner_report_sha256,
                        candidate_id=candidate_id, native_report=native_report,
                        binding=binding,
                        lease=evidence_options["native_evidence_lease"],
                        key=evidence_options["native_evidence_key"],
                        now=int(now().timestamp()))

            return run_pinned_sql_stage(stage,
                source_roots=sql_source_roots,
                cancellation_check=sql_checkpoint,
                native_evidence_sink=native_evidence_sink)

        runners["sql_lexical_review"] = run_sql_source_stage
    arguments["runners"] = runners
    original_admit = arguments["admit_stage"]
    from .scanner_runtime_execution import RuntimeExecutionBindings
    runtime_admit = (getattr(original_admit, "__self__", None) is not None
        and type(original_admit.__self__) is RuntimeExecutionBindings
        and getattr(original_admit, "__func__", None) is RuntimeExecutionBindings.admit_stage)

    def rechecked_admit(stage: PlannedStage) -> bool:
        try:
            if not runtime_admit and revalidate_job() != job:
                return False
            return original_admit(stage) is True
        except Exception:
            return False

    arguments["admit_stage"] = rechecked_admit
    original_network_admit = arguments.get("admit_network_stage")
    original_network_reuse = arguments.get("admit_network_reuse")
    if original_network_reuse is not None:
        if not callable(original_network_reuse) or not callable(original_network_admit):
            return hold("current_network_reuse_admission_required")

        def rechecked_network_reuse(stage: PlannedStage, receipt: dict) -> bool:
            # Only completed saved evidence reaches this callback. No runner
            # is invoked and no new durable network request is reserved.
            try:
                return (revalidate_job() == job
                    and original_network_admit(stage) is True
                    and original_network_reuse(stage, receipt) is True
                    and revalidate_job() == job)
            except Exception:
                return False
        arguments["admit_network_reuse"] = rechecked_network_reuse
    if original_network_admit is not None:
        if (type(grant_authority) is not PrivateScannerGrantAuthority
                or grant_authority.engine is not
                   grant_authority.method_review_store.engine):
            return hold("durable_network_request_budget_authority_required")
        reserved_network_reports: set[str] = set()

        def rechecked_network_admit(stage: PlannedStage) -> bool:
            try:
                # The execution engine checks admission again after the runner
                # returns. Reuse the reservation only inside this exact tick;
                # another process or a later retry must reserve a new report
                # slot and therefore cannot silently replay an uncertain run.
                if (type(stage) is PlannedStage
                        and stage.report_id in reserved_network_reports):
                    return True
                if revalidate_job() != job:
                    return False
                if original_network_admit(stage) is not True:
                    return False
                current_grant = grant_authority.load(
                    job.intake.owner_id, job.intake.platform,
                    job.intake.program_id, job.intake.target_url)
                if (current_grant is None
                        or grant_authority.reserve_network_stage(
                            current_grant, stage) is not True):
                    return False
                reserved_network_reports.add(stage.report_id)
                return True
            except Exception:
                return False
        arguments["admit_network_stage"] = rechecked_network_admit

    if verification_dispatcher is not None:
        if verification_dispatcher.binding != binding:
            return hold("verifier_binding_does_not_match_current_job")
        arguments["verify_candidate"] = verification_dispatcher.verify_candidate
        arguments["authenticate_verification"] = (
            verification_dispatcher.authenticate_verification)
        if (arguments.get("collector_archive") is not None
                and "read_saved_verification" not in arguments):
            arguments["read_saved_verification"] = (
                verification_dispatcher.read_saved_verification)
    try:
        if evidence_configured:
            arguments.update(
                native_evidence_handoff=evidence_options["native_evidence_handoff"],
                native_evidence_key=evidence_options["native_evidence_key"],
                native_evidence_lease=evidence_options["native_evidence_lease"],
                native_evidence_verifier_id=evidence_options[
                    "native_evidence_verifier_id"],
                authorize_native_evidence_verifier=evidence_options[
                    "authorize_native_evidence_verifier"],
                verify_candidate_with_native_evidence=evidence_options[
                    "verify_candidate_with_native_evidence"])
        outcome = run_verified_scanner_workflow(
            plan, revalidate=current_plan, binding=binding, clock=now, **arguments)
    except Exception:
        return hold("scanner_verifier_workflow_held")
    platform_routes = []
    if queue_receipt_store is not None and outcome.queued_submissions:
        collector = outcome.collector_result
        if (type(collector) is not dict
                or type(collector.get("collector_sha256")) is not str):
            return hold("authenticated_collector_archive_unavailable")
        try:
            for queued in outcome.queued_submissions:
                if revalidate_job() != job:
                    return hold("current_hackerone_job_changed_before_receipt")
                saved_receipt = queue_receipt_store.put(queued,
                    job_id=job.job_id,
                    collector_sha256=collector["collector_sha256"], now=now())
                reloaded_receipt = queue_receipt_store.load(
                    queued["queue_id"], owner_id=job.intake.owner_id,
                    program_id=job.intake.program_id,
                    handoff_id=queued["handoff_id"],
                    collector_sha256=collector["collector_sha256"],
                    job_id=job.job_id, now=now())
                if (saved_receipt != reloaded_receipt
                        or revalidate_job() != job):
                    return hold("saved_queue_receipt_changed")
        except Exception:
            return hold("authenticated_queue_receipt_unavailable")
    if route_store is not None and outcome.queued_submissions:
        collector = outcome.collector_result
        if (type(collector) is not dict
                or type(collector.get("collector_sha256")) is not str):
            return hold("authenticated_collector_archive_unavailable")
        try:
            for queued in outcome.queued_submissions:
                if revalidate_job() != job:
                    return hold("current_hackerone_job_changed_before_routing")
                lookup = RouteLookup(queued["owner_id"], queued["program_id"],
                    job.job_id, queued["queue_id"], queued["handoff_id"],
                    collector["collector_sha256"])
                route = route_store.prepare(lookup, now=now())
                source = job.origin.origin
                if any(route.get(key) != value for key, value in (
                        ("job_id", job.job_id),
                        ("platform", source.platform),
                        ("platform_program_id", source.platform_program_id),
                        ("job_origin_receipt_sha256", source.origin_sha256),
                        ("queue_id", queued["queue_id"]),
                        ("handoff_id", queued["handoff_id"]))) or (
                            route.get("status") != "pending_offline"):
                    return hold("verified_report_platform_origin_mismatch")
                route_store.put(route, now=now())
                saved = route_store.load(route["route_id"],
                    owner_id=job.intake.owner_id, now=now())
                if saved != route:
                    return hold("saved_platform_route_changed")
                platform_routes.append(saved)
        except Exception:
            return hold("offline_platform_route_unavailable")

    report_review_drafts = []
    report_review_holds = []
    report_review_status = "not_configured"
    if projection_configured:
        if not outcome.queued_submissions:
            report_review_status = "no_verified_reports"
        else:
            archive_receipt = outcome.collection_archive_receipt
            collector = outcome.collector_result
            if (type(archive_receipt) is not CollectorArchiveReceipt
                    or archive_receipt.status != "stored_offline"
                    or collector is None
                    or archive_receipt.collector_sha256
                       != collector.get("collector_sha256")):
                report_review_holds.extend(
                    "authenticated_collector_archive_unavailable"
                    for _ in outcome.queued_submissions)
            else:
                for queued in outcome.queued_submissions:
                    try:
                        if revalidate_job() != job:
                            raise ScannerReportProjectionHeld(
                                "Current job changed before report projection")
                        if report_projector.queue is not arguments["submission_queue"]:
                            raise ScannerReportProjectionHeld(
                                "Projector queue differs from scanner outbox")
                        route = next((item for item in platform_routes
                                      if item.get("queue_id") == queued.get("queue_id")
                                      and item.get("handoff_id") ==
                                         queued.get("handoff_id")), None)
                        handoff = next((item for item in
                            collector.get("verified_handoffs", ())
                            if item.get("handoff_id") == queued.get("handoff_id")),
                            None)
                        if type(route) is not dict or type(handoff) is not dict:
                            raise ScannerReportProjectionHeld(
                                "Exact same-platform verified route required")
                        current_route = route_store.load(
                            route["route_id"], owner_id=job.intake.owner_id,
                            now=now())
                        if current_route != route:
                            raise ScannerReportProjectionHeld(
                                "Current same-platform route changed")
                        receipt = verification_dispatcher.read_issued_verification(
                            handoff["verification_receipt_sha256"], now=now())
                        evidence = verification_dispatcher.read_evidence_preimages(
                            receipt, now=now())
                        policy_review = load_current_program_review(job, now())
                        if (type(policy_review) is not CurrentProgramReview
                                or policy_review.program_id != job.intake.program_id
                                or policy_review.authorization !=
                                   job.intake.authorization
                                or policy_review.scope not in
                                   job.intake.authorization.scopes):
                            raise ScannerReportProjectionHeld(
                                "Current policy review differs from scanner job")

                        def authenticate_evidence(candidate_receipt, candidate_evidence):
                            return (
                                candidate_receipt == receipt
                                and candidate_evidence == evidence
                                and verification_dispatcher.authenticate_verification(
                                    candidate_receipt, now=now()) is True
                                and verification_dispatcher.read_evidence_preimages(
                                    candidate_receipt, now=now()) == candidate_evidence)

                        draft = report_projector.project(
                            queued["queue_id"],
                            report_projector.packet_sha256(queued["queue_id"]),
                            collector, frozenset({archive_receipt.collector_sha256}),
                            receipt, evidence, policy_review,
                            authenticate_verification=authenticate_evidence,
                            authenticate_current_policy=authenticate_current_policy,
                            now=now())
                        if revalidate_job() != job:
                            raise ScannerReportProjectionHeld(
                                "Current job changed during report projection")
                        if route_store.load(route["route_id"],
                                owner_id=job.intake.owner_id, now=now()) != route:
                            raise ScannerReportProjectionHeld(
                                "Current platform route changed during projection")
                        report_review_drafts.append(draft)
                    except Exception:
                        report_review_holds.append(
                            "verified_report_projection_held")
            report_review_status = (
                "ready_for_owner_review"
                if len(report_review_drafts) == len(outcome.queued_submissions)
                else "held")
    return HackerOneScannerWorkflowResult(job.job_id, job.origin, plan, outcome,
        platform_routes=tuple(platform_routes),
        report_review_drafts=tuple(report_review_drafts),
        report_review_status=report_review_status,
        report_review_holds=tuple(report_review_holds))


def run_next_hackerone_scanner_workflow(
    engine, actor: dict, *,
    method_review_store: PrivateHackerOneMethodReviewStore,
    grant_authority: PrivateScannerGrantAuthority,
    origin_root: Path, origin_key: bytes,
    artifacts: tuple[AvailableArtifact, ...],
    artifact_factory: Callable[[HackerOneScannerJob],
                               tuple[AvailableArtifact, ...]] | None = None,
    workflow_arguments: Mapping[str, object],
    route_store: OfflinePlatformRouteStore,
    run_store: PrivateHackerOneJobRunStore,
    trusted_attestations: Mapping[str, str] | None = None,
    installed_tools: Iterable[str] | None = None,
    clock: Callable[[], datetime] | None = None,
    verification_dispatcher: OfflineVerificationDispatcher | None = None,
    verification_dispatcher_factory: Callable[
        [HackerOneScannerJob], OfflineVerificationDispatcher] | None = None,
    report_projector: ScannerReportProjector | None = None,
    load_current_program_review: Callable[
        [HackerOneScannerJob, datetime], CurrentProgramReview] | None = None,
    authenticate_current_policy: Callable[[CurrentProgramReview], bool] | None = None,
    source_campaign_runner: Callable[[HackerOneScannerJob, Callable], object] | None = None,
) -> HackerOneScannerWorkflowResult | HackerOneJobSeekerHold:
    """Find one current granted job and pass it through the scanner workflow.

    The selected grant is pinned for the whole run. Revalidation reloads that
    exact job rather than silently switching targets if another grant changes
    while a scanner stage is running. An optional artifact factory receives
    that exact job and supplies its bounded local source/support inventory;
    its results still have to match the selected scopes and pinned hashes in
    campaign planning. Completion also requires the combined web/source plans
    to cover every requested policy topic; partial or unverifiable coverage
    stays held and gets no completion receipt.
    """
    if (type(route_store) is not OfflinePlatformRouteStore
            or type(run_store) is not PrivateHackerOneJobRunStore):
        return HackerOneJobSeekerHold("", "", "",
            "same_platform_route_and_job_run_stores_required", stage="job_finder")
    if (type(artifacts) is not tuple or len(artifacts) > 100
            or artifact_factory is not None
               and (not callable(artifact_factory) or artifacts != ())):
        return HackerOneJobSeekerHold("", "", "",
            "exact_job_bound_artifact_source_required", stage="scanner_artifacts")
    if clock is not None and not callable(clock):
        return HackerOneJobSeekerHold("", "", "", "current_clock_required",
                                      stage="job_finder")
    if source_campaign_runner is not None and not callable(source_campaign_runner):
        return HackerOneJobSeekerHold("", "", "",
            "source_campaign_runner_required", stage="source_scanner")
    if (verification_dispatcher_factory is not None
            and (not callable(verification_dispatcher_factory)
                 or verification_dispatcher is not None
                 or not isinstance(workflow_arguments, Mapping)
                 or any(name in workflow_arguments for name in (
                     "verify_candidate", "authenticate_verification")))):
        return HackerOneJobSeekerHold("", "", "",
            "job_specific_verification_dispatcher_required",
            stage="verifier")
    now = clock or (lambda: datetime.now(timezone.utc))
    job = find_next_hackerone_scanner_job(engine, actor,
        method_review_store=method_review_store,
        grant_authority=grant_authority, origin_root=origin_root,
        origin_key=origin_key, run_store=run_store, now=now())
    if type(job) is HackerOneJobSeekerHold:
        return job

    selected_artifacts = artifacts
    if artifact_factory is not None:
        try:
            selected_artifacts = artifact_factory(job)
        except Exception:
            return HackerOneJobSeekerHold(job.intake.owner_id,
                job.intake.program_id, job.intake.target_url,
                "job_bound_artifacts_unavailable", stage="scanner_artifacts")
        if (type(selected_artifacts) is not tuple
                or len(selected_artifacts) > 100
                or any(type(item) is not AvailableArtifact
                       for item in selected_artifacts)):
            return HackerOneJobSeekerHold(job.intake.owner_id,
                job.intake.program_id, job.intake.target_url,
                "job_bound_artifact_inventory_invalid",
                stage="scanner_artifacts")

    selected_dispatcher = verification_dispatcher
    if verification_dispatcher_factory is not None:
        try:
            selected_dispatcher = verification_dispatcher_factory(job)
        except Exception:
            return HackerOneJobSeekerHold(job.intake.owner_id,
                job.intake.program_id, job.intake.target_url,
                "job_specific_verification_dispatcher_unavailable",
                stage="verifier")
        expected_binding = CollectionBinding(job.intake.owner_id,
            job.intake.program_id,
            job.intake.authorization.authorization_id,
            job.intake.policy_sha256,
            datetime.fromtimestamp(job.intake.expires_at, timezone.utc))
        if (type(selected_dispatcher) is not OfflineVerificationDispatcher
                or selected_dispatcher.binding != expected_binding):
            return HackerOneJobSeekerHold(job.intake.owner_id,
                job.intake.program_id, job.intake.target_url,
                "job_specific_verification_dispatcher_binding_mismatch",
                stage="verifier")

    def revalidate_selected_job():
        return find_hackerone_scanner_job(engine, actor,
            job.intake.program_id, job.intake.target_url,
            method_review_store=method_review_store,
            grant_authority=grant_authority, origin_root=origin_root,
            origin_key=origin_key, now=now())

    try:
        with run_store.claim(job, now=now()):
            result = run_hackerone_scanner_workflow(job,
                revalidate_job=revalidate_selected_job,
                artifacts=selected_artifacts,
                workflow_arguments=workflow_arguments,
                trusted_attestations=trusted_attestations,
                installed_tools=installed_tools, clock=now,
                route_store=route_store,
                verification_dispatcher=selected_dispatcher,
                grant_authority=grant_authority,
                report_projector=report_projector,
                load_current_program_review=load_current_program_review,
                authenticate_current_policy=authenticate_current_policy)
            if type(result) is HackerOneJobSeekerHold:
                return result
            if result.outcome.status not in {"queued", "collected_no_verified"}:
                return result
            if source_campaign_runner is not None:
                try:
                    source_result = source_campaign_runner(
                        job, revalidate_selected_job)
                except Exception:
                    return HackerOneJobSeekerHold(job.intake.owner_id,
                        job.intake.program_id, job.intake.target_url,
                        "hackerone_source_campaign_unavailable",
                        stage="source_scanner")
                if type(source_result) is HackerOneJobSeekerHold:
                    return source_result
                from .scanner_exact_source_campaign import (
                    ExactSourceVerifiedCampaignResult,
                )
                from .scanner_workflow import ScannerWorkflowOutcome
                if type(source_result) is not ExactSourceVerifiedCampaignResult:
                    return HackerOneJobSeekerHold(job.intake.owner_id,
                        job.intake.program_id, job.intake.target_url,
                        "hackerone_source_campaign_result_invalid",
                        stage="source_scanner")
                if (type(source_result.report_review_drafts) is not tuple
                        or any(type(item) is not dict
                               for item in source_result.report_review_drafts)
                        or type(source_result.report_review_holds) is not tuple
                        or type(source_result.report_review_status) is not str
                        or source_result.report_review_status not in {
                            "not_configured", "no_verified_reports",
                            "ready_for_owner_review", "held"}
                        or type(source_result.outcome) is not ScannerWorkflowOutcome
                        or type(source_result.outcome.queued_submissions) is not tuple):
                    return HackerOneJobSeekerHold(job.intake.owner_id,
                        job.intake.program_id, job.intake.target_url,
                        "hackerone_source_report_review_result_invalid",
                        stage="source_scanner")
                source_plan = source_result.plan
                source_reports = source_result.scanner_reports
                source_outcome = source_result.outcome
                if (type(source_plan) is not CampaignPlan
                        or type(source_plan.stages) is not tuple
                        or not source_plan.stages
                        or type(source_reports) is not tuple
                        or len(source_reports) != len(source_plan.stages)
                        or type(source_outcome.tool_reports) is not tuple
                        or source_reports != source_outcome.tool_reports
                        or source_outcome.status not in {
                            "queued", "collected_no_verified"}
                        or any(type(report) is not dict
                               or report.get("status") not in {"complete", "skipped"}
                               for report in source_reports)):
                    return HackerOneJobSeekerHold(job.intake.owner_id,
                        job.intake.program_id, job.intake.target_url,
                        "hackerone_source_campaign_incomplete",
                        stage="source_scanner")
                source_drafts = source_result.report_review_drafts
                source_holds = source_result.report_review_holds
                drafts = result.report_review_drafts + source_drafts
                holds = result.report_review_holds + source_holds
                expected_reviews = (len(result.outcome.queued_submissions)
                    + len(source_result.outcome.queued_submissions))
                if expected_reviews == 0:
                    projection_configured = any(status != "not_configured"
                        for status in (result.report_review_status,
                                       source_result.report_review_status))
                    review_status = ("no_verified_reports"
                                     if projection_configured else "not_configured")
                elif len(drafts) == expected_reviews:
                    review_status = "ready_for_owner_review"
                else:
                    review_status = "held"
                    holds += ("verified_report_projection_incomplete",)
                result = replace(result, source_campaign_result=source_result,
                    report_review_drafts=drafts,
                    report_review_status=review_status,
                    report_review_holds=holds)
            try:
                coverage_status = result.coverage_status
            except Exception:
                coverage_status = "unavailable"
            if coverage_status != "complete":
                reason = ("scanner_policy_coverage_incomplete"
                    if coverage_status == "partial"
                    else "scanner_policy_coverage_unavailable")
                return HackerOneJobSeekerHold(job.intake.owner_id,
                    job.intake.program_id, job.intake.target_url,
                    reason, stage="coverage")
            expected_reviews = len(result.outcome.queued_submissions)
            if result.source_campaign_result is not None:
                expected_reviews += len(
                    result.source_campaign_result.outcome.queued_submissions)
            if expected_reviews and len(result.report_review_drafts) != expected_reviews:
                return HackerOneJobSeekerHold(job.intake.owner_id,
                    job.intake.program_id, job.intake.target_url,
                    "verified_report_review_not_ready",
                    stage="report_projection")
            try:
                run_store.record_completed(job, result, now=now())
            except HackerOneJobRunStoreHeld:
                return HackerOneJobSeekerHold(job.intake.owner_id,
                    job.intake.program_id, job.intake.target_url,
                    "job_completion_receipt_unavailable",
                    stage="job_finder")
            return result
    except HackerOneJobRunStoreHeld:
        return HackerOneJobSeekerHold(job.intake.owner_id,
            job.intake.program_id, job.intake.target_url,
            "scanner_job_already_in_progress",
            stage="job_finder")


class HackerOneScannerWorker:
    """Run one current authorized HackerOne assignment per worker tick.

    This is the runtime adapter for the job-finder → scanner → verifier path.
    It deliberately stops at the authenticated offline report-review handoff;
    the separate submitter consumes only an owner-approved one-use delivery.
    Constructing the worker requires deployment code to supply the current
    policy readers, scanner grant authority, trusted tool/evidence adapters,
    private stores, and route store. No defaults or platform credentials are
    created here.
    """

    _REQUIRED = frozenset({
        "method_review_store", "grant_authority", "origin_root", "origin_key",
        "artifacts", "workflow_arguments", "route_store", "run_store",
    })
    _OPTIONAL = frozenset({
        "trusted_attestations", "installed_tools", "clock",
        "verification_dispatcher", "verification_dispatcher_factory",
        "report_projector",
        "load_current_program_review", "authenticate_current_policy",
        "source_campaign_runner", "artifact_factory",
    })

    def __init__(self, engine, actor: dict, *, arguments: Mapping[str, object]):
        if (engine is None or type(actor) is not dict
                or actor.get("role") != "owner"
                or not _id(actor.get("id"))
                or not isinstance(arguments, Mapping)
                or not self._REQUIRED.issubset(arguments)
                or set(arguments) - (self._REQUIRED | self._OPTIONAL)):
            raise HackerOneJobSeekerHeld(
                "Exact owner and configured scanner dependencies required")
        values = dict(arguments)
        method_store = values["method_review_store"]
        grant_authority = values["grant_authority"]
        workflow_arguments = values["workflow_arguments"]
        dispatcher = values.get("verification_dispatcher")
        dispatcher_factory = values.get("verification_dispatcher_factory")
        if (dispatcher_factory is not None
                and (not callable(dispatcher_factory) or dispatcher is not None
                     or not isinstance(workflow_arguments, Mapping)
                     or any(name in workflow_arguments for name in (
                         "verify_candidate", "authenticate_verification")))):
            raise HackerOneJobSeekerHeld(
                "One job-bound verification dispatcher source required")
        workflow_required = set(_WORKFLOW_REQUIRED)
        workflow_callables = {
            "admit_stage", "checkpoint", "verify_candidate",
            "authenticate_verification", "discard_rejected",
            "quarantine_unresolved", "prepare_submission",
        }
        if dispatcher is not None:
            if type(dispatcher) is not OfflineVerificationDispatcher:
                raise HackerOneJobSeekerHeld(
                    "Exact trusted verification dispatcher required")
        if dispatcher is not None or dispatcher_factory is not None:
            workflow_required -= {
                "verify_candidate", "authenticate_verification"}
            workflow_callables -= {
                "verify_candidate", "authenticate_verification"}
        workflow_optional = {
            "admit_network_stage", "admit_reuse", "admit_network_reuse", "disposition_store",
            "queue_receipt_store",
            "assess_candidate", "collector_archive", "read_saved_verification",
            "prepare_source_verification", "prepare_verification_bundle",
            "sql_source_roots",
            "native_evidence_handoff", "native_evidence_key",
            "native_evidence_lease", "native_evidence_lease_factory",
            "native_evidence_verifier_id",
            "authorize_native_evidence_verifier",
            "verify_candidate_with_native_evidence",
        }
        if (type(method_store) is not PrivateHackerOneMethodReviewStore
                or method_store.engine is not engine
                or type(grant_authority) is not PrivateScannerGrantAuthority
                or grant_authority.engine is not engine
                or grant_authority.method_review_store is not method_store
                or not isinstance(values["origin_root"], Path)
                or not values["origin_root"].is_absolute()
                or type(values["origin_key"]) is not bytes
                or len(values["origin_key"]) != 32
                or type(values["artifacts"]) is not tuple
                or values.get("artifact_factory") is not None
                   and (not callable(values["artifact_factory"])
                        or values["artifacts"] != ())
                or not isinstance(workflow_arguments, Mapping)
                or not workflow_required.issubset(workflow_arguments)
                or set(workflow_arguments) - (_WORKFLOW_REQUIRED | workflow_optional)
                or not workflow_callables.issubset(workflow_arguments)
                or any(not callable(workflow_arguments.get(name))
                       for name in workflow_callables)
                or not isinstance(workflow_arguments.get("runners"), Mapping)
                or type(values["route_store"]) is not OfflinePlatformRouteStore
                or type(values["run_store"]) is not PrivateHackerOneJobRunStore
                or any(values.get(name) is not None and not callable(values[name])
                       for name in ("clock", "load_current_program_review",
                                    "authenticate_current_policy",
                                    "source_campaign_runner",
                                    "artifact_factory"))):
            raise HackerOneJobSeekerHeld(
                "Trusted current-job scanner dependencies required")
        self.engine = engine
        self.actor = dict(actor)
        values["workflow_arguments"] = dict(values["workflow_arguments"])
        if isinstance(values.get("trusted_attestations"), Mapping):
            values["trusted_attestations"] = dict(values["trusted_attestations"])
        installed = values.get("installed_tools")
        if installed is not None:
            if isinstance(installed, (str, bytes)) or not isinstance(installed, Iterable):
                raise HackerOneJobSeekerHeld(
                    "Reusable installed-tool inventory required")
            try:
                installed = tuple(installed)
            except (TypeError, ValueError) as exc:
                raise HackerOneJobSeekerHeld(
                    "Reusable installed-tool inventory required") from exc
            if len(installed) > 128:
                raise HackerOneJobSeekerHeld(
                    "Installed-tool inventory exceeds the worker limit")
            values["installed_tools"] = installed
        self.arguments = values

    def run_once(self) -> HackerOneScannerWorkflowResult | HackerOneJobSeekerHold:
        """Select and process at most one current scanner-granted job."""
        return run_next_hackerone_scanner_workflow(
            self.engine, self.actor, **self.arguments)
