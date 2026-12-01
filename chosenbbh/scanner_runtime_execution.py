"""Package-owned current-job readers and bounded captured-page execution.

A configured artifact is not a grant. Every stage is rebuilt from current
owner policy before and after execution. Network access remains disabled
unless an explicit protected runtime configuration enables its admission;
the job worker separately reserves the existing durable request budget.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import select

from .scanner_campaign_plan import CampaignPlan, PlannedStage
from .scanner_collector import CollectionBinding
from .scanner_hackerone_job_seeker import (
    HackerOneScannerJob, find_hackerone_scanner_job, plan_hackerone_scanner_job,
)
from .scanner_runtime import ScannerRuntimeConfigurationError
from .scanner_captured_web_stage import (
    captured_web_stage_attestation_sha256, run_captured_web_page_stage,
)


class RuntimeExecutionHeld(ValueError):
    """Current owner, grant, capture or executable stage is unavailable."""


class RuntimeExecutionBindings:
    def __init__(self, engine, core, *, origin_root: Path, origin_key: bytes,
                 captured_pages: dict[str, Path], network_enabled: bool = False,
                 clock=None):
        if (type(captured_pages) is not dict or len(captured_pages) > 100
                or type(network_enabled) is not bool
                or any(type(target) is not str or not isinstance(path, Path)
                       or not path.is_absolute() for target, path in captured_pages.items())):
            raise ScannerRuntimeConfigurationError("Exact bounded capture inventory required")
        self.engine, self.core = engine, core
        self.origin_root, self.origin_key = origin_root, origin_key
        self.captured_pages = dict(captured_pages)
        self.network_enabled = network_enabled
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.trusted_attestations = {
            "captured_web_page": captured_web_stage_attestation_sha256()}
        self.installed_tools = ()
        self.verifier = None

    def checkpoint(self):
        from .database import users, operation_controls
        with self.engine.connect() as conn:
            actor = conn.execute(select(users).where(
                users.c.id == self.core.owner_actor["id"])).mappings().first()
            control = conn.execute(select(operation_controls).where(
                operation_controls.c.owner_id == self.core.owner_actor["id"])).mappings().first()
        if (actor is None or actor["role"] != "owner" or not actor["active"]
                or control is None or control["paused"]):
            raise RuntimeExecutionHeld("Active unpaused owner required")

    def current_jobs(self, current):
        self.checkpoint()
        jobs = []
        grants = self.core.grant_authority.current_grants(self.core.owner_actor["id"])
        if type(grants) is not tuple or len(grants) > 100:
            raise RuntimeExecutionHeld("Bounded current scanner grants required")
        for grant in grants:
            if grant.platform != "hackerone":
                continue
            job = find_hackerone_scanner_job(self.engine, self.core.owner_actor,
                grant.program_id, grant.target_url,
                method_review_store=self.core.method_review_store,
                grant_authority=self.core.grant_authority,
                origin_root=self.origin_root, origin_key=self.origin_key, now=current)
            if type(job) is HackerOneScannerJob:
                jobs.append(job)
        return tuple(jobs)

    def revalidate_job(self, job, current=None):
        current = self.clock() if current is None else current
        # A known job supplies lookup coordinates, not authority. Rebuild that
        # exact job from all current grant/policy/origin sources instead of
        # rediscovering and revalidating every unrelated owner grant.
        self.checkpoint()
        if (type(job) is not HackerOneScannerJob
                or job.intake.owner_id != self.core.owner_actor["id"]):
            raise RuntimeExecutionHeld("Exact owned scanner job required")
        rebuilt = find_hackerone_scanner_job(self.engine, self.core.owner_actor,
            job.intake.program_id, job.intake.target_url,
            method_review_store=self.core.method_review_store,
            grant_authority=self.core.grant_authority,
            origin_root=self.origin_root, origin_key=self.origin_key, now=current)
        if type(rebuilt) is not HackerOneScannerJob or rebuilt != job:
            raise RuntimeExecutionHeld("Current scanner job changed")
        return rebuilt

    def load_current_job(self, lookup, current):
        from .scanner_job_origin_store import HackerOneJobOriginStore
        from .scanner_platform_route_store import RouteLookup
        self.checkpoint()
        if (type(lookup) is not RouteLookup
                or lookup.owner_id != self.core.owner_actor["id"]
                or type(self.core.origin_store) is not HackerOneJobOriginStore):
            raise RuntimeExecutionHeld("Exact owned route lookup required")
        try:
            target = self.core.origin_store.read_target_locator(lookup.job_id,
                owner_id=lookup.owner_id, program_id=lookup.program_id)
            job = find_hackerone_scanner_job(self.engine, self.core.owner_actor,
                lookup.program_id, target,
                method_review_store=self.core.method_review_store,
                grant_authority=self.core.grant_authority,
                origin_root=self.origin_root, origin_key=self.origin_key, now=current)
        except Exception as exc:
            raise RuntimeExecutionHeld("Exact current route job unavailable") from exc
        if (type(job) is not HackerOneScannerJob or job.job_id != lookup.job_id
                or job.intake.owner_id != lookup.owner_id
                or job.intake.program_id != lookup.program_id):
            raise RuntimeExecutionHeld("Exact current route job unavailable")
        return job

    def _plan_after_current_job(self, job, current):
        """Build a plan around one already-current job and recheck at the end.

        ``plan_hackerone_scanner_job`` checks its callback before and after its
        pure planning work.  The caller has just rebuilt the exact job from the
        current policy, grant, and opportunity stores, so repeating that same
        expensive rebuild for the first callback adds no new boundary.  Keep
        the second callback live so a change during planning still holds the
        stage.
        """
        first_check = True

        def revalidate():
            nonlocal first_check
            if first_check:
                first_check = False
                return job
            return self.revalidate_job(job, current)

        plan = plan_hackerone_scanner_job(job,
            revalidate=revalidate, artifacts=(),
            trusted_attestations=self.trusted_attestations,
            installed_tools=self.installed_tools, now=current)
        if type(plan) is not CampaignPlan:
            raise RuntimeExecutionHeld("Current executable plan unavailable")
        return plan

    def load_current_plan(self, job, current):
        current_job = self.revalidate_job(job, current)
        return self._plan_after_current_job(current_job, current)

    def job_for_stage(self, stage):
        if type(stage) is not PlannedStage:
            raise RuntimeExecutionHeld("Exact current stage required")
        self.checkpoint()
        if stage.owner_id != self.core.owner_actor["id"]:
            raise RuntimeExecutionHeld("Stage owner differs")
        matches = []
        current = self.clock()
        grants = self.core.grant_authority.current_grants(stage.owner_id)
        if type(grants) is not tuple or len(grants) > 100:
            raise RuntimeExecutionHeld("Bounded current scanner grants required")
        for grant in grants:
            if (grant.platform != "hackerone"
                    or grant.authorization.authorization_id != stage.authorization_id
                    or grant.authorization.owner_id != stage.owner_id
                    or grant.authorization.policy_sha256 != stage.policy_sha256):
                continue
            job = find_hackerone_scanner_job(self.engine, self.core.owner_actor,
                grant.program_id, grant.target_url,
                method_review_store=self.core.method_review_store,
                grant_authority=self.core.grant_authority,
                origin_root=self.origin_root, origin_key=self.origin_key, now=current)
            if type(job) is not HackerOneScannerJob:
                continue
            auth = job.intake.authorization
            if (auth.authorization_id != stage.authorization_id
                    or auth.owner_id != stage.owner_id
                    or auth.policy_sha256 != stage.policy_sha256):
                continue
            plan = self._plan_after_current_job(job, current)
            if stage in plan.stages and stage.runnable:
                matches.append(job)
        if len(matches) != 1:
            raise RuntimeExecutionHeld("Stage does not match one current job")
        return matches[0]

    def admit_stage(self, stage):
        self.job_for_stage(stage)
        return ((stage.tool_id == "captured_web_page"
                 and stage.target in self.captured_pages)
                or (stage.tool_id == "client_side_auth_review" and self.network_enabled))

    def admit_network_stage(self, stage):
        return (self.network_enabled and stage.tool_id == "client_side_auth_review"
                and self.admit_stage(stage))

    def run_capture(self, stage):
        job = self.job_for_stage(stage)
        if self.verifier is None or stage.target not in self.captured_pages:
            raise RuntimeExecutionHeld("Configured capture and verifier required")
        scopes = [scope for scope in job.intake.authorization.scopes
            if scope.kind == stage.kind and scope.target == stage.target]
        if len(scopes) != 1:
            raise RuntimeExecutionHeld("Exact reviewed capture scope required")
        def checkpoint():
            self.revalidate_job(job)
        result = run_captured_web_page_stage(stage, reviewed_scope=scopes[0],
            capture_path=self.captured_pages[stage.target],
            report_root=self.core.tool_report_store.root, checkpoint=checkpoint)
        binding = CollectionBinding(job.intake.owner_id, job.intake.program_id,
            job.intake.authorization.authorization_id, job.intake.policy_sha256,
            datetime.fromtimestamp(job.intake.expires_at, timezone.utc))
        now = int(self.clock().timestamp())
        lease = self.verifier.native_evidence_lease_factory(binding, now)
        for candidate in result.candidate_ids:
            self.core.native_evidence_handoff.capture_candidate(stage,
                scanner_report_sha256=result.native_report_sha256,
                candidate_id=candidate, native_report=result.redacted_native_report,
                binding=binding, lease=lease, key=self.core.native_evidence_key, now=now)
        checkpoint()
        return result

    @staticmethod
    def require_disposition_store(_candidate):
        raise RuntimeExecutionHeld("Concrete disposition store must handle all decisions")
