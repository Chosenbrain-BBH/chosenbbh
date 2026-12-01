"""Reload exact current collector and proof sources for pending routes.

This adapter is read-only. It rebuilds the originating job and scanner plan,
then asks the private collector archive to reauthenticate every saved report
and verifier proof. A route digest is only a lookup key; it is never treated as
evidence by itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from contextlib import contextmanager
from contextvars import ContextVar
import copy
import threading
import asyncio
from datetime import datetime, timezone
import re
from typing import Callable

from .scanner_campaign_execution import PrivateToolReportStore
from .scanner_campaign_plan import CampaignPlan
from .scanner_collector import CollectionBinding, IndependentVerificationReceipt
from .scanner_collector_archive import ScannerCollectorArchive
from .scanner_hackerone_job_seeker import HackerOneScannerJob
from .scanner_campaign_plan import PlannedStage
from .scanner_report_projection import EvidencePreimages
from .scanner_platform_route_store import (
    CollectorSource, RouteLookup, VerificationSource,
)
from .scanner_verification_dispatch import OfflineVerificationDispatcher


_SHA = re.compile(r"[0-9a-f]{64}\Z")


def _execution_owner():
    try:
        task = asyncio.current_task()
    except RuntimeError:
        task = None
    return threading.get_ident(), task


class CurrentCampaignReaderHeld(ValueError):
    """Current job, plan, archive, or verifier proof could not be reloaded."""


@dataclass(frozen=True)
class CurrentCampaignSources:
    collector: CollectorSource
    verification: VerificationSource
    job: HackerOneScannerJob = field(repr=False)
    binding: CollectionBinding = field(repr=False)
    plan: CampaignPlan = field(repr=False)
    stage: PlannedStage = field(repr=False)
    report: dict = field(repr=False)
    receipt: IndependentVerificationReceipt


@dataclass(frozen=True)
class CurrentVerifiedEvidence:
    collector: CollectorSource
    verification: VerificationSource
    receipt: IndependentVerificationReceipt
    evidence: EvidencePreimages = field(repr=False)


@dataclass(frozen=True)
class CurrentHackerOneCollectorArchiveReader:
    """Expose current archive and proof reads to ``OfflinePlatformRouteStore``.

    ``load_current_job`` must rebuild the retained, currently granted job for
    the exact route lookup. ``load_current_plan`` must reread the job's current
    artifacts, installed-tool inventory, attestations, and policy focus. The
    callbacks are required because those source records are not stored in the
    collector archive. Neither callback may derive authority from the route.
    """

    archive: ScannerCollectorArchive
    report_store: PrivateToolReportStore
    load_current_job: Callable[[RouteLookup, datetime], HackerOneScannerJob]
    load_current_plan: Callable[[HackerOneScannerJob, datetime], CampaignPlan]
    dispatcher_factory: Callable[
        [HackerOneScannerJob, CollectionBinding], OfflineVerificationDispatcher]
    clock: Callable[[], datetime] | None = None

    _authentication_state: object = field(default_factory=lambda:
        ContextVar("scanner_current_source_scope", default=None),
        init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if (type(self.archive) is not ScannerCollectorArchive
                or type(self.report_store) is not PrivateToolReportStore
                or not all(callable(item) for item in (
                    self.load_current_job, self.load_current_plan,
                    self.dispatcher_factory))
                or self.clock is not None and not callable(self.clock)):
            raise CurrentCampaignReaderHeld(
                "Current job, plan, archive, report, and verifier readers required")

    def _now(self) -> datetime:
        current = (datetime.now(timezone.utc) if self.clock is None
                   else self.clock())
        if (type(current) is not datetime or current.tzinfo is None
                or current.utcoffset() is None
                or current.utcoffset().total_seconds() != 0):
            raise CurrentCampaignReaderHeld("Current UTC route clock required")
        return current

    @staticmethod
    def _lookup(value: object) -> RouteLookup:
        if (type(value) is not RouteLookup
                or any(type(getattr(value, name)) is not str
                       or not getattr(value, name)
                       or len(getattr(value, name)) > 128
                       for name in ("owner_id", "program_id", "job_id"))
                or any(type(getattr(value, name)) is not str
                       or _SHA.fullmatch(getattr(value, name)) is None
                       for name in ("queue_id", "handoff_id",
                                    "collector_sha256"))):
            raise CurrentCampaignReaderHeld("Exact route source lookup required")
        return value

    def _campaign(self, lookup: RouteLookup, current: datetime):
        try:
            job = self.load_current_job(lookup, current)
            if (type(job) is not HackerOneScannerJob
                    or job.planning_only is not True
                    or job.job_id != lookup.job_id
                    or job.intake.owner_id != lookup.owner_id
                    or job.intake.program_id != lookup.program_id):
                raise CurrentCampaignReaderHeld(
                    "Current granted HackerOne job differs from route")
            binding = CollectionBinding(job.intake.owner_id,
                job.intake.program_id,
                job.intake.authorization.authorization_id,
                job.intake.policy_sha256,
                datetime.fromtimestamp(job.intake.expires_at, timezone.utc))
            plan = self.load_current_plan(job, current)
            if (type(plan) is not CampaignPlan
                    or plan.planning_only is not True
                    or plan.owner_id != binding.owner_id
                    or plan.authorization_id != binding.authorization_id
                    or plan.policy_sha256 != binding.policy_sha256
                    or plan.expires_at != int(binding.expires_at.timestamp())):
                raise CurrentCampaignReaderHeld(
                    "Current campaign plan differs from its job grant")
            dispatcher = self.dispatcher_factory(job, binding)
            if (type(dispatcher) is not OfflineVerificationDispatcher
                    or dispatcher.binding != binding):
                raise CurrentCampaignReaderHeld(
                    "Independent verifier differs from current job binding")
            return job, binding, plan, dispatcher
        except CurrentCampaignReaderHeld:
            raise
        except Exception as exc:
            raise CurrentCampaignReaderHeld(
                "Current job, plan, or verifier source unavailable") from exc

    @contextmanager
    def authentication_scope(self):
        """Deduplicate one nested read-only authentication, then freshly fence it.

        No authorization is cached between operations. Each exact campaign is
        independently reloaded on scope exit, including evidence when read.
        A failed final fence prevents a caller from receiving authenticated
        results; store writes occur only after their authentication returns.
        """
        active = self._authentication_state.get()
        if active is not None and active["owner"] == _execution_owner():
            try:
                yield
            except BaseException:
                active["failed"] = True
                raise
            return
        state = {"owner": _execution_owner(), "sources": {},
                 "evidence": {}, "deadlines": [], "failed": False}
        token = self._authentication_state.set(state)
        try:
            yield
            if state["failed"]:
                raise CurrentCampaignReaderHeld("Nested authentication failed")
            # Clear the scope during the final reads: no nested operation may
            # accidentally authenticate itself from the snapshot being fenced.
            self._authentication_state.set(None)
            for lookup, original in state["sources"].items():
                fresh = self._read_uncached(lookup)
                if fresh != original:
                    raise CurrentCampaignReaderHeld("Current campaign changed during authentication")
                if lookup in state["evidence"]:
                    evidence = self._read_evidence_from_sources(lookup, fresh)
                    if evidence != state["evidence"][lookup]:
                        raise CurrentCampaignReaderHeld("Current proof evidence changed during authentication")
            if any(self._now() >= expiry for expiry in state["deadlines"]):
                raise CurrentCampaignReaderHeld("Grant or route expired during authentication")
        finally:
            self._authentication_state.reset(token)

    def require_current_deadline(self, expiry):
        """Recheck authenticated grant/route expiry after the fresh final read."""
        if (type(expiry) is not datetime or expiry.tzinfo is None
                or expiry.utcoffset() is None or self._now() >= expiry):
            raise CurrentCampaignReaderHeld("Current grant or route deadline required")
        state = self._scope_state()
        if state is not None:
            state["deadlines"].append(expiry)

    def require_write_boundary(self):
        """A store write cannot be nested in a still-unfenced read scope."""
        if self._scope_state() is not None:
            raise CurrentCampaignReaderHeld("Persistence cannot precede the outer current-source fence")

    def _scope_state(self):
        state = self._authentication_state.get()
        return state if state is not None and state["owner"] == _execution_owner() else None

    def _read(self, value: RouteLookup) -> CurrentCampaignSources:
        lookup = self._lookup(value)
        state = self._scope_state()
        if state is None:
            return self._read_uncached(lookup)
        if lookup not in state["sources"]:
            if len(state["sources"]) >= 16:
                raise CurrentCampaignReaderHeld("Authentication scope exceeds campaign bound")
            state["sources"][lookup] = copy.deepcopy(self._read_uncached(lookup))
        # Never expose mutable dictionaries retained for the final comparison.
        return copy.deepcopy(state["sources"][lookup])

    def _read_uncached(self, value: RouteLookup) -> CurrentCampaignSources:
        lookup = self._lookup(value)
        current = self._now()
        job, binding, plan, _dispatcher = self._campaign(lookup, current)

        def revalidate_plan() -> CampaignPlan:
            moment = self._now()
            fresh_job, fresh_binding, fresh_plan, _ = self._campaign(
                lookup, moment)
            if fresh_job != job or fresh_binding != binding:
                raise CurrentCampaignReaderHeld(
                    "Current job or scanner authorization changed")
            return fresh_plan

        def current_dispatcher() -> tuple[
                OfflineVerificationDispatcher, datetime]:
            """Rebuild verifier authority for each archived-proof operation.

            A dispatcher captured before archive loading is only a snapshot.
            The provider may rotate its pinned verifier or proof readers while
            a saved archive is being reloaded, so each proof read and
            authentication must use a freshly resolved current dispatcher.
            """
            moment = self._now()
            fresh_job, fresh_binding, fresh_plan, dispatcher_now = (
                self._campaign(lookup, moment))
            if (fresh_job != job or fresh_binding != binding
                    or fresh_plan != plan):
                raise CurrentCampaignReaderHeld(
                    "Current job, plan, or verifier binding changed")
            return dispatcher_now, moment

        def read_saved(stage, report, candidate):
            current, moment = current_dispatcher()
            return current.read_saved_verification(
                stage, report, candidate, now=moment)

        def authenticate(receipt: IndependentVerificationReceipt) -> bool:
            current, moment = current_dispatcher()
            return current.authenticate_verification(receipt, now=moment)

        try:
            collector, proofs = self.archive.load(
                lookup.collector_sha256, plan=plan, binding=binding,
                report_store=self.report_store,
                revalidate_plan=revalidate_plan,
                verify_candidate=read_saved,
                authenticate_verification=authenticate, now=current)
        except Exception as exc:
            raise CurrentCampaignReaderHeld(
                "Current archived reports or signed proofs differ") from exc

        if (revalidate_plan() != plan
                or self.load_current_job(lookup, self._now()) != job):
            raise CurrentCampaignReaderHeld(
                "Current job or campaign changed during archive reload")
        if (type(collector) is not dict
                or collector.get("collector_sha256") != lookup.collector_sha256
                or collector.get("owner_id") != lookup.owner_id
                or collector.get("program_id") != lookup.program_id
                or collector.get("authorization_id") != binding.authorization_id
                or collector.get("policy_sha256") != binding.policy_sha256
                or type(proofs) is not tuple
                or any(type(item) is not IndependentVerificationReceipt
                       for item in proofs)):
            raise CurrentCampaignReaderHeld(
                "Archived collector differs from current route identity")
        handoffs = [item for item in collector.get("verified_handoffs", [])
                    if type(item) is dict
                    and item.get("handoff_id") == lookup.handoff_id]
        if len(handoffs) != 1:
            raise CurrentCampaignReaderHeld(
                "Route handoff is absent or ambiguous in current collector")
        proof_sha = handoffs[0].get("verification_receipt_sha256")
        matches = [item for item in proofs if item.receipt_sha256 == proof_sha]
        if (type(proof_sha) is not str or _SHA.fullmatch(proof_sha) is None
                or len(matches) != 1):
            raise CurrentCampaignReaderHeld(
                "Route handoff lacks its exact authenticated verifier proof")
        report_matches = []
        for stage in plan.stages:
            if stage.report_id != matches[0].tool_report_id:
                continue
            saved_report = self.report_store.load(stage)
            if (saved_report.get("report_id") == matches[0].tool_report_id
                    and saved_report.get("receipt_sha256") ==
                       matches[0].scanner_receipt_sha256):
                report_matches.append((stage, saved_report))
        if len(report_matches) != 1:
            raise CurrentCampaignReaderHeld(
                "Verified proof has no unique current scanner report")
        stage, report = report_matches[0]
        return CurrentCampaignSources(
            CollectorSource(collector,
                frozenset({lookup.collector_sha256})),
            VerificationSource(frozenset({proof_sha})),
            job, binding, plan, stage, report, matches[0])

    def read_collector(self, lookup: RouteLookup) -> CollectorSource:
        return self._read(lookup).collector

    def read_verification(self, lookup: RouteLookup) -> VerificationSource:
        return self._read(lookup).verification

    @staticmethod
    def _store_lookup(value) -> RouteLookup:
        """Convert exact persisted grant/queue identities, never infer fields.

        These stores have distinct lookup types and field ordering. Missing
        job or collector identity is not sufficient to reload current sources.
        Route identity validation remains centralized in the strict reader.
        """
        from .scanner_submission_grant_store import GrantLookup
        from .scanner_queue_receipt_store import QueueLookup
        if type(value) not in (GrantLookup, QueueLookup):
            raise CurrentCampaignReaderHeld("Exact grant or queue lookup required")
        return CurrentHackerOneCollectorArchiveReader._lookup(RouteLookup(
            owner_id=value.owner_id, program_id=value.program_id,
            job_id=value.job_id, queue_id=value.queue_id,
            handoff_id=value.handoff_id, collector_sha256=value.collector_sha256))

    def read_store_collector(self, lookup) -> CollectorSource:
        return self.read_collector(self._store_lookup(lookup))

    def read_store_verification(self, lookup) -> VerificationSource:
        return self.read_verification(self._store_lookup(lookup))

    def read_verified_evidence(self, lookup: RouteLookup) -> CurrentVerifiedEvidence:
        """Read the exact current proof and its protected evidence after restart."""
        lookup = self._lookup(lookup)
        state = self._scope_state()
        if state is not None and lookup in state["evidence"]:
            return copy.deepcopy(state["evidence"][lookup])
        sources = self._read(lookup)
        result = self._read_evidence_from_sources(lookup, sources)
        if state is not None:
            state["evidence"][lookup] = copy.deepcopy(result)
        return result

    def _read_evidence_from_sources(self, lookup, sources):
        moment = self._now()
        job, binding, plan, dispatcher = self._campaign(lookup, moment)
        if (job != sources.job or binding != sources.binding
                or plan != sources.plan):
            raise CurrentCampaignReaderHeld(
                "Current campaign changed before evidence read")
        try:
            receipt = dispatcher.read_saved_verification(
                sources.stage, sources.report,
                sources.receipt.candidate_id, now=moment)
            if receipt != sources.receipt:
                raise CurrentCampaignReaderHeld(
                    "Saved verifier receipt changed before evidence read")
            evidence = dispatcher.read_saved_evidence_preimages(
                sources.stage, sources.report,
                sources.receipt.candidate_id, receipt, now=moment)
            latest = self._now()
            fresh_job, fresh_binding, fresh_plan, fresh_dispatcher = self._campaign(
                lookup, latest)
            if (fresh_job != job or fresh_binding != binding
                    or fresh_plan != plan
                    or fresh_dispatcher.read_saved_verification(
                        sources.stage, sources.report,
                        sources.receipt.candidate_id, now=latest) != receipt):
                raise CurrentCampaignReaderHeld(
                    "Current verifier evidence changed during read")
        except CurrentCampaignReaderHeld:
            raise
        except Exception as exc:
            raise CurrentCampaignReaderHeld(
                "Current independent verifier evidence unavailable") from exc
        return CurrentVerifiedEvidence(sources.collector,
            sources.verification, receipt, evidence)
