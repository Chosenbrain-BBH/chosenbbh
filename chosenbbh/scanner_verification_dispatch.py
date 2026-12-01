"""Offline routing from checked scanner leads to independent proof stores.

Routes are installed by trusted application code, never read from a scanner
report or model advisory. Fixture adapters cover signed local/web fixtures;
the controlled-web adapter accepts only an owner-signed, exact-bound proof and
an independently signed transcript. Other tool/evidence pairs hold with an
explicit missing-adapter error. The campaign workflow records a missing route
as unresolved after handing the saved raw report to the verifier; other
verification errors still hold the workflow.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from types import MappingProxyType
from typing import Callable

from .scanner_campaign_execution import (
    CampaignExecutionDenied, _validate_saved_receipt,
)
from .scanner_campaign_plan import CampaignPlan, PlannedStage
from .scanner_collector import (
    MAX_CANDIDATES, CollectionBinding, IndependentVerificationReceipt,
    ScannerCollectionDenied, _checked_verification,
    verification_receipt_digest,
)
from .scanner_report_projection import EvidencePreimages
from .scanner_offline_verifier import (
    OfflineVerificationDenied, OwnerOnlyVerificationStore,
)
from .scanner_source_proof_dispatch import (
    SIGNED_SOURCE_SUITE_PROOF, SOURCE_SUITE_TOOLS,
    SourceSuiteSignedProofProvider,
)
from .scanner_web_proof_store import (
    FIXTURE_TOOL, SignedWebFixtureProofStore, WebFixtureProofHeld,
)
from .owned_controlled_web_proof import (
    ControlledWebProofGrant, ControlledWebProofHeld,
    ControlledWebTranscript, OneUseProofNonceStore,
    TrustedCandidateValueBinding, controlled_web_evidence_preimages,
    decide_controlled_web_proof,
    reauthenticate_consumed_controlled_web_proof,
)


MAX_ROUTES = 64
SIGNED_WEB_FIXTURE = "signed_web_fixture"
SIGNED_LOCAL_FIXTURE = "signed_local_fixture"
CONTROLLED_WEB_PROOF = "controlled_web_proof"
_CONTROLLED_WEB_TOOLS = frozenset({"client_side_auth_review", FIXTURE_TOOL})


class VerificationDispatchHeld(ValueError):
    """An exact binding, authenticated proof, or trusted route was unavailable."""


class MissingVerificationAdapter(VerificationDispatchHeld):
    """No independently authenticated adapter exists for this tool/evidence."""


@dataclass(frozen=True)
class SignedWebFixtureProvider:
    """Only the pinned, synthetic .test web fixture can issue this proof."""

    store: SignedWebFixtureProofStore

    def load_authenticated(
        self, stage: PlannedStage, report: dict, binding: CollectionBinding,
        candidate_id: str, *, now: datetime,
    ) -> tuple[IndependentVerificationReceipt, str] | None:
        if type(self.store) is not SignedWebFixtureProofStore:
            raise VerificationDispatchHeld("Pinned signed web proof store required")
        try:
            directory = self.store._directory()
        except WebFixtureProofHeld as exc:
            raise VerificationDispatchHeld("Private web proof store unavailable") from exc
        try:
            try:
                # A dangling symlink is present and will fail the store's
                # no-follow authentication; only ENOENT means no proof yet.
                os.stat(candidate_id + ".json", dir_fd=directory,
                        follow_symlinks=False)
            except FileNotFoundError:
                return None
        except OSError as exc:
            raise VerificationDispatchHeld("Private web proof lookup failed") from exc
        finally:
            os.close(directory)
        try:
            return self.store.load_authenticated(
                stage, report, binding, candidate_id, now=now)
        except WebFixtureProofHeld as exc:
            raise VerificationDispatchHeld(
                "Authenticated signed web fixture proof unavailable") from exc


@dataclass(frozen=True)
class SignedLocalFixtureProvider:
    """Resolve a saved signed fixture receipt and verify its owner-only MAC.

    ``receipt_lookup`` is a private lookup only. It cannot create trust: the
    separate fixture store must authenticate the exact returned receipt.
    ``trust_key`` is a local fixture-store key, not an account credential.
    """

    store: OwnerOnlyVerificationStore
    receipt_lookup: Callable[[str], IndependentVerificationReceipt | None]
    trust_key: bytes

    def load_authenticated(
        self, stage: PlannedStage, report: dict, binding: CollectionBinding,
        candidate_id: str, *, now: datetime,
    ) -> tuple[IndependentVerificationReceipt, str] | None:
        if (type(self.store) is not OwnerOnlyVerificationStore
                or not callable(self.receipt_lookup)
                or type(self.trust_key) is not bytes
                or len(self.trust_key) < 32):
            raise VerificationDispatchHeld("Pinned local fixture store required")
        try:
            receipt = self.receipt_lookup(candidate_id)
            if receipt is None:
                return None
            if (type(receipt) is not IndependentVerificationReceipt
                    or self.store.authenticate(receipt,
                                               trust_key=self.trust_key) is not True):
                raise VerificationDispatchHeld(
                    "Authenticated signed local fixture proof unavailable")
        except OfflineVerificationDenied as exc:
            raise VerificationDispatchHeld(
                "Authenticated signed local fixture proof unavailable") from exc
        except VerificationDispatchHeld:
            raise
        except (OSError, ValueError, TypeError) as exc:
            raise VerificationDispatchHeld(
                "Private local fixture proof lookup failed") from exc
        return receipt, receipt.receipt_sha256


@dataclass(frozen=True)
class ControlledWebProofMaterial:
    """Owner-granted proof and independent transcript for one exact lead."""

    grant: ControlledWebProofGrant
    grant_signature: bytes
    transcript: ControlledWebTranscript
    transcript_signature: bytes
    candidate_binding: TrustedCandidateValueBinding


@dataclass(frozen=True)
class ControlledWebProofProvider:
    """Load signed controlled-web evidence without making network requests.

    ``proof_lookup`` is a private read-only store adapter. The owner grant
    bounds the exact candidate, target, request shape, and five-or-fewer
    observations. A durable nonce ledger prevents reuse; subsequent reads
    reauthenticate the same proof against the consumed receipt digest.
    """

    proof_lookup: Callable[
        [PlannedStage, dict, CollectionBinding, str],
        ControlledWebProofMaterial | None]
    nonce_store: OneUseProofNonceStore
    pinned_owner_public_key: bytes
    pinned_verifier_public_key: bytes
    pinned_verifier_id: str
    require_consumed_nonce: bool = False

    def load_authenticated(
        self, stage: PlannedStage, report: dict, binding: CollectionBinding,
        candidate_id: str, *, now: datetime,
    ) -> tuple[IndependentVerificationReceipt, str] | None:
        if (not callable(self.proof_lookup)
                or type(self.nonce_store) is not OneUseProofNonceStore
                or type(self.pinned_owner_public_key) is not bytes
                or len(self.pinned_owner_public_key) != 32
                or type(self.pinned_verifier_public_key) is not bytes
                or len(self.pinned_verifier_public_key) != 32
                or self.pinned_owner_public_key == self.pinned_verifier_public_key
                or type(self.pinned_verifier_id) is not str
                or not self.pinned_verifier_id
                or type(self.require_consumed_nonce) is not bool):
            raise VerificationDispatchHeld("Pinned controlled-web proof trust required")
        try:
            material = self.proof_lookup(stage, report, binding, candidate_id)
            if material is None:
                return None
            if (type(material) is not ControlledWebProofMaterial
                    or type(material.grant) is not ControlledWebProofGrant
                    or type(material.grant_signature) is not bytes
                    or type(material.transcript) is not ControlledWebTranscript
                    or type(material.transcript_signature) is not bytes
                    or type(material.candidate_binding) is not
                       TrustedCandidateValueBinding):
                raise VerificationDispatchHeld(
                    "Typed private controlled-web proof required")
            grant = material.grant
            consumed = self.nonce_store.consumed_receipt(grant.nonce)
            if self.require_consumed_nonce and consumed is None:
                raise VerificationDispatchHeld(
                    "Controlled-web proof nonce was not previously consumed")
            decide = (reauthenticate_consumed_controlled_web_proof
                      if consumed is not None else decide_controlled_web_proof)
            loaded = decide(stage, report, binding, grant,
                material.grant_signature, material.transcript,
                material.transcript_signature,
                trusted_candidate_binding=material.candidate_binding,
                pinned_owner_public_key=self.pinned_owner_public_key,
                pinned_verifier_public_key=self.pinned_verifier_public_key,
                pinned_verifier_id=self.pinned_verifier_id,
                nonce_store=self.nonce_store, now=now)
            if consumed is not None and loaded[1] != consumed:
                raise VerificationDispatchHeld(
                    "Consumed controlled-web proof digest changed")
            return loaded
        except VerificationDispatchHeld:
            raise
        except ControlledWebProofHeld as exc:
            raise VerificationDispatchHeld(
                "Authenticated controlled-web proof unavailable") from exc
        except (OSError, ValueError, TypeError) as exc:
            raise VerificationDispatchHeld(
                "Private controlled-web proof lookup failed") from exc

    def load_evidence_preimages(
        self, stage: PlannedStage, report: dict, binding: CollectionBinding,
        candidate_id: str, receipt: IndependentVerificationReceipt, *,
        now: datetime,
    ) -> EvidencePreimages:
        """Return only transcript-derived evidence bound to a current verdict."""
        if type(receipt) is not IndependentVerificationReceipt:
            raise VerificationDispatchHeld("Exact controlled-web verdict required")
        loaded = self.load_authenticated(stage, report, binding, candidate_id,
                                        now=now)
        if loaded != (receipt, receipt.receipt_sha256):
            raise VerificationDispatchHeld("Current controlled-web proof required")
        try:
            material = self.proof_lookup(stage, report, binding, candidate_id)
            if type(material) is not ControlledWebProofMaterial:
                raise VerificationDispatchHeld(
                    "Private controlled-web evidence unavailable")
            payloads = controlled_web_evidence_preimages(
                material.grant, material.transcript, receipt)
            if payloads is None:
                raise MissingVerificationAdapter(
                    "Only verified controlled-web proof has report evidence")
            evidence = EvidencePreimages(*payloads)
        except VerificationDispatchHeld:
            raise
        except ControlledWebProofHeld as exc:
            raise VerificationDispatchHeld(
                "Authenticated controlled-web report evidence unavailable") from exc
        except (OSError, ValueError, TypeError) as exc:
            raise VerificationDispatchHeld(
                "Private controlled-web evidence lookup failed") from exc
        if self.load_authenticated(stage, report, binding, candidate_id,
                                   now=now) != loaded:
            raise VerificationDispatchHeld(
                "Controlled-web proof changed during evidence read")
        return evidence


@dataclass(frozen=True)
class VerificationRoute:
    """Trusted registration for one exact stage tool and evidence kind."""

    stage_kind: str
    tool_id: str
    evidence_kind: str
    provider: (SignedWebFixtureProvider | SignedLocalFixtureProvider |
               SourceSuiteSignedProofProvider | ControlledWebProofProvider)


class OfflineVerificationDispatcher:
    """Workflow-compatible verifier callbacks with reauthenticated provenance.

    A route is fixed by the checked stage's kind/tool and this trusted registry,
    not by candidate text or model output. If a stage supports more than one
    evidence kind, the caller must supply that kind from separately reviewed
    configuration. A genuinely absent proof returns ``None`` for unresolved;
    an unsupported route or present invalid proof raises a hold. No route here
    authorizes a report, delivery, target request, or submission.
    """

    def __init__(self, binding: CollectionBinding,
                 routes: tuple[VerificationRoute, ...], *,
                 clock: Callable[[], datetime] | None = None):
        if (type(binding) is not CollectionBinding
                or type(routes) is not tuple
                or len(routes) > MAX_ROUTES
                or clock is not None and not callable(clock)):
            raise VerificationDispatchHeld("Bounded trusted verifier routes required")
        registrations: dict[tuple[str, str, str], VerificationRoute] = {}
        for route in routes:
            if type(route) is not VerificationRoute:
                raise VerificationDispatchHeld("Typed verifier route required")
            key = (route.stage_kind, route.tool_id, route.evidence_kind)
            if key in registrations:
                raise VerificationDispatchHeld("Duplicate verifier route")
            if type(route.provider) is SignedWebFixtureProvider:
                if key != ("web", FIXTURE_TOOL, SIGNED_WEB_FIXTURE):
                    raise VerificationDispatchHeld(
                        "Signed web fixture route cannot cover other targets")
            elif type(route.provider) is SignedLocalFixtureProvider:
                if (route.stage_kind != "source"
                        or route.evidence_kind != SIGNED_LOCAL_FIXTURE
                        or type(route.tool_id) is not str
                        or not route.tool_id.startswith("fixture_")):
                    raise VerificationDispatchHeld(
                        "Signed local fixture route must be source-fixture-bound")
            elif type(route.provider) is SourceSuiteSignedProofProvider:
                if (route.stage_kind != "source"
                        or route.tool_id not in SOURCE_SUITE_TOOLS
                        or route.evidence_kind != SIGNED_SOURCE_SUITE_PROOF):
                    raise VerificationDispatchHeld(
                        "Signed source-suite proof route requires exact source tool")
            elif type(route.provider) is ControlledWebProofProvider:
                if (route.stage_kind != "web"
                        or route.tool_id not in _CONTROLLED_WEB_TOOLS
                        or route.evidence_kind != CONTROLLED_WEB_PROOF):
                    raise VerificationDispatchHeld(
                        "Controlled-web proof requires an exact web evidence route")
            else:
                raise VerificationDispatchHeld(
                    "Missing independently authenticated proof adapter")
            registrations[key] = route
        self.binding = binding
        # The verifier registry is trusted configuration. Keep the validated
        # registrations immutable after construction so runtime wiring cannot
        # replace a signed proof provider with a scanner-controlled object.
        self.routes = MappingProxyType(registrations)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._issued: dict[str, tuple[PlannedStage, dict, VerificationRoute,
                                      IndependentVerificationReceipt]] = {}

    def _current(self, now: datetime | None) -> datetime:
        current = self.clock() if now is None else now
        if (not isinstance(current, datetime) or current.tzinfo is None
                or current.utcoffset() is None
                or not isinstance(self.binding.expires_at, datetime)
                or self.binding.expires_at.tzinfo is None
                or self.binding.expires_at.utcoffset() is None
                or not current < self.binding.expires_at):
            raise VerificationDispatchHeld("Current verifier grant required")
        return current

    def _checked_input(self, stage: PlannedStage, report: dict,
                       candidate_id: str) -> None:
        if (type(stage) is not PlannedStage or type(report) is not dict
                or type(candidate_id) is not str
                or stage.owner_id != self.binding.owner_id
                or stage.authorization_id != self.binding.authorization_id
                or stage.policy_sha256 != self.binding.policy_sha256
                or stage.expires_at != int(self.binding.expires_at.timestamp())
                or stage.status != "eligible"):
            raise VerificationDispatchHeld("Exact current stage binding required")
        try:
            _validate_saved_receipt(stage, report)
        except (CampaignExecutionDenied, TypeError, KeyError, ValueError) as exc:
            raise VerificationDispatchHeld("Saved scanner report integrity failed") from exc
        if (report["status"] != "complete"
                or candidate_id not in report["candidate_ids"]):
            raise VerificationDispatchHeld("Exact checked candidate required")

    def _route(self, stage: PlannedStage,
               evidence_kind: str | None) -> VerificationRoute:
        applicable = tuple(route for (kind, tool, _), route in
                           self.routes.items()
                           if kind == stage.kind and tool == stage.tool_id)
        if evidence_kind is None and len(applicable) == 1:
            return applicable[0]
        if (type(evidence_kind) is str
                and (route := self.routes.get((stage.kind, stage.tool_id,
                                                evidence_kind))) is not None):
            return route
        requested = evidence_kind if evidence_kind is not None else "unspecified"
        raise MissingVerificationAdapter(
            f"Missing independent proof adapter for "
            f"{stage.kind}/{stage.tool_id}/{requested}")

    def require_plan_coverage(self, plan: CampaignPlan, *,
                              now: datetime | None = None) -> int:
        """Strictly audit that a plan has a unique proof route for each tool.

        This optional diagnostic does not gate the scanner workflows. They run
        permitted stages, hand their reports to the verifier, and leave only
        candidates with missing routes unresolved and ineligible for submission.
        """
        current = self._current(now)
        if (type(plan) is not CampaignPlan
                or plan.planning_only is not True
                or plan.authorization_id != self.binding.authorization_id
                or plan.owner_id != self.binding.owner_id
                or plan.policy_sha256 != self.binding.policy_sha256
                or plan.expires_at != int(self.binding.expires_at.timestamp())
                or type(plan.stages) is not tuple or len(plan.stages) > MAX_ROUTES):
            raise VerificationDispatchHeld(
                "Exact current campaign plan required for verifier preflight")
        covered = 0
        for stage in plan.stages:
            if type(stage) is not PlannedStage:
                raise VerificationDispatchHeld(
                    "Typed campaign stages required for verifier preflight")
            if not stage.runnable:
                continue
            if (stage.owner_id != self.binding.owner_id
                    or stage.authorization_id != self.binding.authorization_id
                    or stage.policy_sha256 != self.binding.policy_sha256
                    or stage.expires_at != int(self.binding.expires_at.timestamp())
                    or not current.timestamp() < stage.expires_at):
                raise VerificationDispatchHeld(
                    "Runnable stage differs from current verifier grant")
            self._route(stage, None)
            covered += 1
        return covered

    def verify_candidate(
        self, stage: PlannedStage, report: dict, candidate_id: str, *,
        evidence_kind: str | None = None, now: datetime | None = None,
    ) -> IndependentVerificationReceipt | None:
        current = self._current(now)
        self._checked_input(stage, report, candidate_id)
        route = self._route(stage, evidence_kind)
        loaded = route.provider.load_authenticated(
            stage, report, self.binding, candidate_id, now=current)
        if loaded is None:
            return None
        if (type(loaded) is not tuple or len(loaded) != 2
                or type(loaded[0]) is not IndependentVerificationReceipt
                or type(loaded[1]) is not str):
            raise VerificationDispatchHeld("Typed authenticated proof required")
        receipt, digest = loaded
        if (digest != receipt.receipt_sha256
                or receipt.receipt_sha256 != verification_receipt_digest(receipt)):
            raise VerificationDispatchHeld("Independent proof digest differs")
        try:
            _checked_verification(receipt, report=report, binding=self.binding,
                                  current=current,
                                  trusted_hashes=frozenset({digest}))
        except ScannerCollectionDenied as exc:
            raise VerificationDispatchHeld(
                "Independent proof does not bind this candidate") from exc
        if (digest not in self._issued
                and len(self._issued) >= MAX_CANDIDATES):
            raise VerificationDispatchHeld("Verification receipt limit reached")
        self._issued[digest] = (stage, copy.deepcopy(report), route, receipt)
        return receipt

    def read_saved_verification(
        self, stage: PlannedStage, report: dict, candidate_id: str, *,
        evidence_kind: str | None = None, now: datetime | None = None,
    ) -> IndependentVerificationReceipt | None:
        """Reload a durable proof for archive/restart checks.

        This reads only the exact candidate's configured independent proof
        provider. It cannot create a verdict from scanner output or a model
        opinion. A returned receipt is also registered for the subsequent
        ``authenticate_verification`` check in the same workflow.
        """
        current = self._current(now)
        self._checked_input(stage, report, candidate_id)
        route = self._route(stage, evidence_kind)
        loaded = route.provider.load_authenticated(
            stage, report, self.binding, candidate_id, now=current)
        if loaded is None:
            return None
        if (type(loaded) is not tuple or len(loaded) != 2
                or type(loaded[0]) is not IndependentVerificationReceipt
                or type(loaded[1]) is not str):
            raise VerificationDispatchHeld("Typed authenticated proof required")
        receipt, digest = loaded
        if (digest != receipt.receipt_sha256
                or receipt.receipt_sha256 != verification_receipt_digest(receipt)):
            raise VerificationDispatchHeld("Independent proof digest differs")
        try:
            _checked_verification(receipt, report=report, binding=self.binding,
                                  current=current,
                                  trusted_hashes=frozenset({digest}))
        except ScannerCollectionDenied as exc:
            raise VerificationDispatchHeld(
                "Independent proof does not bind this candidate") from exc
        if digest not in self._issued and len(self._issued) >= MAX_CANDIDATES:
            raise VerificationDispatchHeld("Verification receipt limit reached")
        self._issued[digest] = (stage, copy.deepcopy(report), route, receipt)
        return receipt

    def read_saved_evidence_preimages(
        self, stage: PlannedStage, report: dict, candidate_id: str,
        receipt: IndependentVerificationReceipt, *,
        evidence_kind: str | None = None, now: datetime | None = None,
    ) -> EvidencePreimages:
        """Reload verifier evidence after restart without relying on memory.

        ``read_evidence_preimages`` below is intentionally limited to receipts
        issued by this process. Report review and route reload happen in a new
        process, so this method resolves the current trusted provider again,
        reauthenticates the exact saved verdict, and reads evidence only from
        that provider's protected evidence store.
        """
        current = self._current(now)
        self._checked_input(stage, report, candidate_id)
        route = self._route(stage, evidence_kind)
        loaded = route.provider.load_authenticated(
            stage, report, self.binding, candidate_id, now=current)
        if (type(loaded) is not tuple or len(loaded) != 2
                or type(loaded[0]) is not IndependentVerificationReceipt
                or loaded[0] != receipt
                or loaded[1] != receipt.receipt_sha256
                or receipt.candidate_id != candidate_id):
            raise VerificationDispatchHeld(
                "Current saved verifier receipt required for evidence read")
        try:
            _checked_verification(receipt, report=report,
                binding=self.binding, current=current,
                trusted_hashes=frozenset({receipt.receipt_sha256}))
        except ScannerCollectionDenied as exc:
            raise VerificationDispatchHeld(
                "Saved verifier receipt no longer binds this candidate") from exc
        reader = getattr(route.provider, "load_evidence_preimages", None)
        if not callable(reader):
            raise MissingVerificationAdapter(
                "Encrypted verifier evidence reader is not configured")
        try:
            evidence = reader(stage, report, self.binding, candidate_id,
                              receipt, now=current)
        except VerificationDispatchHeld:
            raise
        except Exception as exc:
            raise VerificationDispatchHeld(
                "Current saved verifier evidence unavailable") from exc
        if type(evidence) is not EvidencePreimages:
            raise VerificationDispatchHeld(
                "Typed independent verifier evidence required")
        latest = self._current(now)
        reloaded = route.provider.load_authenticated(
            stage, report, self.binding, candidate_id, now=latest)
        if (reloaded != loaded
                or self._route(stage, evidence_kind) != route):
            raise VerificationDispatchHeld(
                "Saved verifier evidence changed during read")
        return evidence

    def authenticate_verification(
        self, receipt: IndependentVerificationReceipt, *,
        now: datetime | None = None,
    ) -> bool:
        """Reload the same proof before the workflow trusts its digest."""
        if type(receipt) is not IndependentVerificationReceipt:
            return False
        issued = self._issued.get(receipt.receipt_sha256)
        if issued is None or issued[3] != receipt:
            return False
        stage, report, route, _ = issued
        current = self._current(now)
        self._checked_input(stage, report, receipt.candidate_id)
        loaded = route.provider.load_authenticated(
            stage, report, self.binding, receipt.candidate_id, now=current)
        if loaded is None or loaded != (receipt, receipt.receipt_sha256):
            raise VerificationDispatchHeld("Independent proof changed or vanished")
        try:
            _checked_verification(receipt, report=report, binding=self.binding,
                                  current=current, trusted_hashes=frozenset({
                                      receipt.receipt_sha256}))
        except ScannerCollectionDenied as exc:
            raise VerificationDispatchHeld("Independent proof expired or changed") from exc
        return True

    def read_issued_verification(
        self, receipt_sha256: str, *, now: datetime | None = None,
    ) -> IndependentVerificationReceipt:
        """Reload one exact receipt already issued by this dispatcher.

        This is the supported bridge from a collected handoff back to the
        registered proof provider. A digest supplied by a packet is not enough:
        the receipt must be in this dispatcher's issuance set and its proof is
        reauthenticated before it is returned.
        """
        if type(receipt_sha256) is not str:
            raise VerificationDispatchHeld("Exact issued receipt digest required")
        issued = self._issued.get(receipt_sha256)
        if issued is None:
            raise VerificationDispatchHeld("Verification receipt was not issued here")
        receipt = issued[3]
        if (receipt.receipt_sha256 != receipt_sha256
                or self.authenticate_verification(receipt, now=now) is not True):
            raise VerificationDispatchHeld("Current independent proof required")
        return receipt

    def read_evidence_preimages(
        self, receipt: IndependentVerificationReceipt, *,
        now: datetime | None = None,
    ) -> EvidencePreimages:
        """Reload retained verifier evidence for a current issued receipt.

        Scanner reports and model advisories never supply these bytes. Only a
        registered proof provider with its own encrypted evidence store can
        return them, and the signed verification is reauthenticated around the
        read.
        """
        if type(receipt) is not IndependentVerificationReceipt:
            raise VerificationDispatchHeld("Exact issued verification required")
        issued = self._issued.get(receipt.receipt_sha256)
        if issued is None or issued[3] != receipt:
            raise VerificationDispatchHeld("Verification receipt was not issued here")
        stage, report, route, _ = issued
        current = self._current(now)
        if self.authenticate_verification(receipt, now=current) is not True:
            raise VerificationDispatchHeld("Current signed verification required")
        reader = getattr(route.provider, "load_evidence_preimages", None)
        if not callable(reader):
            raise MissingVerificationAdapter(
                "Encrypted verifier evidence reader is not configured")
        try:
            evidence = reader(stage, report, self.binding,
                receipt.candidate_id, receipt, now=current)
        except VerificationDispatchHeld:
            raise
        except Exception as exc:
            raise VerificationDispatchHeld(
                "Authenticated verifier evidence unavailable") from exc
        if type(evidence) is not EvidencePreimages:
            raise VerificationDispatchHeld(
                "Typed independently authenticated evidence required")
        for content, expected in (
                (evidence.positive, receipt.positive_evidence_sha256),
                (evidence.negative_control, receipt.negative_control_sha256),
                (evidence.impact, receipt.impact_evidence_sha256)):
            if (type(content) is not bytes or expected is None
                    or hashlib.sha256(content).hexdigest() != expected):
                raise VerificationDispatchHeld(
                    "Restored verifier evidence differs from signed receipt")
        if self.authenticate_verification(receipt, now=self._current(now)) is not True:
            raise VerificationDispatchHeld(
                "Signed verification changed during evidence read")
        return evidence


def source_suite_verification_dispatcher(
    binding: CollectionBinding, provider: SourceSuiteSignedProofProvider, *,
    clock: Callable[[], datetime] | None = None,
) -> OfflineVerificationDispatcher:
    """Build exact verifier routes for the supported generic source suite.

    The same protected source review may contain reports from multiple tools,
    but each campaign stage still receives its own tool-specific route. Tools
    outside ``SOURCE_SUITE_TOOLS`` are deliberately omitted and remain
    unresolved until they have a distinct proof adapter.
    """
    if (type(binding) is not CollectionBinding
            or type(provider) is not SourceSuiteSignedProofProvider
            or clock is not None and not callable(clock)):
        raise VerificationDispatchHeld(
            "Exact source-suite binding and proof provider required")
    routes = tuple(VerificationRoute(
        "source", tool_id, SIGNED_SOURCE_SUITE_PROOF, provider)
        for tool_id in sorted(SOURCE_SUITE_TOOLS))
    return OfflineVerificationDispatcher(binding, routes, clock=clock)
