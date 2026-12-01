"""Bridge a signed source-suite proof to one checked campaign observation.

The source-suite and campaign use different candidate/report identifiers. This
adapter may derive a collector receipt only when a separately protected,
current generic source review supplies an exact observation crosswalk, the
native report and source manifest match, and SourceProofStore reauthenticates
the independent Ed25519 proof. A scanner/model assertion is never a proof.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
from datetime import datetime
import hashlib
import json
import os
import re
from typing import Callable

from .scanner_campaign_execution import (
    CampaignExecutionDenied, _validate_saved_receipt,
)
from .scanner_campaign_plan import PlannedStage
from .scanner_collector import (
    CollectionBinding, IndependentVerificationReceipt,
    verification_receipt_digest,
)
from .scanner_report_projection import EvidencePreimages
from .scanner_source_proof_store import SourceProofHeld, SourceProofStore
from .scanner_source_verifier import (
    SOURCE_SUITE_REVIEW_SCHEMA, SourceVerificationHeld,
    classify_saved_source_review,
)


SIGNED_SOURCE_SUITE_PROOF = "signed_source_suite_proof"
SOURCE_SUITE_TOOLS = frozenset({"semgrep", "gitleaks", "trivy", "checkov"})
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class SourceProofDispatchHeld(ValueError):
    """The source review, campaign crosswalk, or signed proof failed closed."""


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class SourceSuiteSignedProofProvider:
    """One explicit protected review loader and one pinned independent signer.

    ``review_loader`` must authenticate owner-private provenance and expiry,
    not merely return caller/scanner JSON. The expected review digest must
    come from separate trusted configuration, never the loaded review itself.
    The review is read before and after proof loading and again when the
    dispatcher reauthenticates a receipt. The default legacy owned-site loader
    is intentionally unavailable here.
    """

    store: SourceProofStore
    review_id: str
    trusted_review_receipt_sha256: str
    review_loader: Callable[..., dict]
    verification_authorization_id: str
    evidence_key: bytes | None = field(default=None, repr=False, compare=False)

    def _review(self, now: datetime) -> dict:
        if (type(self.store) is not SourceProofStore
                or type(self.review_id) is not str or not self.review_id
                or type(self.trusted_review_receipt_sha256) is not str
                or _SHA.fullmatch(self.trusted_review_receipt_sha256) is None
                or not callable(self.review_loader)
                or type(self.verification_authorization_id) is not str
                or not self.verification_authorization_id):
            raise SourceProofDispatchHeld(
                "Pinned source proof store and explicit trusted review loader required")
        try:
            loaded = self.review_loader(self.review_id, now=int(now.timestamp()))
        except (OSError, ValueError, TypeError) as exc:
            raise SourceProofDispatchHeld(
                "Authenticated current source review unavailable") from exc
        if (type(loaded) is not dict
                or loaded.get("review_id") != self.review_id
                or loaded.get("receipt_sha256") !=
                   self.trusted_review_receipt_sha256
                or loaded.get("schema") != SOURCE_SUITE_REVIEW_SCHEMA):
            raise SourceProofDispatchHeld(
                "Generic protected source review required")
        review = copy.deepcopy(loaded)
        try:
            classify_saved_source_review(review,
                verification_authorization_id=self.verification_authorization_id,
                now=now)
        except SourceVerificationHeld as exc:
            raise SourceProofDispatchHeld(
                "Protected source review integrity failed") from exc
        return review

    def load_authenticated(
        self, stage: PlannedStage, report: dict, binding: CollectionBinding,
        candidate_id: str, *, now: datetime,
    ) -> tuple[IndependentVerificationReceipt, str] | None:
        """Load exact signed proof, then derive a campaign-bound receipt.

        The review's candidate ID is a projection digest; the campaign uses
        the observation ID. We never equate the two by name or guess a report
        relationship. The crosswalk, source manifest, and native report must
        all match before a proof file is considered.
        """
        if (type(stage) is not PlannedStage or type(report) is not dict
                or type(binding) is not CollectionBinding
                or type(candidate_id) is not str
                or stage.kind != "source" or stage.tool_id not in SOURCE_SUITE_TOOLS
                or stage.owner_id != binding.owner_id
                or stage.authorization_id != binding.authorization_id
                or stage.policy_sha256 != binding.policy_sha256
                or stage.expires_at != int(binding.expires_at.timestamp())
                or stage.expected_artifact_sha256 is None
                or not isinstance(now, datetime) or now.tzinfo is None
                or now.utcoffset() is None
                or not now < binding.expires_at):
            raise SourceProofDispatchHeld("Current exact source campaign required")
        try:
            _validate_saved_receipt(stage, report)
        except (CampaignExecutionDenied, TypeError, KeyError, ValueError) as exc:
            raise SourceProofDispatchHeld("Campaign report integrity failed") from exc
        if (report["status"] != "complete"
                or candidate_id not in report["candidate_ids"]):
            raise SourceProofDispatchHeld("Exact campaign observation required")
        review = self._review(now)
        if (review["owner_id"] != binding.owner_id
                or review["program_id"] != binding.program_id
                or review["policy_sha256"] != binding.policy_sha256
                or review["source_sha256"] != stage.expected_artifact_sha256
                or review["expires_at"] > int(binding.expires_at.timestamp())
                or review["approval_id"] == self.verification_authorization_id):
            raise SourceProofDispatchHeld(
                "Protected review differs from campaign owner, program, or source")
        matching = [(batch, candidate)
                    for batch in review["tool_batches"]
                    if batch["tool"] == stage.tool_id
                    for candidate in batch["candidates"]
                    if candidate["observation_id"] == candidate_id]
        if len(matching) != 1:
            raise SourceProofDispatchHeld(
                "No unique authenticated source observation crosswalk")
        batch, candidate = matching[0]
        if (batch["status"] != "complete"
                or batch["report_sha256"] != report["native_report_sha256"]
                or candidate["source_manifest_sha256"] !=
                   stage.expected_artifact_sha256):
            raise SourceProofDispatchHeld(
                "Source-suite and campaign native report identities differ")
        try:
            directory = self.store._directory()
        except SourceProofHeld as exc:
            raise SourceProofDispatchHeld(
                "Private source proof store unavailable") from exc
        missing = False
        try:
            try:
                # Only exact absence is unresolved. A symlink or malformed
                # present proof must reach the store and fail authentication.
                os.stat(candidate["candidate_id"] + ".json", dir_fd=directory,
                        follow_symlinks=False)
            except FileNotFoundError:
                missing = True
        except OSError as exc:
            raise SourceProofDispatchHeld("Private source proof lookup failed") from exc
        finally:
            os.close(directory)
        if missing:
            if self._review(now) != review:
                raise SourceProofDispatchHeld("Protected source review changed")
            return None
        try:
            proof, digest = self.store.load_authenticated(
                candidate["candidate_id"], candidate=candidate, now=now)
            overlay = classify_saved_source_review(
                review, evidence_map={candidate["candidate_id"]: proof},
                trusted_evidence_hashes=frozenset({digest}),
                verification_authorization_id=self.verification_authorization_id,
                now=now)
        except (SourceProofHeld, SourceVerificationHeld) as exc:
            raise SourceProofDispatchHeld(
                "Signed source proof does not bind protected scanner candidate") from exc
        try:
            again = self._review(now)
        except SourceProofDispatchHeld:
            raise
        if again != review:
            raise SourceProofDispatchHeld("Protected source review changed")
        matching_rows = [row for row in overlay["classifications"]
                         if row["candidate_id"] == candidate["candidate_id"]]
        if (len(matching_rows) != 1
                or matching_rows[0]["status"] != proof.decision
                or matching_rows[0]["verification_receipt_sha256"] != digest):
            raise SourceProofDispatchHeld(
                "Signed source proof did not produce an exact verifier verdict")
        # The source proof uses an independent verifier authorization and a
        # projected candidate ID. The derived receipt binds that authenticated
        # proof to the separate campaign grant/report/observation. Its digest
        # is trusted only after this adapter reloads the signed proof.
        attestation = _digest({
            "profile": "source-suite-to-campaign-proof-v1",
            "source_proof_sha256": digest,
            "source_verifier_attestation_sha256":
                proof.verifier_attestation_sha256,
            "source_review_sha256": review["receipt_sha256"],
            "campaign_report_sha256": report["receipt_sha256"],
            "campaign_candidate_id": candidate_id,
        })
        receipt = IndependentVerificationReceipt(
            tool_report_id=report["report_id"],
            scanner_receipt_sha256=report["receipt_sha256"],
            candidate_id=candidate_id,
            program_id=binding.program_id,
            authorization_id=binding.authorization_id,
            policy_sha256=binding.policy_sha256,
            verifier_id=proof.verifier_id,
            verifier_attestation_sha256=attestation,
            observed_at=proof.observed_at,
            decision=proof.decision,
            basis=proof.basis,
            positive_evidence_sha256=proof.positive_evidence_sha256,
            negative_control_sha256=proof.negative_control_sha256,
            impact_evidence_sha256=proof.impact_evidence_sha256,
            receipt_sha256="0" * 64)
        receipt = replace(receipt,
                          receipt_sha256=verification_receipt_digest(receipt))
        return receipt, receipt.receipt_sha256

    def load_evidence_preimages(
        self, stage: PlannedStage, report: dict, binding: CollectionBinding,
        candidate_id: str, receipt: IndependentVerificationReceipt, *,
        now: datetime,
    ) -> EvidencePreimages:
        """Return encrypted evidence only for the same current signed proof."""
        if (type(self.evidence_key) is not bytes or len(self.evidence_key) != 32
                or type(receipt) is not IndependentVerificationReceipt):
            raise SourceProofDispatchHeld(
                "Per-operation encrypted verifier evidence key required")
        loaded = self.load_authenticated(stage, report, binding, candidate_id,
                                         now=now)
        if loaded != (receipt, receipt.receipt_sha256):
            raise SourceProofDispatchHeld("Verified source receipt changed")
        review = self._review(now)
        if (review["owner_id"] != binding.owner_id
                or review["program_id"] != binding.program_id
                or review["policy_sha256"] != binding.policy_sha256
                or review["source_sha256"] != stage.expected_artifact_sha256):
            raise SourceProofDispatchHeld(
                "Current source review differs from verifier binding")
        matching = [(batch, candidate)
                    for batch in review["tool_batches"]
                    if batch["tool"] == stage.tool_id
                    for candidate in batch["candidates"]
                    if candidate["observation_id"] == candidate_id]
        if len(matching) != 1:
            raise SourceProofDispatchHeld(
                "No unique source evidence crosswalk remains")
        batch, candidate = matching[0]
        if (batch["status"] != "complete"
                or batch["report_sha256"] != report["native_report_sha256"]
                or candidate["source_manifest_sha256"] !=
                   stage.expected_artifact_sha256):
            raise SourceProofDispatchHeld(
                "Source report changed before evidence restoration")
        try:
            proof, digest = self.store.load_authenticated(
                candidate["candidate_id"], candidate=candidate, now=now)
            if (proof.decision != "verified"
                    or proof.receipt_sha256 != digest
                    or receipt.decision != proof.decision
                    or receipt.positive_evidence_sha256 !=
                       proof.positive_evidence_sha256
                    or receipt.negative_control_sha256 !=
                       proof.negative_control_sha256
                    or receipt.impact_evidence_sha256 !=
                       proof.impact_evidence_sha256):
                raise SourceProofDispatchHeld(
                    "Current campaign receipt differs from source proof")
            positive, negative, impact = self.store.load_evidence_preimages(
                candidate["candidate_id"], candidate=candidate,
                evidence_key=self.evidence_key, now=now)
        except SourceProofHeld as exc:
            raise SourceProofDispatchHeld(
                "Encrypted source verification evidence unavailable") from exc
        if (self._review(now) != review
                or self.load_authenticated(stage, report, binding,
                    candidate_id, now=now) != loaded):
            raise SourceProofDispatchHeld(
                "Current source proof or review changed during evidence read")
        return EvidencePreimages(positive, negative, impact)
