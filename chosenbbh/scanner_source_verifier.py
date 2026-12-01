"""Offline, source-bound classification of checked scanner candidates.

The scanner and a model only produce leads. This module performs no test,
network request, model call, storage write, or submission. A caller must obtain
the source batches from a current checked queue result or a privately loaded,
integrity-checked source review. An independently authenticated proof digest is
required to promote a lead; a status-only credential check never does so.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import re
from typing import Mapping

from .owned_auth_verifier import (
    CredentialStatusReceipt, EXACT_HEADER, EXACT_METHOD, EXACT_ORIGIN,
    EXACT_PATH,
)
from .scanner_candidate_projection import (
    ScannerCandidateBinding, ScannerCandidateDenied,
)
from .scanner_jobs import ScannerQueue


PROFILE = "offline_source_verifier_overlay_v1"
LEGACY_REVIEW_SCHEMA = "owned_amcyberworld_source_review_v1"
SOURCE_SUITE_REVIEW_SCHEMA = "authenticated_source_suite_review_v1"
MAX_CANDIDATES = 200
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_TOOLS = ("semgrep", "gitleaks", "trivy", "checkov")
_VERSIONS = ("1.181.0", "8.30.1", "0.76.0", "3.3.29")
_METHODS = ("offline_code_review", "offline_secret_review",
            "offline_dependency_review", "offline_iac_review")
_REVIEW_KEYS = frozenset({
    "schema", "review_id", "owner_id", "program_id", "approval_id",
    "job_id", "policy_sha256", "source_commit", "source_sha256",
    "saved_scanner_receipt_sha256", "unresolved_disposition_id",
    "unresolved_disposition_receipt_sha256", "unresolved_disposition_count",
    "created_at", "expires_at", "tool_order", "tool_batches",
    "suspected_count", "unverified_advisory_leads", "finding_status",
    "verified_bug_count", "live_target_scanned", "model_called",
    "submission_attempted", "new_spend_usd", "receipt_sha256",
})


class SourceVerificationHeld(ValueError):
    """Source, authorization, or independent evidence failed closed."""


def _sha(value: object) -> str:
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise SourceVerificationHeld("Exact SHA-256 identity required")
    return value


def _id(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise SourceVerificationHeld("Exact bounded identity required")
    return value


def _digest(value: object) -> str:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise SourceVerificationHeld("Bounded canonical evidence required") from exc
    if len(raw) > 512 * 1024:
        raise SourceVerificationHeld("Evidence exceeds bound")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class SourceIndependentProof:
    """Redacted result from a separate verifier, not self-authenticating.

    The caller must load ``receipt_sha256`` from an independently authenticated
    verifier store and pass it in ``trusted_evidence_hashes``. Hashes supplied
    by a scanner, model, or this receipt itself do not establish provenance.
    """

    owner_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    source_manifest_sha256: str
    source_job_id: str
    source_approval_id: str
    parent_receipt_sha256: str
    tool: str
    tool_report_id: str
    scanner_report_sha256: str
    candidate_id: str
    observation_id: str
    file_content_sha256: str
    verifier_id: str
    verifier_attestation_sha256: str
    observed_at: int
    expires_at: int
    decision: str
    basis: str
    positive_evidence_sha256: str | None
    negative_control_sha256: str | None
    impact_evidence_sha256: str | None
    receipt_sha256: str


def source_proof_digest(proof: SourceIndependentProof) -> str:
    if type(proof) is not SourceIndependentProof:
        raise SourceVerificationHeld("Typed independent proof required")
    return _digest({key: value for key, value in asdict(proof).items()
                    if key != "receipt_sha256"})


def _checked_proof(proof: SourceIndependentProof, candidate: dict, batch: dict,
                   binding: ScannerCandidateBinding, *, job_id: str,
                   approval_id: str, parent_sha: str, authorization_id: str | None,
                   trusted_hashes: frozenset[str], now: datetime) -> None:
    expected = {"verified": ("independent_reproduction", (True, True, True)),
                "rejected": ("negative_control_refutation", (False, True, False)),
                "unresolved": ("inconclusive", (False, False, False))}
    if (type(proof) is not SourceIndependentProof
            or authorization_id is None
            or proof.authorization_id != authorization_id
            or proof.owner_id != binding.owner_id
            or proof.program_id != binding.program_id
            or proof.policy_sha256 != binding.policy_sha256
            or proof.source_manifest_sha256 != binding.source_sha256
            or proof.source_job_id != job_id
            or proof.source_approval_id != approval_id
            or proof.parent_receipt_sha256 != parent_sha
            or proof.tool != batch["tool"]
            or proof.tool_report_id != batch["report_id"]
            or proof.scanner_report_sha256 != batch["report_sha256"]
            or proof.candidate_id != candidate["candidate_id"]
            or proof.observation_id != candidate["observation_id"]
            or proof.file_content_sha256 != candidate["source_sha256"]
            or type(proof.decision) is not str
            or proof.decision not in expected
            or proof.basis != expected[proof.decision][0]
            or type(proof.verifier_id) is not str
            or _ID.fullmatch(proof.verifier_id) is None
            or proof.verifier_id == batch["tool"]
            or type(proof.observed_at) is not int
            or type(proof.expires_at) is not int
            or not 0 < proof.observed_at <= int(now.timestamp())
            or not int(now.timestamp()) < proof.expires_at
                   <= int(binding.expires_at.timestamp())):
        raise SourceVerificationHeld("Independent source proof binding differs")
    for value in (proof.policy_sha256, proof.source_manifest_sha256,
                  proof.parent_receipt_sha256, proof.tool_report_id,
                  proof.scanner_report_sha256, proof.candidate_id,
                  proof.observation_id, proof.file_content_sha256,
                  proof.verifier_attestation_sha256, proof.receipt_sha256):
        _sha(value)
    evidence = (proof.positive_evidence_sha256,
                proof.negative_control_sha256, proof.impact_evidence_sha256)
    if (tuple(value is not None for value in evidence) !=
            expected[proof.decision][1]):
        raise SourceVerificationHeld("Independent source proof is incomplete")
    for value in evidence:
        if value is not None:
            _sha(value)
    if (proof.decision == "verified" and len(set(evidence)) != 3
            or proof.receipt_sha256 != source_proof_digest(proof)
            or proof.receipt_sha256 not in trusted_hashes):
        raise SourceVerificationHeld("Independent source proof provenance unavailable")


def _checked_status(note: CredentialStatusReceipt, candidate: dict,
                    binding: ScannerCandidateBinding, *, authorization_id: str | None,
                    source_commit: str | None) -> None:
    # Credential acceptance at one route is not vulnerability reproduction.
    pairs = {
        "inactive_here": (401, 401, 2),
        "accepted_credential_at_this_route": (401, 400, 2),
    }
    expected_pair = (pairs.get(note.credential_status)
                     if type(note) is CredentialStatusReceipt and
                     type(note.credential_status) is str else None)
    held_transport = (type(note) is CredentialStatusReceipt and
        note.credential_status == "held_transport_failure" and
        ((note.control_status is None and note.candidate_status is None and
          note.attempted_requests == 1) or
         (note.control_status == 401 and note.candidate_status is None and
          note.attempted_requests == 2)))
    held_control = (type(note) is CredentialStatusReceipt and
        note.credential_status == "held_unexpected_control" and
        note.candidate_status is None and note.attempted_requests == 1 and
        (note.control_status is None or type(note.control_status) is int and
         100 <= note.control_status <= 599 and note.control_status != 401))
    held_candidate = (type(note) is CredentialStatusReceipt and
        note.credential_status == "held_unexpected_candidate" and
        note.control_status == 401 and note.attempted_requests == 2 and
        (note.candidate_status is None or type(note.candidate_status) is int and
         100 <= note.candidate_status <= 599 and
         note.candidate_status not in {400, 401}))
    if (type(note) is not CredentialStatusReceipt
            or authorization_id is None
            or note.authorization_id != authorization_id
            or note.owner_id != binding.owner_id
            or note.program_id != binding.program_id
            or note.source_commit != source_commit
            or note.candidate_id != candidate["candidate_id"]
            or note.source_file_sha256 != candidate["source_sha256"]
            or note.source_path != ".env.local"
            or candidate["path_sha256"] != _digest_path(note.source_path)
            or note.exact_origin != EXACT_ORIGIN
            or note.exact_path != EXACT_PATH
            or note.method != EXACT_METHOD
            or note.header_name != EXACT_HEADER
            or note.broader_validity != "not_established"
            or not (expected_pair == (note.control_status,
                                      note.candidate_status,
                                      note.attempted_requests)
                    or held_transport or held_control or held_candidate)
            or note.verified_bug is not False
            or note.report_eligible is not False
            or note.submission_authorized is not False):
        raise SourceVerificationHeld("Status-only note differs from source lead")


def _digest_path(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8")).hexdigest()


def classify_checked_source_batches(
    binding: ScannerCandidateBinding, batches: tuple[dict, ...] | list[dict], *,
    source_job_id: str, source_approval_id: str,
    source_suite_result_sha256: str, parent_receipt_sha256: str,
    evidence_map: Mapping[str, SourceIndependentProof | CredentialStatusReceipt] | None = None,
    trusted_evidence_hashes: frozenset[str] = frozenset(),
    verification_authorization_id: str | None = None,
    source_commit: str | None = None, now: datetime | None = None,
) -> dict:
    """Classify every checked source lead and return a redacted overlay.

    ``batches`` must come from the checked queue projection or a current,
    privately loaded source-review receipt. A matching digest alone is not a
    signature. The caller authenticates the parent and proof stores separately.
    Missing evidence and status-only credential checks remain unresolved.
    """
    current = datetime.now(timezone.utc) if now is None else now
    if (type(binding) is not ScannerCandidateBinding
            or not isinstance(current, datetime) or current.tzinfo is None
            or current.utcoffset() is None
            or not current < binding.expires_at
            or type(batches) not in (tuple, list) or len(batches) != 4
            or not isinstance(evidence_map, Mapping) and evidence_map is not None
            or type(trusted_evidence_hashes) is not frozenset
            or len(trusted_evidence_hashes) > MAX_CANDIDATES):
        raise SourceVerificationHeld("Current exact source batches required")
    try:
        binding.require_current(current=current,
                                receipt_expiry=math.ceil(binding.expires_at.timestamp()))
    except ScannerCandidateDenied as exc:
        raise SourceVerificationHeld("Current source binding required") from exc
    for value in (source_suite_result_sha256, parent_receipt_sha256):
        _sha(value)
    _id(source_job_id)
    _id(source_approval_id)
    if verification_authorization_id is not None:
        _id(verification_authorization_id)
        if verification_authorization_id == source_approval_id:
            raise SourceVerificationHeld("Separate verification authorization required")
    if source_commit is not None and (type(source_commit) is not str
                                      or _COMMIT.fullmatch(source_commit) is None):
        raise SourceVerificationHeld("Exact source commit required")
    if any(type(value) is not str or _HEX.fullmatch(value) is None
           for value in trusted_evidence_hashes):
        raise SourceVerificationHeld("Trusted verifier digest set invalid")
    evidence = {} if evidence_map is None else evidence_map
    if len(evidence) > MAX_CANDIDATES:
        raise SourceVerificationHeld("Excess verifier evidence")
    rows, seen = [], set()
    for tool, batch in zip(_TOOLS, batches):
        if (type(batch) is not dict or batch.get("tool") != tool
                or type(batch.get("status")) is not str
                or batch.get("status") not in {
                    "complete", "not_applicable", "legacy_aggregate"}
                or type(batch.get("report_id")) is not str
                or _HEX.fullmatch(batch["report_id"]) is None
                or (batch.get("report_sha256") is not None and
                    (type(batch["report_sha256"]) is not str or
                     _HEX.fullmatch(batch["report_sha256"]) is None))
                or type(batch.get("candidates")) not in (tuple, list)
                or ("candidate_count" in batch and
                    (type(batch["candidate_count"]) is not int or
                     batch["candidate_count"] != len(batch["candidates"])))
                or batch["status"] == "not_applicable" and batch["candidates"]
                or batch["status"] == "not_applicable" and
                   batch["report_sha256"] is not None
                or batch["status"] == "complete" and
                   batch["report_sha256"] is None):
            raise SourceVerificationHeld("Exact ordered scanner batch required")
        for candidate in batch["candidates"]:
            if (type(candidate) is not dict or candidate.get("tool") != tool
                    or candidate.get("tool_report_id") != batch["report_id"]
                    or candidate.get("report_sha256") != batch["report_sha256"]
                    or candidate.get("owner_id") != binding.owner_id
                    or candidate.get("program_id") != binding.program_id
                    or candidate.get("policy_sha256") != binding.policy_sha256
                    or candidate.get("asset_sha256") != binding.asset_sha256
                    or candidate.get("source_manifest_sha256") != binding.source_sha256
                    or candidate.get("status") != "suspected"
                    or any(candidate.get(key) is not False for key in
                           ("validation_performed", "report_eligible",
                            "submission_authorized"))):
                raise SourceVerificationHeld("Scanner candidate identity drifted")
            for key in ("candidate_id", "observation_id", "source_sha256",
                        "path_sha256"):
                _sha(candidate.get(key))
            identifier = candidate["candidate_id"]
            if identifier in seen or len(seen) >= MAX_CANDIDATES:
                raise SourceVerificationHeld("Duplicate or excess scanner candidate")
            seen.add(identifier)
            note = evidence.get(identifier)
            known_method = (candidate.get("method") == _METHODS[_TOOLS.index(tool)]
                            and candidate.get("tool_version") ==
                                _VERSIONS[_TOOLS.index(tool)])
            status, proof_sha, credential_status = "unresolved", None, None
            if note is not None and type(note) is SourceIndependentProof:
                _checked_proof(note, candidate, batch, binding,
                    job_id=source_job_id, approval_id=source_approval_id,
                    parent_sha=parent_receipt_sha256,
                    authorization_id=verification_authorization_id,
                    trusted_hashes=trusted_evidence_hashes, now=current)
                if known_method:
                    status, proof_sha = note.decision, note.receipt_sha256
            elif note is not None and type(note) is CredentialStatusReceipt:
                _checked_status(note, candidate, binding,
                    authorization_id=verification_authorization_id,
                    source_commit=source_commit)
                credential_status = note.credential_status
            elif note is not None:
                raise SourceVerificationHeld("Scanner or model output is not proof")
            rows.append({"tool": tool, "tool_report_id": batch["report_id"],
                "scanner_report_sha256": batch["report_sha256"],
                "candidate_id": identifier,
                "observation_id": candidate["observation_id"],
                "file_content_sha256": candidate["source_sha256"],
                "status": status, "verification_receipt_sha256": proof_sha,
                "credential_status": credential_status,
                "report_eligible": False, "submission_authorized": False})
    if set(evidence) != {row["candidate_id"] for row in rows if
                        row["candidate_id"] in evidence}:
        raise SourceVerificationHeld("Verifier evidence for unknown candidate")
    base = {"profile": PROFILE, "owner_id": binding.owner_id,
        "program_id": binding.program_id, "source_job_id": source_job_id,
        "source_approval_id": source_approval_id,
        "policy_sha256": binding.policy_sha256,
        "source_manifest_sha256": binding.source_sha256,
        "source_suite_result_sha256": source_suite_result_sha256,
        "parent_receipt_sha256": parent_receipt_sha256,
        "expires_at": int(binding.expires_at.timestamp()),
        "candidate_count": len(rows), "classifications": rows,
        "verified_count": sum(row["status"] == "verified" for row in rows),
        "rejected_count": sum(row["status"] == "rejected" for row in rows),
        "unresolved_count": sum(row["status"] == "unresolved" for row in rows),
        "report_eligible": False, "submission_authorized": False}
    base["overlay_sha256"] = _digest(base)
    return base


def classify_saved_source_review(
    review: dict, *,
    evidence_map: Mapping[str, SourceIndependentProof | CredentialStatusReceipt] | None = None,
    trusted_evidence_hashes: frozenset[str] = frozenset(),
    verification_authorization_id: str | None = None,
    now: datetime | None = None,
) -> dict:
    """Pure adapter for an already authenticated private source-suite review.

    This checks internal integrity and expiry; the caller must load the receipt
    from its protected directory and authenticate its provenance separately.
    The generic schema uses the same exact source/candidate checks as the
    legacy owned-site schema; the service requires an explicit trusted loader
    before using it for an arbitrary program.
    """
    current = datetime.now(timezone.utc) if now is None else now
    if (not isinstance(current, datetime) or current.tzinfo is None
            or current.utcoffset() is None
            or type(review) is not dict or set(review) != _REVIEW_KEYS
            or review.get("schema") not in {
                LEGACY_REVIEW_SCHEMA, SOURCE_SUITE_REVIEW_SCHEMA}
            or review.get("tool_order") != list(_TOOLS)
            or review.get("receipt_sha256") != _digest({
                key: value for key, value in review.items()
                if key != "receipt_sha256"})
            or type(review.get("expires_at")) is not int
            or type(review.get("created_at")) is not int
            or not 0 < review["created_at"] <= int(current.timestamp()) <
                   review["expires_at"]
            or type(review.get("suspected_count")) is not int
            or not 0 <= review["suspected_count"] <= MAX_CANDIDATES
            or type(review.get("unresolved_disposition_count")) is not int
            or review["unresolved_disposition_count"] != review["suspected_count"]
            or type(review.get("unverified_advisory_leads")) is not int
            or review["unverified_advisory_leads"] != review["suspected_count"]
            or review.get("finding_status") != "suspected_unverified_only"
            or type(review.get("verified_bug_count")) is not int
            or review["verified_bug_count"] != 0
            or review.get("live_target_scanned") is not False
            or review.get("model_called") is not False
            or review.get("submission_attempted") is not False
            or type(review.get("new_spend_usd")) not in (int, float)
            or review["new_spend_usd"] != 0):
        raise SourceVerificationHeld("Current private source review required")
    for key in ("source_sha256", "policy_sha256",
                "saved_scanner_receipt_sha256", "receipt_sha256",
                "unresolved_disposition_receipt_sha256",
                "unresolved_disposition_id"):
        _sha(review[key])
    binding = ScannerCandidateBinding(
        review["owner_id"], review["program_id"], review["policy_sha256"],
        review["source_sha256"], review["source_sha256"],
        datetime.fromtimestamp(review["expires_at"], timezone.utc))
    overlay = classify_checked_source_batches(binding, review["tool_batches"],
        source_job_id=review["job_id"],
        source_approval_id=review["approval_id"],
        source_suite_result_sha256=review["saved_scanner_receipt_sha256"],
        parent_receipt_sha256=review["receipt_sha256"],
        evidence_map=evidence_map,
        trusted_evidence_hashes=trusted_evidence_hashes,
        verification_authorization_id=verification_authorization_id,
        source_commit=review["source_commit"], now=current)
    if (overlay["candidate_count"] != review["suspected_count"]
            or overlay["candidate_count"] != review["unresolved_disposition_count"]):
        raise SourceVerificationHeld("Source review candidate count differs")
    return overlay


def classify_current_source_job(
    queue: ScannerQueue, actor: dict, job_id: str, *,
    parent_receipt_sha256: str,
    evidence_map: Mapping[str, SourceIndependentProof] | None = None,
    trusted_evidence_hashes: frozenset[str] = frozenset(),
    verification_authorization_id: str | None = None,
    now: datetime | None = None,
) -> dict:
    """Recheck a persisted queue result before returning a pure overlay."""
    if (type(queue) is not ScannerQueue or type(actor) is not dict
            or type(actor.get("id")) is not str or actor["id"] == ""):
        raise SourceVerificationHeld("Authenticated source queue required")
    before = queue.result_binding(actor, job_id)
    receipt = queue.result(actor, job_id)
    binding, batches = queue.source_suite_candidates(actor, job_id)
    after = queue.result_binding(actor, job_id)
    if (type(before) is not dict or before != after or type(receipt) is not dict
            or before.get("job_id") != job_id
            or before.get("owner_id") != actor["id"]
            or before.get("owner_id") != binding.owner_id
            or before.get("program_id") != binding.program_id
            or before.get("policy_sha256") != binding.policy_sha256
            or before.get("source_sha256") != binding.source_sha256
            or before.get("tool") != "source_suite"
            or before.get("saved_receipt_sha256") != _digest(receipt)):
        raise SourceVerificationHeld("Persisted source result changed")
    return classify_checked_source_batches(binding, batches,
        source_job_id=job_id, source_approval_id=before["approval_id"],
        source_suite_result_sha256=before["saved_receipt_sha256"],
        parent_receipt_sha256=parent_receipt_sha256,
        evidence_map=evidence_map,
        trusted_evidence_hashes=trusted_evidence_hashes,
        verification_authorization_id=verification_authorization_id,
        now=now)
