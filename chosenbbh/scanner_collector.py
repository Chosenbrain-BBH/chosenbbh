"""Offline collection of suspected scanner leads and independent verification.

This module never scans, calls a model, or submits a report. The caller must
read a current, trusted campaign plan and independently authenticate each
verification receipt digest before supplying ``trusted_verification_hashes``.
A digest alone is an integrity identity, not a signature or proof of testing.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import re

from .scanner_campaign_execution import (
    MAX_STAGES, CampaignExecutionDenied, _stage_shape, _validate_saved_receipt,
)
from .scanner_campaign_plan import CampaignPlan


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_PHASES = ("web", "domain", "reverse", "source")
MAX_CANDIDATES = 500
MAX_OUTPUT_BYTES = 512 * 1024


class ScannerCollectionDenied(ValueError):
    """A scanner receipt, verification origin, or exact campaign binding failed."""


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("utf-8")).hexdigest()


def _sha(value: object) -> str:
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise ScannerCollectionDenied("Lowercase SHA-256 identity required")
    return value


@dataclass(frozen=True)
class CollectionBinding:
    """Trusted, current owner context for one checked campaign plan."""

    owner_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    expires_at: datetime


@dataclass(frozen=True)
class IndependentVerificationReceipt:
    """Redacted output of a separately authenticated verification process.

    ``verified`` requires independent positive reproduction, a negative
    control, and an impact-evidence hash. ``rejected`` requires an independent
    negative-control refutation. ``unresolved`` carries no proof claims.
    ``receipt_sha256`` binds these fields, but the caller must authenticate its
    provenance separately; this class cannot attest its own independence.
    """

    tool_report_id: str
    scanner_receipt_sha256: str
    candidate_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    verifier_id: str
    verifier_attestation_sha256: str
    observed_at: int
    decision: str
    basis: str
    positive_evidence_sha256: str | None
    negative_control_sha256: str | None
    impact_evidence_sha256: str | None
    receipt_sha256: str


def verification_receipt_digest(receipt: IndependentVerificationReceipt) -> str:
    """Canonical receipt identity for an independent provenance check."""
    if type(receipt) is not IndependentVerificationReceipt:
        raise ScannerCollectionDenied("Exact independent verification receipt required")
    return _digest({key: value for key, value in asdict(receipt).items()
                    if key != "receipt_sha256"})


def _checked_plan(plan: CampaignPlan, binding: CollectionBinding,
                  current: datetime) -> str:
    if (type(plan) is not CampaignPlan or plan.planning_only is not True
            or not 1 <= len(plan.stages) <= MAX_STAGES
            or type(binding) is not CollectionBinding
            or type(binding.owner_id) is not str
            or _ID.fullmatch(binding.owner_id) is None
            or type(binding.program_id) is not str
            or _ID.fullmatch(binding.program_id) is None
            or type(binding.authorization_id) is not str
            or _ID.fullmatch(binding.authorization_id) is None
            or plan.authorization_id != binding.authorization_id
            or plan.owner_id != binding.owner_id
            or type(plan.expires_at) is not int
            or plan.expires_at != int(binding.expires_at.timestamp())
            or plan.policy_sha256 != binding.policy_sha256
            or not isinstance(binding.expires_at, datetime)
            or binding.expires_at.tzinfo is None
            or binding.expires_at.utcoffset() is None
            or not current < binding.expires_at):
        raise ScannerCollectionDenied("Current exact campaign binding required")
    _sha(binding.policy_sha256)
    if (len({stage.report_id for stage in plan.stages}) != len(plan.stages)
            or any(not _stage_shape(stage) or stage.order != index
                   or stage.authorization_id != plan.authorization_id
                   or stage.owner_id != plan.owner_id
                   or stage.expires_at != plan.expires_at
                   or stage.policy_sha256 != plan.policy_sha256
                   or stage.status not in {"eligible", "skipped"}
                   for index, stage in enumerate(plan.stages, 1))
            or any(_PHASES.index(left.kind) > _PHASES.index(right.kind)
                   for left, right in zip(plan.stages, plan.stages[1:]))):
        raise ScannerCollectionDenied("Exact ordered campaign stages required")
    focus_identity = tuple(getattr(plan.stages[0], name) for name in (
        "security_focus_sha256", "requested_security_topics",
        "excluded_security_topics", "unknown_security_topics"))
    if any(tuple(getattr(stage, name) for name in (
            "security_focus_sha256", "requested_security_topics",
            "excluded_security_topics", "unknown_security_topics")) != focus_identity
            for stage in plan.stages[1:]):
        raise ScannerCollectionDenied("Campaign stages disagree on job policy focus")
    requested_topics = focus_identity[1]
    covered_topics = {topic for stage in plan.stages if stage.status == "eligible"
                      for topic in stage.matched_security_topics}
    expected_uncovered = tuple(topic for topic in requested_topics
                               if topic not in covered_topics)
    if (type(plan.uncovered_security_topics) is not tuple
            or plan.uncovered_security_topics != expected_uncovered):
        raise ScannerCollectionDenied("Campaign uncovered-topic summary changed")
    return _digest({"authorization_id": plan.authorization_id,
                    "owner_id": plan.owner_id,
                    "expires_at": plan.expires_at,
                    "policy_sha256": plan.policy_sha256,
                    "stages": [asdict(stage) for stage in plan.stages],
                    "uncovered_security_topics": plan.uncovered_security_topics})


def _checked_reports(plan: CampaignPlan, reports: tuple[dict, ...]
                     ) -> tuple[tuple[dict, ...], dict[str, tuple[dict, str]]]:
    if type(reports) is not tuple or len(reports) != len(plan.stages):
        raise ScannerCollectionDenied("Complete ordered campaign reports required")
    candidates: dict[str, tuple[dict, str]] = {}
    for stage, report in zip(plan.stages, reports):
        try:
            _validate_saved_receipt(stage, report)
        except (CampaignExecutionDenied, KeyError, TypeError, ValueError) as exc:
            raise ScannerCollectionDenied("Scanner report integrity check failed") from exc
        if (report["stage_order"] != stage.order
                or report["status"] != ("complete" if stage.runnable else "skipped")
                or not stage.runnable and report["reason"] != stage.reason):
            raise ScannerCollectionDenied("Scanner report differs from stage outcome")
        for candidate_id in report["candidate_ids"]:
            if candidate_id in candidates or len(candidates) >= MAX_CANDIDATES:
                raise ScannerCollectionDenied("Duplicate or excess campaign candidate")
            candidates[candidate_id] = (report, report["receipt_sha256"])
    return reports, candidates


def _checked_verification(
    item: IndependentVerificationReceipt, *, report: dict,
    binding: CollectionBinding, current: datetime,
    trusted_hashes: frozenset[str],
) -> None:
    if type(item) is not IndependentVerificationReceipt:
        raise ScannerCollectionDenied("Scanner or model advice is not verification")
    expected = {
        "verified": ("independent_reproduction", (True, True, True)),
        "rejected": ("negative_control_refutation", (False, True, False)),
        "unresolved": ("inconclusive", (False, False, False)),
    }
    if (type(item.decision) is not str or item.decision not in expected
            or type(item.basis) is not str
            or item.basis != expected[item.decision][0]):
        raise ScannerCollectionDenied("Independent verification decision is invalid")
    for value in (item.tool_report_id, item.scanner_receipt_sha256,
                  item.candidate_id, item.policy_sha256,
                  item.verifier_attestation_sha256, item.receipt_sha256):
        _sha(value)
    if (type(item.verifier_id) is not str or _ID.fullmatch(item.verifier_id) is None
            or item.verifier_id == report["tool"]
            or type(item.authorization_id) is not str
            or item.authorization_id != binding.authorization_id
            or item.program_id != binding.program_id
            or item.policy_sha256 != binding.policy_sha256
            or item.tool_report_id != report["report_id"]
            or item.scanner_receipt_sha256 != report["receipt_sha256"]
            or item.candidate_id not in report["candidate_ids"]
            or type(item.observed_at) is not int
            or not 0 < item.observed_at <= int(current.timestamp())
            or item.observed_at >= int(binding.expires_at.timestamp())
            or item.receipt_sha256 != verification_receipt_digest(item)
            or item.receipt_sha256 not in trusted_hashes):
        raise ScannerCollectionDenied("Independent verification binding or provenance differs")
    for value in (item.positive_evidence_sha256,
                  item.negative_control_sha256, item.impact_evidence_sha256):
        if value is not None:
            _sha(value)
    evidence = (item.positive_evidence_sha256,
                item.negative_control_sha256, item.impact_evidence_sha256)
    if (tuple(value is not None for value in evidence) !=
            expected[item.decision][1]
            or item.decision == "verified" and len(set(evidence)) != 3):
        raise ScannerCollectionDenied("Independent verification evidence is incomplete")


def collect_scanner_reports(
    plan: CampaignPlan, reports: tuple[dict, ...],
    verification_receipts: tuple[IndependentVerificationReceipt, ...], *,
    binding: CollectionBinding,
    trusted_verification_hashes: frozenset[str],
    now: datetime | None = None,
) -> dict:
    """Classify checked candidates and prepare only verified metadata for handoff.

    The returned keys are ``profile``, ``owner_id``, ``authorization_id``,
    ``program_id``, ``policy_sha256``, ``plan_sha256``, ``scanner_report_sha256s``,
    ``expires_at``, ``candidate_count``, ``verified_handoffs``, ``rejected_audit``,
    ``unresolved`` and ``collector_sha256``. Every handoff still has
    ``report_eligible=False`` and ``submission_authorized=False``; a later
    submission queue must perform its own policy and authority checks.
    """
    current = datetime.now(timezone.utc) if now is None else now
    if (not isinstance(current, datetime) or current.tzinfo is None
            or current.utcoffset() is None
            or type(verification_receipts) is not tuple
            or len(verification_receipts) > MAX_CANDIDATES
            or type(trusted_verification_hashes) is not frozenset
            or len(trusted_verification_hashes) > MAX_CANDIDATES
            or any(type(value) is not str or _HEX.fullmatch(value) is None
                   for value in trusted_verification_hashes)):
        raise ScannerCollectionDenied("Bounded independent collection input required")
    plan_hash = _checked_plan(plan, binding, current)
    reports, candidates = _checked_reports(plan, reports)
    verified_by_candidate = {}
    for item in verification_receipts:
        if type(item) is not IndependentVerificationReceipt:
            raise ScannerCollectionDenied("Scanner or model advice is not verification")
        if item.candidate_id not in candidates or item.candidate_id in verified_by_candidate:
            raise ScannerCollectionDenied("Unknown or duplicate verification candidate")
        report, _ = candidates[item.candidate_id]
        _checked_verification(item, report=report, binding=binding,
                              current=current,
                              trusted_hashes=trusted_verification_hashes)
        verified_by_candidate[item.candidate_id] = item
    handoffs, rejected, unresolved = [], [], []
    for report in reports:
        for candidate_id in report["candidate_ids"]:
            item = verified_by_candidate.get(candidate_id)
            identity = {"tool": report["tool"],
                "tool_report_id": report["report_id"],
                "scanner_receipt_sha256": report["receipt_sha256"],
                "candidate_id": candidate_id}
            if item is None or item.decision == "unresolved":
                unresolved.append({**identity, "status": "unresolved",
                    "verification_receipt_sha256": (None if item is None else
                                                     item.receipt_sha256)})
            elif item.decision == "rejected":
                rejected.append({**identity, "status": "rejected",
                    "verification_receipt_sha256": item.receipt_sha256})
            else:
                handoff = {**identity, "owner_id": binding.owner_id,
                    "program_id": binding.program_id,
                    "authorization_id": binding.authorization_id,
                    "policy_sha256": binding.policy_sha256,
                    "expires_at": int(binding.expires_at.timestamp()),
                    "scope_binding_sha256": report["scope_binding_sha256"],
                    "verification_receipt_sha256": item.receipt_sha256,
                    "positive_evidence_sha256": item.positive_evidence_sha256,
                    "negative_control_sha256": item.negative_control_sha256,
                    "impact_evidence_sha256": item.impact_evidence_sha256,
                    "status": "verified", "verification_complete": True,
                    "report_eligible": False, "submission_authorized": False}
                handoff["handoff_id"] = _digest(handoff)
                handoffs.append(handoff)
    value = {"profile": "offline_campaign_collector_v1",
        "owner_id": binding.owner_id,
        "program_id": binding.program_id,
        "authorization_id": binding.authorization_id,
        "policy_sha256": binding.policy_sha256,
        "expires_at": int(binding.expires_at.timestamp()),
        "plan_sha256": plan_hash,
        "scanner_report_sha256s": [row["receipt_sha256"] for row in reports],
        "candidate_count": len(candidates),
        "verified_handoffs": handoffs,
        "rejected_audit": rejected,
        "unresolved": unresolved}
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode()
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ScannerCollectionDenied("Collector output is not bounded JSON") from exc
    if len(encoded) > MAX_OUTPUT_BYTES:
        raise ScannerCollectionDenied("Collector output exceeds bound")
    value["collector_sha256"] = hashlib.sha256(encoded).hexdigest()
    return value
