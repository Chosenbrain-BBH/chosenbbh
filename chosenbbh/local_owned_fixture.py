"""Ephemeral, offline-only verifier acceptance job for local development."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from .owned_test_dispatch import (
    MAX_GRANT_LIFETIME, OwnedJobAdapter, OwnedJobGrant,
    OwnedTestDispatchDenied, OwnedTestJobDispatcher,
)
from .owned_test_jobs import LOCAL_FIXTURE_SHA256, LOCAL_FIXTURE_TARGET
from .scanner_campaign_execution import StageResult
from .scanner_campaign_plan import ToolCapability
from .scanner_collector import (
    IndependentVerificationReceipt, verification_receipt_digest,
)


JOB_ID = "owned-local-verifier-fixture"
TOOL_ID = "owned_local_verifier_fixture"
PROGRAM_ID = "owner-job-local-verifier-fixture"
PROFILE = "owned-local-verifier-fixture-v1"
FIXTURE_PATH = (Path(__file__).resolve().parents[1] / "tests" / "fixtures"
                / "chosenbbh_local_verifier_fixture.json")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _fixture_bytes() -> bytes:
    try:
        raw = FIXTURE_PATH.read_bytes()
        value = json.loads(raw.decode("ascii"))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise OwnedTestDispatchDenied("Local verifier fixture unavailable") from exc
    if (hashlib.sha256(raw).hexdigest() != LOCAL_FIXTURE_SHA256
            or type(value) is not dict
            or value != {
                "expected_security_impact": False,
                "input": "fixture-marker",
                "schema": "chosenbbh-local-verifier-fixture-v1",
                "sink": "non-sensitive-display-only",
            }):
        raise OwnedTestDispatchDenied("Local verifier fixture hash or content changed")
    return raw


def _candidate_id() -> str:
    return hashlib.sha256(
        ("local-fixture-candidate:" + LOCAL_FIXTURE_SHA256).encode("ascii")
    ).hexdigest()


def _receipt(stage, report: dict, candidate_id: str):
    if (candidate_id != _candidate_id()
            or report.get("candidate_ids") != [candidate_id]
            or type(report.get("report_id")) is not str
            or type(report.get("receipt_sha256")) is not str
            or report.get("native_report_sha256") != _sha(_native_report())):
        raise OwnedTestDispatchDenied("Exact synthetic verifier candidate required")
    fixture = json.loads(_fixture_bytes().decode("ascii"))
    # The positive-control condition is intentionally false: a marker displayed
    # in a non-sensitive sink does not prove a security impact. This offline
    # verifier records a refutation, never a real bug or submission.
    if (fixture["expected_security_impact"] is not False
            or fixture["sink"] != "non-sensitive-display-only"):
        raise OwnedTestDispatchDenied("Synthetic negative control changed")
    observed_at = report["expires_at"] - int(MAX_GRANT_LIFETIME.total_seconds())
    item = IndependentVerificationReceipt(
        tool_report_id=report["report_id"],
        scanner_receipt_sha256=report["receipt_sha256"],
        candidate_id=candidate_id,
        program_id=PROGRAM_ID,
        authorization_id=stage.authorization_id,
        policy_sha256=stage.policy_sha256,
        verifier_id="local_fixture_control_verifier",
        verifier_attestation_sha256=_sha(Path(__file__).read_bytes()),
        observed_at=observed_at,
        decision="rejected",
        basis="negative_control_refutation",
        positive_evidence_sha256=None,
        negative_control_sha256=_sha(
            _fixture_bytes() + b"|no-sensitive-sink|no-impact"),
        impact_evidence_sha256=None,
        receipt_sha256="0" * 64,
    )
    from dataclasses import replace
    return replace(item, receipt_sha256=verification_receipt_digest(item))


def _native_report() -> bytes:
    candidate_id = _candidate_id()
    return json.dumps({
        "profile": PROFILE,
        "fixture_sha256": LOCAL_FIXTURE_SHA256,
        "candidate_ids": [candidate_id],
        "classification_scope": "synthetic_control_only",
        "verification": "synthetic_control_only",
        "network_accessed": False,
        "report_eligible": False,
        "submission_authorized": False,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
       allow_nan=False).encode("ascii")


def build_local_owned_fixture_dispatcher(
        owner_id: str, private_root: Path) -> OwnedTestJobDispatcher:
    """Build a one-job dispatcher that cannot contact external targets."""
    if not isinstance(private_root, Path) or not private_root.is_absolute():
        raise OwnedTestDispatchDenied("Absolute private fixture report path required")
    fixture = _fixture_bytes()
    candidate_id = _candidate_id()

    def preflight():
        _fixture_bytes()

    def run(stage):
        if (stage.tool_id != TOOL_ID or stage.target != LOCAL_FIXTURE_TARGET
                or stage.operations != ("RUN_LOCAL_FIXTURE",)
                or stage.estimated_requests != 0
                or stage.expected_artifact_sha256 != LOCAL_FIXTURE_SHA256):
            raise OwnedTestDispatchDenied("Exact offline fixture stage required")
        raw = _native_report()
        return StageResult(_sha(raw), (candidate_id,), 0, True,
                           redacted_native_report=raw)

    def verify_source_reports(_plan, reports, _binding, checkpoint):
        checkpoint()
        if (type(reports) is not tuple or len(reports) != 1
                or reports[0].get("status") != "complete"
                or reports[0].get("candidate_ids") != [candidate_id]
                or reports[0].get("native_report_sha256") is None):
            raise OwnedTestDispatchDenied(
                "Complete synthetic scanner report must reach verifier")
        checkpoint()

    capability = ToolCapability(
        TOOL_ID, "source", "offline-verifier-fixture-v1",
        _sha(Path(__file__).read_bytes() + fixture), True,
        ("RUN_LOCAL_FIXTURE",), estimated_requests=0)

    adapter = OwnedJobAdapter(
        capability=capability,
        runner=run,
        verify_candidate=lambda stage, report, selected: _receipt(
            stage, report, selected),
        authenticate_verification=lambda receipt: (
            type(receipt) is IndependentVerificationReceipt
            and receipt.verifier_id == "local_fixture_control_verifier"
            and receipt.decision == "rejected"
            and receipt.basis == "negative_control_refutation"
            and receipt.receipt_sha256 == verification_receipt_digest(receipt)),
        verify_source_reports=verify_source_reports,
        read_saved_verification=lambda stage, report, selected: _receipt(
            stage, report, selected),
        preflight=preflight,
    )

    def issue(job_id: str, requested_owner: str) -> OwnedJobGrant:
        if job_id != JOB_ID or requested_owner != owner_id:
            raise OwnedTestDispatchDenied("Local fixture job only")
        now = datetime.now(timezone.utc)
        return OwnedJobGrant.issue(job_id, owner_id,
            authority_source="explicit_owner_request",
            authority_reference="local offline verifier acceptance fixture",
            now=now, lifetime=MAX_GRANT_LIFETIME)

    return OwnedTestJobDispatcher(private_root, owner_id=owner_id,
        adapters={JOB_ID: adapter}, grant_issuer=issue)
