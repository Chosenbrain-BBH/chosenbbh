"""Bind one existing offline scanner job to one reviewed campaign stage.

This adapter does not create approvals, jobs, target traffic, model requests, or
submissions. Its grant must come from an independent trusted review record;
the queued job is never allowed to manufacture its own campaign permission.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sys

from .scanner_campaign_execution import (
    CampaignExecutionDenied, PlannedStage, StageResult, _digest, _stage_shape,
)
from .scanner_jobs import (
    ScannerQueue, _exact_queued_job_binding, _receipt, run_once,
)


_OFFLINE_SOURCE_OPERATIONS = {
    "semgrep": ("READ_ONLY_STATIC_CODE_ANALYSIS",),
    "gitleaks": ("READ_ONLY_STATIC_CODE_ANALYSIS",),
    "sql_lexical_review": ("READ_ONLY_STATIC_CODE_ANALYSIS",),
    "trivy": ("READ_ONLY_STATIC_CODE_ANALYSIS",),
    "checkov": ("READ_ONLY_STATIC_CODE_ANALYSIS",),
    "slither": ("READ_ONLY_STATIC_CODE_ANALYSIS",),
    "forge": ("EXECUTE_LOCAL_CONTRACT_TESTS",),
    "echidna": ("EXECUTE_LOCAL_CONTRACT_TESTS",),
}
_BINDING_FIELDS = {
    "job_id": "job_id", "owner_id": "owner_id",
    "approval_id": "approval_id", "program_id": "program_id",
    "policy_sha256": "policy_sha256", "source_path": "source_path",
    "source_sha256": "source_sha256", "tool": "tool_id",
    "expected_version": "expected_version",
    "expected_executable_path": "expected_executable_path",
    "expected_executable_sha256": "expected_executable_sha256",
    "retained_until": "retained_until", "expires_at": "approval_expires_at",
    "profile_sha256": "profile_sha256",
    "approval_binding_sha256": "approval_binding_sha256",
}
_MAX_SAVED_BYTES = 512 * 1024


def _digest_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


@dataclass(frozen=True)
class TrustedExactSourceStageGrant:
    """Separately authorized, immutable identity of one queued local job.

    ``expected_job_binding_sha256`` is the digest of the entire independently
    reviewed projection returned by ``ScannerQueue.pending_job_binding``. It
    also covers policy reference/times and the approved tool profile, not just
    the explicit fields below. Callers must not create this grant from the
    queue response during execution.
    """

    job_id: str
    owner_id: str
    program_id: str
    approval_id: str
    campaign_authorization_id: str
    policy_sha256: str
    source_artifact_id: str
    source_path: str
    source_sha256: str
    tool_id: str
    expected_version: str
    expected_executable_path: str
    expected_executable_sha256: str
    retained_until: int
    approval_expires_at: int
    profile_sha256: str
    approval_binding_sha256: str
    expected_job_binding_sha256: str
    stage_expires_at: int
    stage_report_id: str


def exact_source_stage_attestation_sha256(grant: TrustedExactSourceStageGrant) -> str:
    """Pin the campaign capability to this job, approval, and installed tool."""
    if type(grant) is not TrustedExactSourceStageGrant:
        raise CampaignExecutionDenied("Separately trusted source stage grant required")
    return _digest({"profile": "exact-offline-source-worker-stage-v1",
        "job_id": grant.job_id,
        "approval_id": grant.approval_id,
        "tool_id": grant.tool_id,
        "expected_version": grant.expected_version,
        "expected_executable_path": grant.expected_executable_path,
        "expected_executable_sha256": grant.expected_executable_sha256,
        "approval_binding_sha256": grant.approval_binding_sha256,
        "profile_sha256": grant.profile_sha256,
        "expected_job_binding_sha256": grant.expected_job_binding_sha256})


def _matches(stage: PlannedStage, grant: TrustedExactSourceStageGrant,
             binding: object) -> bool:
    if (type(stage) is not PlannedStage or not _stage_shape(stage)
            or not stage.runnable or stage.phase != "source"
            or type(grant) is not TrustedExactSourceStageGrant
            or grant.tool_id not in _OFFLINE_SOURCE_OPERATIONS
            or stage.tool_id != grant.tool_id
            or stage.operations != _OFFLINE_SOURCE_OPERATIONS[grant.tool_id]
            or stage.estimated_requests != 0
            or stage.target != grant.source_artifact_id
            or stage.expected_artifact_sha256 != grant.source_sha256
            or stage.authorization_id != grant.campaign_authorization_id
            or stage.owner_id != grant.owner_id
            or stage.policy_sha256 != grant.policy_sha256
            or stage.expires_at != grant.stage_expires_at
            or stage.report_id != grant.stage_report_id
            or type(grant.retained_until) is not int
            or type(grant.approval_expires_at) is not int
            or not 0 < stage.expires_at <= grant.retained_until
            or stage.expires_at > grant.approval_expires_at
            or stage.tool_attestation_sha256 !=
               exact_source_stage_attestation_sha256(grant)
            or type(binding) is not dict
            or set(binding) != set(_BINDING_FIELDS) | {
                "policy_reference", "policy_collected_at", "policy_expires_at"}
            or _digest(binding) != grant.expected_job_binding_sha256):
        return False
    return all(binding[field] == getattr(grant, attribute)
               for field, attribute in _BINDING_FIELDS.items())


def _reduce_saved_result(stage: PlannedStage,
                         grant: TrustedExactSourceStageGrant,
                         binding: object, saved: object) -> StageResult:
    if (type(binding) is not dict or type(saved) is not dict
            or binding.get("job_id") != grant.job_id
            or binding.get("owner_id") != grant.owner_id
            or binding.get("program_id") != grant.program_id
            or binding.get("approval_id") != grant.approval_id
            or binding.get("policy_sha256") != grant.policy_sha256
            or binding.get("source_sha256") != grant.source_sha256
            or binding.get("tool") != grant.tool_id
            or binding.get("retained_until") != grant.retained_until
            or _digest(saved) != binding.get("saved_receipt_sha256")
            or len(json.dumps(saved, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False).encode("utf-8")) > _MAX_SAVED_BYTES
            or saved.get("profile") != "bounded-local-scanner-job-v1"
            or saved.get("tool") != stage.tool_id
            or saved.get("tool_version") != grant.expected_version
            or saved.get("policy_sha256") != stage.policy_sha256
            or saved.get("source_sha256") != stage.expected_artifact_sha256
            or saved.get("executable_sha256") != grant.expected_executable_sha256
            or saved.get("expires_at") != grant.retained_until
            or saved.get("scanner_execution_performed") is not True
            or any(saved.get(field) is not False for field in
                   ("validation_performed", "report_eligible",
                    "submission_authorized"))):
        raise CampaignExecutionDenied("Saved local scanner report is not stage-bound")
    native = saved.get("report_sha256")
    observations = saved.get("observations")
    if (type(native) is not str or len(native) != 64
            or any(char not in "0123456789abcdef" for char in native)
            or type(observations) is not list or len(observations) > 200
            or saved.get("suspected_count") != len(observations)):
        raise CampaignExecutionDenied("Saved local scanner report is incomplete")
    candidates = []
    for item in observations:
        if (type(item) is not dict or item.get("status") != "suspected"
                or type(item.get("observation_id")) is not str
                or len(item["observation_id"]) != 64
                or any(char not in "0123456789abcdef"
                       for char in item["observation_id"])):
            raise CampaignExecutionDenied("Saved scanner observation is not suspected")
        candidates.append(item["observation_id"])
    if len(set(candidates)) != len(candidates):
        raise CampaignExecutionDenied("Duplicate scanner observations denied")
    if stage.tool_id == "sql_lexical_review":
        if (saved.get("coverage_kind") not in {
                    "no_sql_files", "bounded_ast_and_lexical_review",
                    "bounded_partial_ast_and_lexical_review"}
                or saved.get("parse_status") not in {
                    "not_applicable", "parsed", "partial"}
                or saved.get("dialect_status") != "undetermined"
                or type(saved.get("opaque_regions")) is not int
                or not 0 <= saved["opaque_regions"] <= 1_000_000):
            raise CampaignExecutionDenied(
                "SQL source coverage receipt is incomplete")
        return StageResult(native, tuple(candidates), 0, True,
            coverage_kind=saved["coverage_kind"],
            parse_status=saved["parse_status"],
            dialect_status=saved["dialect_status"],
            opaque_regions=saved["opaque_regions"])
    return StageResult(native, tuple(candidates), 0, True)


def run_exact_source_job_stage(stage: PlannedStage, *, queue: ScannerQueue,
                               actor: dict,
                               grant: TrustedExactSourceStageGrant,
                               native_evidence_sink=None,
                               shutdown=None) -> StageResult:
    """Run exactly one already-approved offline source job after two matches.

    The first comparison occurs before claim. ``run_once`` repeats it against
    the approval it actually claimed, immediately before any scanner launcher.
    A failed/uncertain exact job is never substituted with another queued job.
    """
    if (native_evidence_sink is not None
            and not callable(native_evidence_sink)):
        raise CampaignExecutionDenied("Native verifier evidence sink required")
    if (type(queue) is not ScannerQueue or type(actor) is not dict
            or actor.get("id") != getattr(grant, "owner_id", None)
            or type(grant) is not TrustedExactSourceStageGrant):
        raise CampaignExecutionDenied("Exact local scanner queue and owner required")
    if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        raise CampaignExecutionDenied("Verified offline source worker isolation unavailable")
    pending = queue.pending_job_binding(actor, grant.job_id)
    if not _matches(stage, grant, pending):
        raise CampaignExecutionDenied("Queued source job differs from trusted campaign stage")

    def pre_run_admit(claimed_job, approval) -> bool:
        actual = _exact_queued_job_binding(claimed_job, approval)
        return _matches(stage, grant, actual)

    def handoff_native_result(claimed_job, approval, result,
                              native_report: bytes) -> None:
        if not _matches(stage, grant,
                        _exact_queued_job_binding(claimed_job, approval)):
            raise CampaignExecutionDenied("Scanner result authority changed")
        saved = _receipt(result, approval)
        observations = saved.get("observations")
        if not observations:
            return
        if (type(native_report) is not bytes
                or len(native_report) > 8 * 1024 * 1024
                or _digest_bytes(native_report) != saved.get("report_sha256")):
            raise CampaignExecutionDenied(
                "Suspected source findings lack their exact native report")
        if native_evidence_sink is None:
            return
        for observation in observations:
            native_evidence_sink(stage, saved["report_sha256"],
                observation["observation_id"], native_report)

    if run_once(queue.engine, job_id=grant.job_id, shutdown=shutdown,
                pre_run_admit=pre_run_admit,
                result_handoff=(handoff_native_result
                    if native_evidence_sink is not None else None)) is not True:
        raise CampaignExecutionDenied("Exact source job could not be claimed")
    bound = queue.result_binding(actor, grant.job_id)
    saved = queue.result(actor, grant.job_id)
    result = _reduce_saved_result(stage, grant, bound, saved)
    if queue.result_binding(actor, grant.job_id) != bound:
        raise CampaignExecutionDenied("Saved scanner report changed during reduction")
    return result
