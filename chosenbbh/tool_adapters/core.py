"""Shared integrity gate for imported, unverified tool observations.

This is a local result-import boundary, not a network authorization grant. A
caller must obtain current program authority independently before collecting a
report. No observation leaving this gate can claim to be a validated finding.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from typing import Mapping, Sequence


class ToolImportDenied(ValueError):
    """The imported result cannot be bound to the reviewed local context."""


def _digest(value: object) -> str:
    if type(value) is not str or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ToolImportDenied("A lowercase SHA-256 digest is required")
    return value


@dataclass(frozen=True)
class ToolImportBinding:
    """Expected identities for one bounded offline result import.

    `approved` describes the review of *this local import* only. It must not be
    treated as permission for the underlying tool to contact an external asset.
    """

    owner_id: str
    program_id: str
    policy_sha256: str
    asset_sha256: tuple[str, ...]
    tool: str
    methods: tuple[str, ...]
    expires_at: datetime
    approved: bool
    max_observations: int = 500
    max_record_bytes: int = 8192
    # Optional values are populated from a trusted stored receipt for a web
    # export. Importers must compare them before exposing parsed candidates.
    export_sha256: str | None = None
    authority_id: str | None = None
    scope_id: str | None = None
    max_requests: int | None = None
    max_cost_microunits: int | None = None
    max_export_bytes: int | None = None

    def require_current(self) -> None:
        if (type(self.owner_id) is not str or not self.owner_id.strip()
                or type(self.program_id) is not str or not self.program_id.strip()
                or type(self.tool) is not str or not self.tool.strip()):
            raise ToolImportDenied("Import owner, program and tool are required")
        _digest(self.policy_sha256)
        if (not isinstance(self.asset_sha256, tuple) or not self.asset_sha256
                or len(set(self.asset_sha256)) != len(self.asset_sha256)):
            raise ToolImportDenied("Distinct exact assets are required")
        for asset in self.asset_sha256:
            _digest(asset)
        if (not isinstance(self.methods, tuple) or not self.methods
                or any(type(method) is not str or not method.strip() for method in self.methods)):
            raise ToolImportDenied("Reviewed methods are required")
        if type(self.max_observations) is not int or not 0 < self.max_observations <= 10000:
            raise ToolImportDenied("Invalid observation limit")
        if type(self.max_record_bytes) is not int or not 256 <= self.max_record_bytes <= 65536:
            raise ToolImportDenied("Invalid record size limit")
        if self.export_sha256 is not None:
            _digest(self.export_sha256)
        for identifier in (self.authority_id, self.scope_id):
            if identifier is not None and (type(identifier) is not str or not identifier.strip()
                    or len(identifier) > 200):
                raise ToolImportDenied("Invalid stored authority or scope identity")
        for limit in (self.max_requests, self.max_cost_microunits, self.max_export_bytes):
            if limit is not None and (type(limit) is not int or not 0 <= limit <= 50_000_000):
                raise ToolImportDenied("Invalid stored import resource limit")
        if self.approved is not True:
            raise ToolImportDenied("Local import review is missing")
        if (not isinstance(self.expires_at, datetime) or self.expires_at.tzinfo is None
                or datetime.now(timezone.utc) >= self.expires_at):
            raise ToolImportDenied("Local import review expired")


_FORBIDDEN_KEYS = frozenset({
    "verified", "confirmed", "validated", "validation_status", "vulnerability_status",
    "severity", "report", "report_status", "submission_status", "submitted",
    "paid", "payout", "reward", "estimated_reward", "raw_report", "raw_evidence",
    "request_body", "response_body", "secret", "token", "credential",
})


def finalize_import(records: Sequence[Mapping], binding: ToolImportBinding) -> tuple[dict, ...]:
    """Check provenance and strip no fields; reject ambiguous or promoted data.

    The returned records are suitable for a suspected-candidate queue only.
    Separate reproduced evidence and platform rules govern report eligibility.
    """
    binding.require_current()
    if not isinstance(records, (list, tuple)) or len(records) > binding.max_observations:
        raise ToolImportDenied("Observation count exceeds the reviewed limit")
    accepted: list[dict] = []
    seen: set[str] = set()
    for candidate in records:
        binding.require_current()
        if type(candidate) is not dict or any(type(key) is not str for key in candidate):
            raise ToolImportDenied("Observation must be a string-keyed object")
        for value in candidate.values():
            if type(value) not in (str, int, bool, type(None)):
                raise ToolImportDenied("Observation must contain only flat scalar metadata")
            if type(value) is str and len(value) > 2000:
                raise ToolImportDenied("Observation text exceeds the metadata limit")
        if _FORBIDDEN_KEYS.intersection(candidate):
            raise ToolImportDenied("Imported observation contains a promoted or sensitive field")
        if (candidate.get("tool") != binding.tool
                or candidate.get("method") not in binding.methods
                or candidate.get("policy_sha256") != binding.policy_sha256
                or candidate.get("asset_sha256") not in binding.asset_sha256):
            raise ToolImportDenied("Observation differs from the reviewed tool, policy, asset or method")
        if ("owner_id" in candidate and candidate["owner_id"] != binding.owner_id
                or "program_id" in candidate and candidate["program_id"] != binding.program_id):
            raise ToolImportDenied("Observation belongs to another owner or program")
        if type(candidate.get("tool_version")) is not str or not candidate["tool_version"].strip():
            raise ToolImportDenied("Tool version is required")
        _digest(candidate.get("evidence_sha256"))
        for optional_digest in ("source_sha256", "report_sha256", "candidate_asset_sha256",
                                "contract_sha256", "observation_id"):
            if optional_digest in candidate:
                _digest(candidate[optional_digest])
        if (candidate.get("status") != "suspected"
                or candidate.get("validation_performed") is not False
                or candidate.get("report_eligible") is not False
                or candidate.get("submission_authorized") is not False):
            raise ToolImportDenied("Tool output cannot claim validation or submission eligibility")
        try:
            encoded = json.dumps(candidate, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        except (TypeError, ValueError, UnicodeError) as exc:
            raise ToolImportDenied("Observation is not bounded JSON") from exc
        if len(encoded) > binding.max_record_bytes:
            raise ToolImportDenied("Observation exceeds the reviewed size limit")
        identity = hashlib.sha256(encoded).hexdigest()
        if identity in seen:
            continue
        seen.add(identity)
        accepted.append(dict(candidate))
    return tuple(accepted)


def reject_unproven(record: Mapping, *, reason: str) -> dict:
    """Archive a false-positive decision without erasing its evidence lineage."""
    if (not isinstance(record, Mapping) or record.get("status") != "suspected"
            or record.get("validation_performed") is not False
            or record.get("report_eligible") is not False
            or record.get("submission_authorized") is not False):
        raise ToolImportDenied("Only an unvalidated candidate can be rejected here")
    evidence = _digest(record.get("evidence_sha256"))
    if type(reason) is not str or not 1 <= len(reason.strip()) <= 1000:
        raise ToolImportDenied("A bounded rejection reason is required")
    return {
        "status": "rejected_unproven",
        "evidence_sha256": evidence,
        "reason": reason.strip(),
        "decision_sha256": hashlib.sha256(
            (evidence + "\n" + reason.strip()).encode("utf-8")
        ).hexdigest(),
        "validation_performed": False,
        "report_eligible": False,
        "submission_authorized": False,
    }
