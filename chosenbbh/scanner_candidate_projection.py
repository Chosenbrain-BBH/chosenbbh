"""Project a retained source-suite receipt into unverified advisory candidates.

Only a caller that has already fetched an integrity-checked ``ScannerQueue.result``
and independently checked the trusted owner/program binding may use this module.
This does not authorize a model call, target test, finding, or submission.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Mapping


PROFILE = "offline_source_suite_v2"
MAX_OBSERVATIONS = 200
MAX_RECEIPT_BYTES = 512 * 1024
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_TOOL_SPECS = (
    ("semgrep", "code_review_prompt", "1.181.0", "offline_code_review"),
    ("gitleaks", "suspected_secret_candidate", "8.30.1", "offline_secret_review"),
    ("trivy", "unverified_dependency_advisory", "0.76.0", "offline_dependency_review"),
    ("checkov", "suspected_iac_configuration", "3.3.29", "offline_iac_review"),
)
_RECEIPT_KEYS = frozenset({
    "profile", "tool", "tool_version", "policy_sha256", "source_sha256",
    "semgrep_executable_sha256", "semgrep_environment_sha256",
    "gitleaks_executable_sha256", "gitleaks_config_sha256",
    "trivy_executable_sha256", "checkov_executable_sha256",
    "checkov_environment_sha256", "fixed_rule_sha256",
    "db_metadata_sha256", "db_sha256", "report_sha256",
    "source_files", "coverage_counts", "language_counts", "secret_coverage",
    "iac_coverage", "suspected_count", "observations",
    "scanner_execution_performed", "live_target_scanned", "validation_performed",
    "report_eligible", "submission_authorized", "expires_at",
})
_REPORT_KEYS = frozenset({
    "tool", "status", "input_sha256", "native_report_sha256",
    "suspected_count", "observation_ids", "validation_performed",
    "report_eligible", "submission_authorized", "report_id",
})
_OBSERVATION_KEYS = {
    "code_review_prompt": frozenset({"kind", "observation_id", "rule_id",
        "path_sha256", "source_sha256", "line", "evidence_sha256", "status"}),
    "suspected_secret_candidate": frozenset({"kind", "observation_id",
        "rule_sha256", "path_sha256", "source_sha256", "line",
        "evidence_sha256", "status"}),
    "unverified_dependency_advisory": frozenset({"kind", "observation_id",
        "rule_id", "path_sha256", "source_sha256",
        "package_identity_sha256", "status"}),
    "suspected_iac_configuration": frozenset({"kind", "observation_id",
        "rule_id", "path_sha256", "source_sha256",
        "resource_key_sha256", "status"}),
}
_SIGNAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+\-]{0,199}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:\-]{0,199}\Z")


class ScannerCandidateDenied(ValueError):
    """Receipt, source identity, retention, or advisory projection is invalid."""


def _sha(value: object) -> str:
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise ScannerCandidateDenied("Lowercase SHA-256 identity required")
    return value


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ScannerCandidateBinding:
    """Trusted owner/program context for one exact local source snapshot.

    ``asset_sha256`` must equal the source manifest digest. It denotes this local
    source snapshot, never a live domain. ``expires_at`` cannot exceed the
    scanner receipt retention deadline. The receipt itself has no owner/program,
    so the caller must obtain these from the same checked job/approval.
    """

    owner_id: str
    program_id: str
    policy_sha256: str
    source_sha256: str
    asset_sha256: str
    expires_at: datetime

    def require_current(self, *, current: datetime, receipt_expiry: int) -> None:
        if (type(self.owner_id) is not str
                or _IDENTIFIER.fullmatch(self.owner_id) is None
                or type(self.program_id) is not str
                or _IDENTIFIER.fullmatch(self.program_id) is None):
            raise ScannerCandidateDenied("Trusted owner and program required")
        for value in (self.policy_sha256, self.source_sha256, self.asset_sha256):
            _sha(value)
        if self.asset_sha256 != self.source_sha256:
            raise ScannerCandidateDenied("Local asset differs from pinned source")
        if (not isinstance(self.expires_at, datetime) or self.expires_at.tzinfo is None
                or self.expires_at.utcoffset() is None
                or not current < self.expires_at
                or self.expires_at.timestamp() > receipt_expiry):
            raise ScannerCandidateDenied("Candidate binding expired or outlives source evidence")


def _source_files(receipt: Mapping) -> dict[str, str]:
    rows = receipt["source_files"]
    if type(rows) is not list or not 1 <= len(rows) <= 100:
        raise ScannerCandidateDenied("Bounded source coverage required")
    identities = {}
    statuses = {name: 0 for name in ("analyzed", "failed", "unsupported",
                                     "not_run", "excluded")}
    languages: dict[str, dict[str, int]] = {}
    for row in rows:
        if (type(row) is not dict or set(row) !=
                {"path_sha256", "content_sha256", "language", "status"}
                or type(row["language"]) is not str
                or not 1 <= len(row["language"]) <= 40
                or type(row["status"]) is not str
                or row["status"] not in {"analyzed", "unsupported", "excluded"}):
            raise ScannerCandidateDenied("Source coverage row invalid")
        path, content = _sha(row["path_sha256"]), _sha(row["content_sha256"])
        if path in identities:
            raise ScannerCandidateDenied("Duplicate source path identity")
        identities[path] = content
        statuses[row["status"]] += 1
        language = languages.setdefault(row["language"], {"total": 0, **{
            name: 0 for name in statuses}})
        language["total"] += 1
        language[row["status"]] += 1
    if (receipt["coverage_counts"] != statuses
            or receipt["language_counts"] != languages):
        raise ScannerCandidateDenied("Source coverage summary differs from its files")
    secret = receipt["secret_coverage"]
    iac = receipt["iac_coverage"]
    if (type(secret) is not dict or set(secret) != {"analyzed", "excluded"}
            or any(type(secret[name]) is not int or secret[name] < 0 for name in secret)
            or secret["analyzed"] + secret["excluded"] != len(rows)
            or type(iac) is not dict or set(iac) != {"analyzed", "suspected"}
            or any(type(iac[name]) is not int or iac[name] < 0 for name in iac)
            or iac["analyzed"] > len(rows) or iac["suspected"] > MAX_OBSERVATIONS):
        raise ScannerCandidateDenied("Subtool coverage summary is invalid")
    return identities


def _observations(receipt: Mapping, files: dict[str, str]) -> tuple[dict, ...]:
    rows = receipt["observations"]
    if (type(rows) is not list or len(rows) > MAX_OBSERVATIONS
            or type(receipt["suspected_count"]) is not int
            or receipt["suspected_count"] != len(rows)):
        raise ScannerCandidateDenied("Candidate count differs from scanner receipt")
    seen = set()
    file_status = {row["path_sha256"]: row["status"]
                   for row in receipt["source_files"]}
    checked = []
    for row in rows:
        kind = row.get("kind") if type(row) is dict else None
        if (type(kind) is not str or kind not in _OBSERVATION_KEYS
                or set(row) != _OBSERVATION_KEYS[kind]
                or row["status"] != "suspected"):
            raise ScannerCandidateDenied("Only exact suspected lead metadata allowed")
        identifier = _sha(row["observation_id"])
        path = _sha(row["path_sha256"])
        content = _sha(row["source_sha256"])
        if identifier in seen or files.get(path) != content:
            raise ScannerCandidateDenied("Lead differs from exact source coverage")
        if (kind in {"code_review_prompt", "unverified_dependency_advisory"}
                and file_status[path] != "analyzed"):
            raise ScannerCandidateDenied("Code or dependency lead lacks analyzed coverage")
        seen.add(identifier)
        for field in ("evidence_sha256", "rule_sha256", "package_identity_sha256",
                      "resource_key_sha256"):
            if field in row:
                _sha(row[field])
        if "line" in row and (type(row["line"]) is not int or
                              not 1 <= row["line"] <= 100_000):
            raise ScannerCandidateDenied("Lead line is invalid")
        if "rule_id" in row and (type(row["rule_id"]) is not str
                                 or _SIGNAL.fullmatch(row["rule_id"]) is None):
            raise ScannerCandidateDenied("Lead signal is invalid")
        checked.append(row)
    return tuple(checked)


def _reports(receipt: Mapping, binding: ScannerCandidateBinding,
             observations: tuple[dict, ...]) -> tuple[dict | None, ...]:
    if "tool_reports" not in receipt:
        return (None,) * len(_TOOL_SPECS)
    reports = receipt["tool_reports"]
    if type(reports) is not list or len(reports) != len(_TOOL_SPECS):
        raise ScannerCandidateDenied("Exact ordered per-tool reports required")
    checked = []
    for report, (tool, kind, _, _) in zip(reports, _TOOL_SPECS):
        matching = [row["observation_id"] for row in observations if row["kind"] == kind]
        if (type(report) is not dict or set(report) != _REPORT_KEYS
                or report["tool"] != tool
                or type(report["status"]) is not str
                or report["status"] not in {"complete", "not_applicable"}
                or type(report["suspected_count"]) is not int
                or report["suspected_count"] != len(matching)
                or report["observation_ids"] != matching
                or any(report[name] is not False for name in
                       ("validation_performed", "report_eligible", "submission_authorized"))):
            raise ScannerCandidateDenied("Per-tool report disagrees with suspected leads")
        if (report["status"] == "not_applicable"
                and (matching or report["native_report_sha256"] is not None)):
            raise ScannerCandidateDenied("Skipped tool cannot report a completed scan")
        if tool == "gitleaks" and report["status"] != "complete":
            raise ScannerCandidateDenied("Whole-source secret scan is required")
        if report["status"] == "complete":
            _sha(report["native_report_sha256"])
            if report["input_sha256"] is None:
                raise ScannerCandidateDenied("Completed scanner lacks source identity")
        if report["input_sha256"] is not None:
            _sha(report["input_sha256"])
        if tool in {"semgrep", "gitleaks"} and report["input_sha256"] != binding.source_sha256:
            raise ScannerCandidateDenied("Whole-source tool input differs")
        expected = _digest({"owner_id": binding.owner_id,
            "program_id": binding.program_id,
            "policy_sha256": binding.policy_sha256,
            "source_sha256": binding.source_sha256,
            **{key: value for key, value in report.items() if key != "report_id"}})
        if report["report_id"] != expected:
            raise ScannerCandidateDenied("Per-tool report identity differs from owner binding")
        checked.append(report)
    return tuple(checked)


def project_source_suite_candidates(
    receipt: Mapping, binding: ScannerCandidateBinding, *, now: datetime | None = None,
) -> tuple[dict, ...]:
    """Return four ordered per-tool batches of flat *suspected* candidate records.

    Each batch has ``tool``, ``tool_version``, ``method``, ``status``,
    ``report_id``, ``report_sha256``, and ``candidates`` (tuple). Candidate
    records match ``ToolImportBinding``'s metadata schema when a *separate*
    current import review and model-egress permit are supplied by the caller.
    Legacy v2 receipts without ``tool_reports`` remain usable; they carry the
    aggregate report hash as their report identity. No source text is returned.
    """
    current = datetime.now(timezone.utc) if now is None else now
    if (not isinstance(current, datetime) or current.tzinfo is None
            or current.utcoffset() is None or type(binding) is not ScannerCandidateBinding
            or type(receipt) is not dict or set(receipt) not in
            (_RECEIPT_KEYS, _RECEIPT_KEYS | {"tool_reports"})):
        raise ScannerCandidateDenied("Exact retained source-suite receipt required")
    try:
        encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ScannerCandidateDenied("Bounded JSON receipt required") from exc
    if len(encoded) > MAX_RECEIPT_BYTES:
        raise ScannerCandidateDenied("Scanner receipt exceeds source-suite bound")
    expiry = receipt["expires_at"]
    if (type(expiry) is not int or expiry <= int(current.timestamp())
            or receipt["profile"] != PROFILE or receipt["tool"] != "source_suite"
            or receipt["tool_version"] != "2"
            or receipt["policy_sha256"] != binding.policy_sha256
            or receipt["source_sha256"] != binding.source_sha256
            or receipt["scanner_execution_performed"] is not True
            or receipt["live_target_scanned"] is not False
            or any(receipt[name] is not False for name in
                   ("validation_performed", "report_eligible", "submission_authorized"))):
        raise ScannerCandidateDenied("Receipt is expired, promoted, or differs from source binding")
    binding.require_current(current=current, receipt_expiry=expiry)
    report_sha = _sha(receipt["report_sha256"])
    for name in ("semgrep_executable_sha256", "semgrep_environment_sha256",
                 "gitleaks_executable_sha256", "gitleaks_config_sha256",
                 "trivy_executable_sha256", "checkov_executable_sha256",
                 "checkov_environment_sha256", "fixed_rule_sha256",
                 "db_metadata_sha256", "db_sha256"):
        _sha(receipt[name])
    files = _source_files(receipt)
    observations = _observations(receipt, files)
    if receipt["iac_coverage"]["suspected"] != sum(
            row["kind"] == "suspected_iac_configuration" for row in observations):
        raise ScannerCandidateDenied("IaC lead count differs from source-suite receipt")
    reports = _reports(receipt, binding, observations)
    batches = []
    for (tool, kind, version, method), report in zip(_TOOL_SPECS, reports):
        report_id = (report["report_id"] if report is not None else
                     _digest([binding.owner_id, binding.program_id,
                              binding.policy_sha256, binding.source_sha256,
                              report_sha, tool]))
        native_report = (report["native_report_sha256"] if report is not None
                         else report_sha)
        rows = []
        for observation in observations:
            if observation["kind"] != kind:
                continue
            identity = _digest({"report_id": report_id, "observation": observation})
            signal = ("GITLEAKS-SECRET-CANDIDATE" if tool == "gitleaks"
                      else observation["rule_id"])
            candidate = {"tool": tool, "tool_version": version, "method": method,
                "owner_id": binding.owner_id, "program_id": binding.program_id,
                "policy_sha256": binding.policy_sha256,
                "asset_sha256": binding.asset_sha256,
                "source_sha256": observation["source_sha256"],
                "source_manifest_sha256": binding.source_sha256,
                "report_sha256": native_report, "tool_report_id": report_id,
                "observation_id": observation["observation_id"],
                "candidate_id": identity, "evidence_sha256": identity,
                "path_sha256": observation["path_sha256"], "rule_id": signal,
                "status": "suspected", "validation_performed": False,
                "report_eligible": False, "submission_authorized": False}
            if "line" in observation:
                candidate["line"] = observation["line"]
            if tool == "trivy":
                candidate["package_identity_sha256"] = observation["package_identity_sha256"]
            if tool == "checkov":
                candidate["resource_key_sha256"] = observation["resource_key_sha256"]
            if tool == "gitleaks":
                candidate["scanner_rule_sha256"] = observation["rule_sha256"]
            rows.append(candidate)
        batches.append({"tool": tool, "tool_version": version, "method": method,
            "status": report["status"] if report is not None else "legacy_aggregate",
            "report_id": report_id, "report_sha256": native_report,
            "candidates": tuple(rows)})
    return tuple(batches)
