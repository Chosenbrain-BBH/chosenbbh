"""Bounded local-file import of Checkov IaC and Gitleaks JSON reports.

This module does not run a scanner, clone a repository, access cloud accounts,
or read a network. The caller must verify a current, exact program policy and
asset/method permission before supplying an approved grant. An imported report
does not prove its producer scanned the source file; every observation remains
suspected and requires independent validation. Secret/match text is never
returned, logged, or hashed individually.

Supported shapes: Checkov's single-framework JSON report (including --quiet
JSON), and Gitleaks' JSON array. Gitleaks NDJSON, multi-framework Checkov
arrays, live cloud scans, and native binary execution are unsupported.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat

from chosenbbh.policy import PolicyDenied
from chosenbbh.tool_adapters.core import ToolImportBinding, finalize_import


METHODS = {"checkov": "local_iac_static_review", "gitleaks": "local_secret_presence_review"}
IAC_FRAMEWORKS = frozenset({"terraform", "terraform_plan", "cloudformation", "kubernetes",
                            "helm", "dockerfile", "arm", "bicep"})
MAX_SOURCE_BYTES = 2_000_000
MAX_REPORT_BYTES = 2_000_000
MAX_FINDINGS = 200
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,119}\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,79}\Z")


def _text(value: object, label: str, limit: int = 200) -> str:
    if type(value) is not str or not 1 <= len(value) <= limit or not value.strip() or "\x00" in value:
        raise PolicyDenied("Exact bounded " + label + " required")
    return value


def _digest(value: object, label: str) -> str:
    if type(value) is not str or not _SHA.fullmatch(value):
        raise PolicyDenied("Exact SHA-256 for " + label + " required")
    return value


def _utc(value: object, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise PolicyDenied("Timezone-aware " + label + " required")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class ConfigCloudImportGrant:
    """Caller-provided commitment; no permission is minted by this dataclass."""

    owner_id: str
    program_id: str
    asset_id: str
    policy_reference: str
    policy_sha256: str
    policy_collected_at: datetime
    policy_expires_at: datetime
    source_path: Path
    source_sha256: str
    report_path: Path
    report_sha256: str
    tool: str
    tool_version: str
    method: str
    framework: str
    expires_at: datetime
    retained_until: datetime
    max_source_bytes: int
    max_report_bytes: int
    max_findings: int
    approved: bool = False

    def require(self, owner_id: str, program_id: str) -> None:
        now = datetime.now(timezone.utc)
        for key in ("owner_id", "program_id", "asset_id", "policy_reference"):
            _text(getattr(self, key), key, 2000 if key == "policy_reference" else 200)
        for key in ("policy_sha256", "source_sha256", "report_sha256"):
            _digest(getattr(self, key), key)
        if self.approved is not True or (self.owner_id, self.program_id) != (owner_id, program_id):
            raise PolicyDenied("Current owned local-file review approval required")
        if self.tool not in METHODS or self.method != METHODS[self.tool]:
            raise PolicyDenied("Exact supported local-file method required")
        if type(self.tool_version) is not str or not _VERSION.fullmatch(self.tool_version):
            raise PolicyDenied("Bounded declared tool version required")
        if ((self.tool == "checkov" and self.framework not in IAC_FRAMEWORKS)
                or (self.tool == "gitleaks" and self.framework != "")):
            raise PolicyDenied("Exact supported IaC framework required")
        collected = _utc(self.policy_collected_at, "policy collection")
        policy_expiry = _utc(self.policy_expires_at, "policy expiry")
        expiry = _utc(self.expires_at, "approval expiry")
        retention = _utc(self.retained_until, "retention deadline")
        if not collected <= now < retention <= expiry <= policy_expiry:
            raise PolicyDenied("Current policy, approval and bounded retention required")
        if (type(self.max_source_bytes) is not int or not 0 < self.max_source_bytes <= MAX_SOURCE_BYTES
                or type(self.max_report_bytes) is not int or not 0 < self.max_report_bytes <= MAX_REPORT_BYTES
                or type(self.max_findings) is not int or not 0 < self.max_findings <= MAX_FINDINGS):
            raise PolicyDenied("Finite local-file import resources required")
        for path in (self.source_path, self.report_path):
            if (not isinstance(path, Path) or not path.is_absolute()
                    or any(part in {".", ".."} for part in path.parts)):
                raise PolicyDenied("Absolute unaliased local artifact path required")
        if self.report_path.suffix != ".json" or self.source_path == self.report_path:
            raise PolicyDenied("Distinct JSON report and source file required")


def capability(tool: str) -> dict:
    if tool not in METHODS:
        raise ValueError("Unsupported local config tool")
    return {"tool": tool, "json_import_supported": True, "ndjson_import_supported": False,
            "binary_present": shutil.which(tool) is not None, "native_execution_supported": False,
            "cloud_or_network_execution_supported": False}


def _meta(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_nofollow(path: Path) -> int:
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for index, component in enumerate(path.parts[1:]):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if index < len(path.parts) - 2:
                flags |= os.O_DIRECTORY
            child = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read_exact(path: Path, expected_sha: str, limit: int, *, private: bool = False) -> tuple[bytes, tuple]:
    try:
        descriptor = _open_nofollow(path)
        try:
            before = os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or not 0 < before.st_size <= limit
                    or (private and before.st_mode & 0o077)):
                raise PolicyDenied("Local artifact file type or size rejected")
            with os.fdopen(descriptor, "rb", closefd=False) as source:
                data = source.read(limit + 1)
            if (len(data) != before.st_size or len(data) > limit
                    or _meta(before) != _meta(os.fstat(descriptor))
                    or hashlib.sha256(data).hexdigest() != expected_sha):
                raise PolicyDenied("Local artifact digest or metadata changed")
            return data, _meta(before)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise PolicyDenied("Local artifact unavailable or linked") from exc


def _assert_same(path: Path, expected: tuple) -> None:
    try:
        descriptor = _open_nofollow(path)
        try:
            if _meta(os.fstat(descriptor)) != expected:
                raise PolicyDenied("Local artifact changed during import")
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise PolicyDenied("Local artifact unavailable or linked") from exc


def _unique_pairs(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def _parse(data: bytes) -> object:
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise PolicyDenied("Invalid structured local tool report") from exc


def _same_file(value: object, source_name: str) -> str:
    path = _text(value, "local report file", 1024).replace("\\", "/")
    if ".." in path.split("/") or PurePosixPath(path).name != source_name:
        raise PolicyDenied("Report refers to another source file")
    return hashlib.sha256(path.encode()).hexdigest()


def _checkov(report: object, grant: ConfigCloudImportGrant) -> tuple[list[dict], int]:
    if type(report) is not dict or report.get("check_type") != grant.framework:
        raise PolicyDenied("Exact single-framework Checkov report required")
    results = report.get("results")
    summary = report.get("summary")
    if type(results) is not dict or type(summary) is not dict:
        raise PolicyDenied("Checkov results and summary required")
    failed = results.get("failed_checks")
    if type(failed) is not list or len(failed) > grant.max_findings:
        raise PolicyDenied("Bounded Checkov failures required")
    for key in ("passed", "failed", "skipped", "parsing_errors", "resource_count"):
        if type(summary.get(key)) is not int or summary[key] < 0:
            raise PolicyDenied("Complete Checkov summary required")
    if (summary["failed"] != len(failed) or summary["parsing_errors"] != 0
            or summary["resource_count"] == 0 or summary.get("checkov_version") != grant.tool_version):
        raise PolicyDenied("Checkov report incomplete or version changed")
    for key, count in (("passed_checks", summary["passed"]),
                       ("skipped_checks", summary["skipped"])):
        if key in results and (type(results[key]) is not list or len(results[key]) != count):
            raise PolicyDenied("Checkov summary does not match results")
    if "parsing_errors" in results and results["parsing_errors"] != []:
        raise PolicyDenied("Checkov parsing errors present")
    observations = []
    for index, row in enumerate(failed):
        if type(row) is not dict:
            raise PolicyDenied("Malformed Checkov failure")
        rule = _text(row.get("check_id"), "Checkov rule", 120)
        check_result = row.get("check_result")
        if not _RULE.fullmatch(rule) or type(check_result) is not dict or check_result.get("result") != "FAILED":
            raise PolicyDenied("Noncanonical Checkov failed check")
        file_sha = _same_file(row.get("file_path"), grant.source_path.name)
        resource = row.get("resource", "")
        if type(resource) is not str or len(resource) > 1024 or "\x00" in resource:
            raise PolicyDenied("Malformed Checkov resource identifier")
        observations.append({"rule_id": "CHECKOV-FAILED-CHECK",
                             "scanner_rule_sha256": hashlib.sha256(rule.encode()).hexdigest(),
                             "source_file_key_sha256": file_sha,
                             "resource_key_sha256": hashlib.sha256(resource.encode()).hexdigest(),
                             "index": index})
    return observations, summary["passed"] + summary["failed"] + summary["skipped"]


def _gitleaks(report: object, grant: ConfigCloudImportGrant) -> tuple[list[dict], int]:
    if type(report) is not list or len(report) > grant.max_findings:
        raise PolicyDenied("Bounded Gitleaks JSON array required")
    observations = []
    for index, row in enumerate(report):
        if type(row) is not dict:
            raise PolicyDenied("Malformed Gitleaks finding")
        rule = _text(row.get("RuleID"), "Gitleaks rule", 120)
        line = row.get("StartLine")
        if not _RULE.fullmatch(rule) or type(line) is not int or not 1 <= line <= 10_000_000:
            raise PolicyDenied("Noncanonical Gitleaks finding identity")
        file_sha = _same_file(row.get("File"), grant.source_path.name)
        # Deliberately ignore Secret, Match, Description, Message and Fingerprint.
        # Fingerprint can contain paths or other attacker-controlled text.
        observations.append({"rule_id": "GITLEAKS-SECRET-CANDIDATE",
                             "scanner_rule_sha256": hashlib.sha256(rule.encode()).hexdigest(),
                             "source_file_key_sha256": file_sha,
                             "line": line, "index": index})
    return observations, len(report)


def import_local_report(grant: ConfigCloudImportGrant, owner_id: str, program_id: str) -> dict:
    """Return redacted, suspected-only observations from exact local bytes."""
    grant.require(owner_id, program_id)
    _, source_meta = _read_exact(grant.source_path, grant.source_sha256, grant.max_source_bytes)
    report_bytes, report_meta = _read_exact(grant.report_path, grant.report_sha256,
                                           grant.max_report_bytes, private=True)
    report = _parse(report_bytes)
    observations, analyzed = (_checkov(report, grant) if grant.tool == "checkov"
                              else _gitleaks(report, grant))
    _assert_same(grant.source_path, source_meta)
    _assert_same(grant.report_path, report_meta)
    grant.require(owner_id, program_id)
    base = {"owner_id": grant.owner_id, "program_id": grant.program_id,
            "asset_id": grant.asset_id, "asset_kind": "local_file",
            "asset_sha256": grant.source_sha256, "source_sha256": grant.source_sha256,
            "policy_reference": grant.policy_reference, "policy_sha256": grant.policy_sha256,
            "policy_collected_at": grant.policy_collected_at.isoformat(),
            "policy_expires_at": grant.policy_expires_at.isoformat(),
            "method": grant.method, "tool": grant.tool, "tool_version": grant.tool_version,
            "evidence_sha256": grant.report_sha256, "report_sha256": grant.report_sha256,
            "retained_until": grant.retained_until.isoformat(),
            "execution_mode": "imported_unverified_report", "native_execution": False,
            "cloud_execution": False, "network_execution": False,
            "validation_performed": False, "report_eligible": False,
            "submission_authorized": False}
    normalized = []
    for finding in observations:
        item = dict(base, **finding, status="suspected")
        item["observation_id"] = hashlib.sha256((grant.tool + "\x00" + grant.source_sha256
            + "\x00" + grant.report_sha256 + "\x00" + str(finding["index"])).encode()).hexdigest()
        normalized.append(item)
    checked = finalize_import(normalized, ToolImportBinding(
        owner_id=grant.owner_id, program_id=grant.program_id,
        policy_sha256=grant.policy_sha256,
        asset_sha256=(grant.source_sha256,), tool=grant.tool,
        methods=(grant.method,), expires_at=min(grant.expires_at,
            grant.retained_until, grant.policy_expires_at), approved=grant.approved,
        max_observations=grant.max_findings,
    ))
    return dict(base, analyzed_items=analyzed, suspected_count=len(checked),
                observations=list(checked))
