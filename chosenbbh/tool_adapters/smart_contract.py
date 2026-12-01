"""Fail-closed import of local Solidity research reports.

This is an *importer*, not a runner or an authorization service. A trusted
caller must establish a current program/scope approval before constructing a
grant. Imported tool output is untrusted and does not prove which source was
analyzed, whether the producer used a chain RPC, or whether a vulnerability is
real. No Solidity compiler, project script, wallet, RPC, or external command is
invoked here. A future native runner needs a separate, reviewed isolation path.

Supported import shapes are Slither ``--json`` detector output, Echidna's JSON
campaign output, and Forge's JSON suite/test result mapping. Output formats can
change across tool versions; unknown shapes fail closed rather than silently
interpreting them as findings.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat

from chosenbbh.policy import PolicyDenied
from chosenbbh.tool_adapters.core import ToolImportBinding, finalize_import


MAX_SOURCE_BYTES = 2_000_000
MAX_REPORT_BYTES = 2_000_000
MAX_FINDINGS = 200
METHODS = {
    "slither": "local_contract_static_analysis",
    "forge": "local_contract_unit_test_review",
    "echidna": "local_contract_property_fuzz_review",
}
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_RULE = re.compile(r"[a-z0-9][a-z0-9._-]{0,119}\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,79}\Z")


def _text(value: object, *, label: str, maximum: int = 200) -> str:
    if (type(value) is not str or not 1 <= len(value) <= maximum
            or not value.strip() or "\x00" in value):
        raise PolicyDenied("Exact bounded " + label + " required")
    return value


def _sha(value: object, *, label: str) -> str:
    if type(value) is not str or not _SHA.fullmatch(value):
        raise PolicyDenied("Exact SHA-256 for " + label + " required")
    return value


def _date(value: object, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise PolicyDenied("Timezone-aware " + label + " required")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class ContractImportGrant:
    """A caller-supplied commitment, never an independently verified grant.

    ``source_sha256`` and ``report_sha256`` bind exact local bytes. The caller
    must separately verify that ``policy_sha256`` is the current reviewed rule
    document, ``asset_id`` is in scope, ``method`` is allowed, and ``approved``
    comes from an authoritative owner approval. This object grants no network
    or submission permission.
    """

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
    expires_at: datetime
    retained_until: datetime
    max_source_bytes: int
    max_report_bytes: int
    max_findings: int
    approved: bool = False

    def require(self, owner_id: str, program_id: str) -> None:
        now = datetime.now(timezone.utc)
        for label in ("owner_id", "program_id", "asset_id", "policy_reference"):
            _text(getattr(self, label), label=label, maximum=2000 if label == "policy_reference" else 200)
        for label in ("policy_sha256", "source_sha256", "report_sha256"):
            _sha(getattr(self, label), label=label)
        if self.approved is not True or (self.owner_id, self.program_id) != (owner_id, program_id):
            raise PolicyDenied("Current owned contract review approval required")
        if self.tool not in METHODS or self.method != METHODS[self.tool]:
            raise PolicyDenied("Exact supported local contract method required")
        if type(self.tool_version) is not str or not _VERSION.fullmatch(self.tool_version):
            raise PolicyDenied("Bounded declared contract tool version required")
        collected = _date(self.policy_collected_at, "policy collection time")
        policy_expiry = _date(self.policy_expires_at, "policy expiry")
        expiry = _date(self.expires_at, "approval expiry")
        retention = _date(self.retained_until, "retention deadline")
        if not collected <= now < retention <= expiry <= policy_expiry:
            raise PolicyDenied("Current policy, approval and bounded retention required")
        if (type(self.max_source_bytes) is not int or not 0 < self.max_source_bytes <= MAX_SOURCE_BYTES
                or type(self.max_report_bytes) is not int or not 0 < self.max_report_bytes <= MAX_REPORT_BYTES
                or type(self.max_findings) is not int or not 0 < self.max_findings <= MAX_FINDINGS):
            raise PolicyDenied("Finite contract import resources required")
        for path, suffix in ((self.source_path, ".sol"), (self.report_path, ".json")):
            if (not isinstance(path, Path) or not path.is_absolute() or path.suffix != suffix
                    or any(part in {".", ".."} for part in path.parts)):
                raise PolicyDenied("Absolute unaliased local artifact path required")
        if self.source_path == self.report_path:
            raise PolicyDenied("Source and report must be distinct artifacts")


def capability(tool: str) -> dict:
    """Report installation honestly; this module never runs a tool binary."""
    if tool not in METHODS:
        raise ValueError("Unsupported contract tool")
    return {
        "tool": tool,
        "import_supported": True,
        "binary_present": shutil.which(tool) is not None,
        "native_execution_supported": False,
        "network_or_chain_execution_supported": False,
    }


def _metadata(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_without_links(path: Path) -> int:
    """Open every path component with O_NOFOLLOW, including all parents."""
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for index, component in enumerate(path.parts[1:]):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if index < len(path.parts) - 2:
                flags |= os.O_DIRECTORY
            next_descriptor = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read_exact(path: Path, expected_sha: str, limit: int, *, private: bool = False) -> tuple[bytes, tuple]:
    try:
        descriptor = _open_without_links(path)
        try:
            before = os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or not 0 < before.st_size <= limit
                    or (private and before.st_mode & 0o077)):
                raise PolicyDenied("Contract artifact file type or size rejected")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                content = stream.read(limit + 1)
            if (len(content) != before.st_size or len(content) > limit
                    or _metadata(before) != _metadata(os.fstat(descriptor))
                    or hashlib.sha256(content).hexdigest() != expected_sha):
                raise PolicyDenied("Contract artifact digest or metadata changed")
            return content, _metadata(before)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise PolicyDenied("Contract artifact path unavailable or linked") from exc


def _assert_same(path: Path, expected: tuple) -> None:
    try:
        descriptor = _open_without_links(path)
        try:
            if _metadata(os.fstat(descriptor)) != expected:
                raise PolicyDenied("Contract artifact changed during import")
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise PolicyDenied("Contract artifact path unavailable or linked") from exc


def _unique_pairs(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _parse(content: bytes) -> dict:
    try:
        value = json.loads(content.decode("utf-8"), object_pairs_hook=_unique_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise PolicyDenied("Invalid structured contract tool report") from exc
    if type(value) is not dict:
        raise PolicyDenied("Contract tool report must be a JSON object")
    return value


def _slither(report: dict, limit: int) -> tuple[list[dict], int]:
    if report.get("success") is not True or report.get("error") is not None:
        raise PolicyDenied("Unsuccessful Slither report")
    results = report.get("results")
    if type(results) is not dict or type(results.get("detectors")) is not list:
        raise PolicyDenied("Slither detector result missing")
    rows = results["detectors"]
    if len(rows) > limit:
        raise PolicyDenied("Contract finding limit exceeded")
    observations = []
    for index, row in enumerate(rows):
        if type(row) is not dict:
            raise PolicyDenied("Malformed Slither detector")
        rule = _text(row.get("check"), label="Slither detector", maximum=120)
        if not _RULE.fullmatch(rule):
            raise PolicyDenied("Noncanonical Slither detector identifier")
        observations.append({"rule_id": rule, "index": index})
    return observations, len(rows)


def _echidna(report: dict, limit: int) -> tuple[list[dict], int]:
    if report.get("success") is not True or report.get("error") is not None:
        raise PolicyDenied("Unsuccessful Echidna campaign")
    tests = report.get("tests")
    if type(tests) is not list or not tests or len(tests) > limit:
        raise PolicyDenied("Complete bounded Echidna tests required")
    observations = []
    for index, row in enumerate(tests):
        if type(row) is not dict:
            raise PolicyDenied("Malformed Echidna test")
        name = _text(row.get("name"), label="Echidna test name", maximum=200)
        contract = row.get("contract")
        if type(contract) is not str or len(contract) > 200 or "\x00" in contract:
            raise PolicyDenied("Malformed Echidna contract identifier")
        kind = row.get("testType", row.get("type"))
        if kind not in {"property", "assertion", "optimization", "exploration", "call"}:
            raise PolicyDenied("Unknown Echidna test type")
        status = row.get("status")
        if status not in {"solved", "passed"}:
            raise PolicyDenied("Incomplete or errored Echidna campaign")
        if status == "solved" and kind in {"property", "assertion"}:
            observations.append({"rule_id": "ECHIDNA-" + kind.upper(),
                                 "test_key_sha256": hashlib.sha256(name.encode()).hexdigest(),
                                 "contract_key_sha256": hashlib.sha256(contract.encode()).hexdigest(),
                                 "index": index})
    return observations, len(tests)


def _forge(report: dict, limit: int) -> tuple[list[dict], int]:
    if not report or len(report) > limit:
        raise PolicyDenied("Bounded Forge suites required")
    observations, total = [], 0
    for suite_name, suite in report.items():
        _text(suite_name, label="Forge suite", maximum=500)
        if type(suite) is not dict or type(suite.get("test_results")) is not dict:
            raise PolicyDenied("Forge suite test results missing")
        for test_name, result in suite["test_results"].items():
            _text(test_name, label="Forge test", maximum=300)
            if type(result) is not dict or result.get("status") not in {"Success", "Failure", "Skipped"}:
                raise PolicyDenied("Unknown Forge test result")
            total += 1
            if total > limit:
                raise PolicyDenied("Contract test limit exceeded")
            if result["status"] == "Failure":
                observations.append({"rule_id": "FORGE-TEST-FAILURE",
                                     "suite_key_sha256": hashlib.sha256(suite_name.encode()).hexdigest(),
                                     "test_key_sha256": hashlib.sha256(test_name.encode()).hexdigest(),
                                     "index": total - 1})
    if total == 0:
        raise PolicyDenied("Forge report has no tests")
    return observations, total


def import_local_report(grant: ContractImportGrant, owner_id: str, program_id: str) -> dict:
    """Import reviewed local bytes as suspect-only observations.

    No tool execution occurs. Report/source association is an import claim and
    requires independent validation before any bug report can be considered.
    """
    grant.require(owner_id, program_id)
    _, source_meta = _read_exact(grant.source_path, grant.source_sha256, grant.max_source_bytes)
    report_bytes, report_meta = _read_exact(grant.report_path, grant.report_sha256,
                                           grant.max_report_bytes, private=True)
    report = _parse(report_bytes)
    observations, analyzed = {"slither": _slither, "echidna": _echidna,
                              "forge": _forge}[grant.tool](report, grant.max_findings)
    _assert_same(grant.source_path, source_meta)
    _assert_same(grant.report_path, report_meta)
    grant.require(owner_id, program_id)
    base = {
        "owner_id": grant.owner_id, "program_id": grant.program_id,
        "asset_id": grant.asset_id, "asset_kind": "local_solidity_file",
        "policy_reference": grant.policy_reference, "policy_sha256": grant.policy_sha256,
        "policy_collected_at": grant.policy_collected_at.isoformat(),
        "policy_expires_at": grant.policy_expires_at.isoformat(),
        "method": grant.method, "tool": grant.tool, "tool_version": grant.tool_version,
        "asset_sha256": grant.source_sha256, "source_sha256": grant.source_sha256,
        "contract_sha256": grant.source_sha256, "evidence_sha256": grant.report_sha256,
        "report_sha256": grant.report_sha256,
        "retained_until": grant.retained_until.isoformat(),
        "execution_mode": "imported_unverified_report", "native_execution": False,
        "chain_execution": False, "upstream_chain_execution_verified": False,
        "validation_performed": False, "report_eligible": False,
        "submission_authorized": False,
    }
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
