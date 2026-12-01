"""Fail-closed, offline imports for code-analysis and fuzzing artifacts.

This module does not run tools, fetch targets, or confer testing authority. The
caller must derive ``ImportBinding`` from a *current* program policy and an
approved local snapshot. Imported observations are leads, never validations.

Format references (primary sources):
https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.jsonschema
https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli/sarif-output
https://github.com/aquasecurity/trivy/blob/main/pkg/types/vulnerability.go
https://aflplus.plus/docs/afl-fuzz_approach/
Ghidra's headless analyzer and Frida scripts can execute analysis scripts or
attach to processes, so neither is launched by this import-only boundary:
https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md
https://frida.re/docs/messages/
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Mapping, Optional

from .core import ToolImportBinding, finalize_import


MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_SOURCE_FILES = 256
MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_SOURCE_FILE_BYTES = 4 * 1024 * 1024
MAX_RESULTS = 500
MAX_CRASHES = 100
MAX_CRASH_BYTES = 1024 * 1024
MAX_STATS_BYTES = 64 * 1024
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_.:/@+\-]{1,200}\Z")
_METHODS = {
    "semgrep": "offline_source_report_import",
    "codeql": "offline_source_report_import",
    "trivy": "offline_dependency_report_import",
    "aflplusplus": "offline_fuzz_crash_import",
}
_UNSUPPORTED = {"ghidra", "frida"}


class ArtifactImportDenied(ValueError):
    """A report or its binding is stale, ambiguous, changed, or out of bounds."""


class UnsupportedTool(ArtifactImportDenied):
    """No safe import or execution contract exists for this tool yet."""


@dataclass(frozen=True)
class ImportBinding:
    """Caller-supplied policy/snapshot binding; this is not an authorization grant.

    ``asset_sha256`` is the digest returned by ``manifest_sha256`` over the
    exact relative-name-to-content-digest map. Every mapped local file is
    re-read and hashed before accepting a report. ``report_sha256`` binds the
    tool output; for AFL++ it binds ``fuzzer_stats``. The caller must ensure
    that the policy hash and permitted method came from an authoritative,
    current program record, rather than user-controlled report content.
    """

    owner_id: str
    program_id: str
    policy_reference: str
    policy_sha256: str
    asset_id: str
    asset_sha256: str
    source_root: Path
    source_manifest: Mapping[str, str]
    tool: str
    tool_version: str
    method: str
    report_sha256: str
    expires_at: datetime
    approved: bool = False
    # Trivy Target -> exact local manifest path; no target discovery is done.
    allowed_report_targets: Mapping[str, str] = field(default_factory=dict)
    # AFL++ crash filename -> expected content digest, from a sealed snapshot.
    expected_crashes: Mapping[str, str] = field(default_factory=dict)


def capabilities():
    """Honest capability inventory; no executable scanner is exposed here."""
    return {
        "semgrep": {"status": "offline_report_import", "execution_supported": False},
        "codeql": {"status": "offline_report_import", "execution_supported": False},
        "trivy": {"status": "offline_report_import", "execution_supported": False},
        "aflplusplus": {"status": "offline_crash_import", "execution_supported": False},
        "ghidra": {"status": "unsupported", "execution_supported": False,
                   "reason": "no isolated headless runtime or trusted finding export"},
        "frida": {"status": "unsupported", "execution_supported": False,
                 "reason": "dynamic process attachment and arbitrary scripts are not isolated"},
    }


def manifest_sha256(manifest):
    """Canonical identity of a bounded local source/binary manifest."""
    if not isinstance(manifest, Mapping) or not 1 <= len(manifest) <= MAX_SOURCE_FILES:
        raise ArtifactImportDenied("Invalid local asset manifest")
    normalized = {}
    for name, digest in manifest.items():
        _relative_name(name)
        _digest(digest)
        normalized[name] = digest
    encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _digest(value):
    if not isinstance(value, str) or _HEX.fullmatch(value) is None:
        raise ArtifactImportDenied("Invalid artifact digest")
    return value


def _label(value):
    if not isinstance(value, str) or _TOKEN.fullmatch(value) is None:
        raise ArtifactImportDenied("Invalid binding label")
    return value


def _relative_name(value):
    if (not isinstance(value, str) or not value or len(value) > 240
            or "\\" in value or "\x00" in value or re.match(r"^[A-Za-z]:/", value)):
        raise ArtifactImportDenied("Invalid local artifact name")
    parts = value.split("/")
    if any(part in ("", ".", "..") or len(part) > 120 for part in parts):
        raise ArtifactImportDenied("Invalid local artifact name")
    return parts


def _stat_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_local(root, name, limit):
    """Read a regular, single-link file through no-follow directory handles."""
    parts = _relative_name(name)
    directory = None
    opened = []
    try:
        directory = os.open(Path(root).resolve(strict=True), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        root_info = os.fstat(directory)
        current = directory
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            opened.append(child)
            current = child
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                          dir_fd=current)
        try:
            before = os.fstat(file_fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
                raise ArtifactImportDenied("Local artifact is not a bounded regular file")
            with os.fdopen(file_fd, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
            after = os.fstat(file_fd)
            path_info = os.stat(parts[-1], dir_fd=current, follow_symlinks=False)
            if (len(data) > limit or len(data) != before.st_size
                    or _stat_identity(before) != _stat_identity(after)
                    or _stat_identity(before) != _stat_identity(path_info)):
                raise ArtifactImportDenied("Local artifact changed during import")
        finally:
            os.close(file_fd)
        if _stat_identity(root_info) != _stat_identity(os.fstat(directory)):
            raise ArtifactImportDenied("Local asset directory changed during import")
        return data
    except (OSError, RuntimeError) as exc:
        raise ArtifactImportDenied("Local artifact unavailable or changed") from exc
    finally:
        for fd in reversed(opened):
            os.close(fd)
        if directory is not None:
            os.close(directory)


def _validate_binding(binding, now):
    if not isinstance(binding, ImportBinding):
        raise ArtifactImportDenied("An exact import binding is required")
    if binding.tool in _UNSUPPORTED:
        raise UnsupportedTool("Tool execution/import is not safely supported")
    if _METHODS.get(binding.tool) != binding.method:
        raise ArtifactImportDenied("Tool method is outside this import boundary")
    if binding.approved is not True:
        raise ArtifactImportDenied("Reviewed local import is required")
    for label in (binding.owner_id, binding.program_id, binding.policy_reference,
                  binding.asset_id, binding.tool_version):
        _label(label)
    for digest in (binding.policy_sha256, binding.asset_sha256, binding.report_sha256):
        _digest(digest)
    current = datetime.now(timezone.utc)
    if (not isinstance(now, datetime) or now.tzinfo is None
            or abs((current - now.astimezone(timezone.utc)).total_seconds()) > 60
            or not isinstance(binding.expires_at, datetime)
            or binding.expires_at.tzinfo is None
            or current >= binding.expires_at.astimezone(timezone.utc)):
        raise ArtifactImportDenied("Import policy or retention window has expired")
    if not isinstance(binding.source_root, Path) or not binding.source_root.is_absolute():
        raise ArtifactImportDenied("An absolute local source root is required")
    if manifest_sha256(binding.source_manifest) != binding.asset_sha256:
        raise ArtifactImportDenied("Local asset manifest digest mismatch")
    total = 0
    source = {}
    for name, expected in binding.source_manifest.items():
        data = _read_local(binding.source_root, name, MAX_SOURCE_FILE_BYTES)
        total += len(data)
        if total > MAX_SOURCE_BYTES or hashlib.sha256(data).hexdigest() != expected:
            raise ArtifactImportDenied("Local asset content mismatch or size exceeded")
        source[name] = (expected, data.count(b"\n") + 1)
    return source


def _report_bytes(report_path, binding, limit=MAX_REPORT_BYTES):
    path = Path(report_path)
    if not path.is_absolute():
        raise ArtifactImportDenied("Report path must be absolute")
    data = _read_local(path.parent, path.name, limit)
    if hashlib.sha256(data).hexdigest() != binding.report_sha256:
        raise ArtifactImportDenied("Report digest mismatch")
    return data


def _json_report(raw):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ArtifactImportDenied("Ambiguous duplicate report field")
            result[key] = value
        return result

    def reject_constant(_):
        raise ArtifactImportDenied("Non-finite report value")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                           parse_constant=reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ArtifactImportDenied("Invalid structured scanner report") from exc
    if not isinstance(value, dict):
        raise ArtifactImportDenied("Scanner report must be an object")
    return value


def _bounded_results(items):
    if not isinstance(items, list) or len(items) > MAX_RESULTS:
        raise ArtifactImportDenied("Scanner result limit exceeded")
    return items


def _source_location(path, line, sources):
    _relative_name(path)
    if path not in sources or type(line) is not int or not 1 <= line <= sources[path][1]:
        raise ArtifactImportDenied("Scanner location is outside the bound source")
    return path, line, sources[path][0]


def _observation(binding, *, rule, component, line, source_sha256,
                 evidence_sha256, severity="unknown"):
    rule = _label(rule)
    if not isinstance(severity, str) or len(severity) > 32:
        raise ArtifactImportDenied("Invalid result severity")
    fingerprint = hashlib.sha256(json.dumps(
        [binding.tool, binding.asset_sha256, rule, component, line, evidence_sha256],
        separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()
    return {
        "observation_id": fingerprint,
        "tool": binding.tool, "tool_version": binding.tool_version,
        "method": binding.method, "policy_reference": binding.policy_reference,
        "policy_sha256": binding.policy_sha256,
        "owner_id": binding.owner_id, "program_id": binding.program_id,
        "asset_id": binding.asset_id, "asset_sha256": binding.asset_sha256,
        "source_sha256": source_sha256, "evidence_sha256": evidence_sha256,
        "rule_id": rule, "component": component, "line": line,
        "severity_hypothesis": severity.lower(),
        "status": "suspected", "validation_performed": False,
        "report_eligible": False, "submission_authorized": False,
    }


def _semgrep(report, binding, sources):
    if (report.get("version") != binding.tool_version or report.get("errors") != []):
        raise ArtifactImportDenied("Semgrep version or scan completeness mismatch")
    findings = []
    ignored = 0
    for row in _bounded_results(report.get("results")):
        if not isinstance(row, dict) or not isinstance(row.get("extra"), dict):
            raise ArtifactImportDenied("Malformed Semgrep result")
        start = row.get("start")
        if not isinstance(start, dict):
            raise ArtifactImportDenied("Malformed Semgrep location")
        path, line, digest = _source_location(row.get("path"), start.get("line"), sources)
        rule = row.get("check_id")
        _label(rule)
        extra = row["extra"]
        if extra.get("is_ignored") is True:
            ignored += 1
            continue
        if extra.get("is_ignored") not in (None, False):
            raise ArtifactImportDenied("Ambiguous Semgrep ignore state")
        findings.append(_observation(binding, rule=rule, component=path, line=line,
            source_sha256=digest, evidence_sha256=binding.report_sha256,
            severity=extra.get("severity", "unknown")))
    return findings, ignored


def _codeql(report, binding, sources):
    if report.get("version") != "2.1.0":
        raise ArtifactImportDenied("Unsupported CodeQL SARIF version")
    runs = report.get("runs")
    if not isinstance(runs, list) or not 1 <= len(runs) <= 4:
        raise ArtifactImportDenied("Invalid CodeQL SARIF runs")
    findings = []
    suppressed = 0
    count = 0
    for run in runs:
        if not isinstance(run, dict) or not isinstance(run.get("tool"), dict):
            raise ArtifactImportDenied("Malformed CodeQL run")
        driver = run["tool"].get("driver")
        if (not isinstance(driver, dict) or driver.get("name") != "CodeQL"
                or driver.get("semanticVersion", driver.get("version")) != binding.tool_version):
            raise ArtifactImportDenied("CodeQL driver/version mismatch")
        for invocation in run.get("invocations", []):
            if not isinstance(invocation, dict) or invocation.get("executionSuccessful") is False:
                raise ArtifactImportDenied("CodeQL analysis did not complete")
        rows = _bounded_results(run.get("results"))
        count += len(rows)
        if count > MAX_RESULTS:
            raise ArtifactImportDenied("CodeQL result limit exceeded")
        for row in rows:
            if not isinstance(row, dict):
                raise ArtifactImportDenied("Malformed CodeQL result")
            locations = row.get("locations")
            if not isinstance(locations, list) or len(locations) != 1:
                raise ArtifactImportDenied("CodeQL result needs one bound primary location")
            physical = locations[0].get("physicalLocation") if isinstance(locations[0], dict) else None
            if not isinstance(physical, dict):
                raise ArtifactImportDenied("Malformed CodeQL location")
            artifact = physical.get("artifactLocation")
            region = physical.get("region")
            if not isinstance(artifact, dict) or not isinstance(region, dict):
                raise ArtifactImportDenied("Malformed CodeQL source location")
            path, line, digest = _source_location(artifact.get("uri"), region.get("startLine"), sources)
            rule = row.get("ruleId")
            _label(rule)
            suppressions = row.get("suppressions", [])
            if not isinstance(suppressions, list):
                raise ArtifactImportDenied("Malformed CodeQL suppression state")
            if suppressions:
                suppressed += 1
                continue
            findings.append(_observation(binding, rule=rule, component=path, line=line,
                source_sha256=digest, evidence_sha256=binding.report_sha256,
                severity=row.get("level", "unknown")))
    return findings, suppressed


def _trivy(report, binding, sources):
    if report.get("SchemaVersion") != 2 or report.get("ArtifactType") != "filesystem":
        raise ArtifactImportDenied("Only Trivy filesystem JSON schema 2 is supported")
    if not isinstance(binding.allowed_report_targets, Mapping) or not binding.allowed_report_targets:
        raise ArtifactImportDenied("Trivy targets need exact local manifest bindings")
    for target, path in binding.allowed_report_targets.items():
        if not isinstance(target, str) or not target or len(target) > 240 or path not in sources:
            raise ArtifactImportDenied("Invalid Trivy target binding")
    findings = []
    count = 0
    for result in _bounded_results(report.get("Results")):
        if not isinstance(result, dict):
            raise ArtifactImportDenied("Malformed Trivy result")
        target = result.get("Target")
        if (not isinstance(target, str) or target not in binding.allowed_report_targets
                or result.get("Class") != "lang-pkgs"):
            raise ArtifactImportDenied("Trivy target or result class is outside binding")
        if any(result.get(key) for key in ("Misconfigurations", "Secrets", "Licenses")):
            raise ArtifactImportDenied("Unsupported Trivy result class")
        path = binding.allowed_report_targets[target]
        rows = _bounded_results(result.get("Vulnerabilities", []))
        count += len(rows)
        if count > MAX_RESULTS:
            raise ArtifactImportDenied("Trivy result limit exceeded")
        for row in rows:
            if not isinstance(row, dict):
                raise ArtifactImportDenied("Malformed Trivy vulnerability")
            rule = row.get("VulnerabilityID")
            package = row.get("PkgName")
            installed = row.get("InstalledVersion")
            _label(rule)
            _label(package)
            if not isinstance(installed, str) or not installed or len(installed) > 120:
                raise ArtifactImportDenied("Trivy package version missing")
            # Exact package/version identity helps triage without importing text,
            # links, source snippets or a claim of exploitability/reachability.
            package_identity = hashlib.sha256(
                json.dumps([package, installed], separators=(",", ":")).encode("utf-8")).hexdigest()
            component = f"{path}:package-sha256:{package_identity}"
            findings.append(_observation(binding, rule=rule, component=component, line=None,
                source_sha256=sources[path][0], evidence_sha256=binding.report_sha256,
                severity=row.get("Severity", "unknown")))
    return findings, 0


def _afl(stats, binding, sources, crash_directory):
    if crash_directory is None or not isinstance(binding.expected_crashes, Mapping):
        raise ArtifactImportDenied("AFL++ crash snapshot binding is required")
    if len(binding.expected_crashes) > MAX_CRASHES:
        raise ArtifactImportDenied("AFL++ crash limit exceeded")
    try:
        lines = stats.decode("ascii").splitlines()
    except UnicodeError as exc:
        raise ArtifactImportDenied("Invalid AFL++ stats encoding") from exc
    fields = {}
    for line in lines:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        if key in fields:
            raise ArtifactImportDenied("Ambiguous AFL++ stats field")
        fields[key] = value.strip()
    if fields.get("afl_version") != binding.tool_version:
        raise ArtifactImportDenied("AFL++ stats version mismatch")
    crashes = fields.get("saved_crashes", fields.get("unique_crashes"))
    if crashes is None or not crashes.isdecimal() or int(crashes) < len(binding.expected_crashes):
        raise ArtifactImportDenied("AFL++ crash count mismatch")
    directory = Path(crash_directory)
    if not directory.is_absolute() or not directory.is_dir():
        raise ArtifactImportDenied("AFL++ crash directory unavailable")
    try:
        visible = {name for name in os.listdir(directory) if name.startswith("id:")}
    except OSError as exc:
        raise ArtifactImportDenied("AFL++ crash directory unavailable") from exc
    if visible != set(binding.expected_crashes):
        raise ArtifactImportDenied("AFL++ crash snapshot changed")
    if len(sources) != 1:
        raise ArtifactImportDenied("AFL++ import requires one bound local target binary")
    binary_sha = next(iter(sources.values()))[0]
    findings = []
    for name, expected in binding.expected_crashes.items():
        if not isinstance(name, str) or not name.startswith("id:"):
            raise ArtifactImportDenied("Invalid AFL++ crash filename")
        _relative_name(name)
        _digest(expected)
        data = _read_local(directory, name, MAX_CRASH_BYTES)
        if hashlib.sha256(data).hexdigest() != expected:
            raise ArtifactImportDenied("AFL++ crash content mismatch")
        findings.append(_observation(binding, rule="AFL-CRASH-CANDIDATE",
            component="local-target-binary", line=None, source_sha256=binary_sha,
            evidence_sha256=expected))
    return findings, 0


def import_report(report_path, *, binding, now, crash_directory=None):
    """Import one sealed local report; never execute a scanner or target.

    Returned findings are deliberately ``suspected`` even for AFL++ crashes:
    neither static alerts nor a saved crash prove an exploitable bug. Empty
    results do not prove that a scanner covered the expected source.
    """
    sources = _validate_binding(binding, now)
    if binding.tool != "aflplusplus" and crash_directory is not None:
        raise ArtifactImportDenied("Crash directory is only valid for AFL++")
    raw = _report_bytes(report_path, binding,
                        MAX_STATS_BYTES if binding.tool == "aflplusplus" else MAX_REPORT_BYTES)
    if binding.tool == "aflplusplus":
        findings, excluded = _afl(raw, binding, sources, crash_directory)
    else:
        report = _json_report(raw)
        if binding.tool == "semgrep":
            findings, excluded = _semgrep(report, binding, sources)
        elif binding.tool == "codeql":
            findings, excluded = _codeql(report, binding, sources)
        elif binding.tool == "trivy":
            findings, excluded = _trivy(report, binding, sources)
        else:
            raise UnsupportedTool("Tool import is not supported")
    checked = finalize_import(findings, ToolImportBinding(
        owner_id=binding.owner_id, program_id=binding.program_id,
        policy_sha256=binding.policy_sha256,
        asset_sha256=(binding.asset_sha256,), tool=binding.tool,
        methods=(binding.method,), expires_at=binding.expires_at,
        approved=binding.approved, max_observations=MAX_RESULTS,
    ))
    return {
        "status": "offline_report_imported", "tool": binding.tool,
        "tool_version": binding.tool_version, "method": binding.method,
        "owner_id": binding.owner_id, "program_id": binding.program_id,
        "policy_reference": binding.policy_reference,
        "policy_sha256": binding.policy_sha256,
        "asset_id": binding.asset_id, "asset_sha256": binding.asset_sha256,
        "report_sha256": binding.report_sha256,
        "expires_at": binding.expires_at.astimezone(timezone.utc).isoformat(),
        "findings": list(checked), "excluded_results": excluded,
        "scanner_execution_performed": False,
        "tool_provenance_verified": False,
        "coverage_verified": False, "validation_performed": False,
        "report_eligible": False, "submission_authorized": False,
    }
