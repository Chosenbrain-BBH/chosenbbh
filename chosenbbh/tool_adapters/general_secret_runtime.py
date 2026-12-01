"""Bounded offline Gitleaks review of a complete local text-source inventory.

This uses the exact ``general_semgrep_runtime`` capture/manifest contract.
Every captured UTF-8 text file is supplied separately to the pinned local
Gitleaks executable through standard input. Its exact scanned-byte counter,
exit status, and bounded JSON report must agree before that file is recorded
as analyzed. Nontext files remain hashed with explicit excluded status.

The receipt includes ``source_manifest`` (relative path to SHA-256),
``source_manifest_sha256``, ``scanned_paths``, ``files`` (path, SHA-256, status),
the binary/config/effective built-in rule digests, per-file report digests, and
suspected observation identities. It never includes source snippets, secret
values, raw Gitleaks findings, or a vulnerability/submit claim. This is an
execution component; a caller must establish source ownership and policy.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from typing import Callable

from .code_binary import manifest_sha256
from .general_semgrep_runtime import (
    GeneralSemgrepFailed, _SUFFIX_LANGUAGE, _capture, source_manifest_digest,
)
from .local_static_runtime import (
    GITLEAKS_CONFIG_SHA256, LocalStaticRuntimeFailed, _GITLEAKS_CONFIG,
    _end_process_group, _environment, _isolated_command, _private_file,
    _version,
)
from .secret_source_demo import PINNED_BINARY_SHA256, _binary_hash


PROFILE = "fixed_gitleaks_whole_tree_v1"
VERSION = "8.30.1"
MAX_REPORT_BYTES = 65_536
MAX_TOTAL_RESULTS = 100
MAX_SECONDS = 120
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,119}\Z")
_SCANNED_BYTES = re.compile(rb"\bscanned ~(\d+) bytes\b")
_MAC_SANDBOX = Path("/usr/bin/sandbox-exec")
_ENV_NAME = re.compile(r"\.env(?:\.[A-Za-z0-9_-]+)*\Z", re.IGNORECASE)
_ENV_ASSIGNMENT = re.compile(
    r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:=|:)[ \t]*(.*)$"
)
_ENV_REFERENCE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*\Z")
_ENV_EXAMPLE_SUFFIXES = frozenset({"example", "sample", "template", "dist", "defaults"})
_ENV_SENSITIVE_SUFFIXES = frozenset({
    "PASSWORD", "PASSWD", "SECRET", "TOKEN", "ACCESS_CODE", "API_KEY",
    "PRIVATE_KEY", "CREDENTIAL", "AUTH_KEY", "SESSION_KEY",
})
_ENV_RULE_SHA256 = hashlib.sha256(json.dumps({
    "version": 1, "path_pattern": _ENV_NAME.pattern,
    "assignment_pattern": _ENV_ASSIGNMENT.pattern,
    "reference_pattern": _ENV_REFERENCE.pattern,
    "example_suffixes": sorted(_ENV_EXAMPLE_SUFFIXES),
    "sensitive_suffixes": sorted(_ENV_SENSITIVE_SUFFIXES),
}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def expected_rule_pack_sha256(binary_sha256: str) -> str:
    """Bind the vetted executable, its config, and the env companion rule."""
    return hashlib.sha256(json.dumps({
        "binary_sha256": binary_sha256,
        "config_sha256": GITLEAKS_CONFIG_SHA256,
        "env_rule_sha256": _ENV_RULE_SHA256,
    }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class GeneralSecretFailed(RuntimeError):
    """No partial-success receipt exists; ``files`` shows failed paths."""

    def __init__(self, reason: str, files: list[dict] | None = None):
        super().__init__(reason)
        self.files = files or []


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _vetted_binary(binary: Path) -> str:
    try:
        return _binary_hash(binary)
    except Exception as exc:
        raise GeneralSecretFailed("Vetted Gitleaks executable unavailable") from exc


def _captured(root: Path, cancellation_check) -> dict[str, bytes]:
    try:
        return _capture(root, cancellation_check)
    except GeneralSemgrepFailed as exc:
        raise GeneralSecretFailed("Bounded local source capture failed") from exc


def _classified_files(captured: dict[str, bytes]) -> list[dict]:
    rows = []
    for path, data in captured.items():
        language = _SUFFIX_LANGUAGE.get(Path(path).suffix.lower(), "unknown")
        try:
            decoded = data.decode("utf-8")
        except UnicodeError:
            status, reason = "excluded", "nontext"
        else:
            if "\x00" in decoded:
                status, reason = "excluded", "nontext"
            else:
                status, reason = "analyzed", None
        row = {"path": path, "sha256": _sha256(data),
               "language": language, "status": status}
        if reason is not None:
            row["reason"] = reason
        rows.append(row)
    return rows


def _failed(rows: list[dict]) -> list[dict]:
    return [dict(row, status="failed") if row["status"] == "analyzed" else dict(row)
            for row in rows]


def _run_stdin(command: list[str], *, workspace: Path, source_path: Path,
               output_path: Path, error_path: Path, deadline: float,
               cancellation_check) -> int:
    """Supply a sealed private file descriptor and cap process/output time."""
    with (source_path.open("rb") as source, _private_file(output_path) as output,
          _private_file(error_path) as error):
        try:
            process = subprocess.Popen(_isolated_command(command, workspace),
                cwd=workspace, env=_environment(workspace), stdin=source,
                stdout=output, stderr=error, start_new_session=True,
                close_fds=True)
        except (OSError, ValueError) as exc:
            raise GeneralSecretFailed("Gitleaks could not start") from exc
        try:
            while True:
                if cancellation_check is not None:
                    cancellation_check()
                if (output_path.stat().st_size > MAX_REPORT_BYTES
                        or error_path.stat().st_size > 8192):
                    raise GeneralSecretFailed("Gitleaks output limit exceeded")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GeneralSecretFailed("Gitleaks deadline exceeded")
                try:
                    status = process.wait(timeout=min(0.25, remaining))
                except subprocess.TimeoutExpired:
                    continue
                if (output_path.stat().st_size > MAX_REPORT_BYTES
                        or error_path.stat().st_size > 8192):
                    raise GeneralSecretFailed("Gitleaks output limit exceeded")
                return status
        finally:
            _end_process_group(process)


def _scanned_exact(stderr: bytes, expected_bytes: int) -> bool:
    """Pinned v8.30.1 emits one exact byte count even for humanized sizes."""
    counts = _SCANNED_BYTES.findall(stderr)
    return len(counts) == 1 and int(counts[0]) == expected_bytes and b" ERR " not in stderr


def _redacted_findings(report: object, *, path: str, source_sha256: str,
                       line_count: int) -> list[dict]:
    if type(report) is not list or len(report) > MAX_TOTAL_RESULTS:
        raise GeneralSecretFailed("Gitleaks report is malformed or excessive")
    observations = {}
    for item in report:
        if type(item) is not dict:
            raise GeneralSecretFailed("Gitleaks finding is malformed")
        rule, line = item.get("RuleID"), item.get("StartLine")
        if (type(rule) is not str or not _RULE.fullmatch(rule)
                or type(line) is not int or not 1 <= line <= line_count
                or item.get("File") != "" or item.get("Commit") not in ("", None)
                or item.get("SymlinkFile") not in ("", None, False)
                or item.get("Secret") not in ("REDACTED", "")
                or item.get("Match") not in ("REDACTED", "")):
            raise GeneralSecretFailed("Gitleaks finding escaped stdin/redaction binding")
        rule_sha256 = _sha256(rule.encode("ascii"))
        identity = _sha256(json.dumps(
            [path, source_sha256, rule_sha256, line],
            separators=(",", ":"), ensure_ascii=True).encode())
        observations[identity] = {
            "observation_id": identity, "rule_id": "GITLEAKS-SECRET-CANDIDATE",
            "scanner_rule_sha256": rule_sha256, "component": path,
            "line": line, "source_sha256": source_sha256,
            "evidence_sha256": identity, "status": "suspected",
            "validated": False,
        }
    return sorted(observations.values(), key=lambda row: (
        row["component"], row["line"], row["scanner_rule_sha256"]))


def _redacted_env_assignments(data: bytes, *, path: str,
                              source_sha256: str,
                              already_reported_lines: set[int]) -> list[dict]:
    """Flag filled credential fields in real env files without retaining values.

    Pattern scanners miss some low-entropy access codes. This companion check
    only creates suspected review leads; it cannot establish whether a value
    still works or whether the file was deployed.
    """
    name = Path(path).name
    if not _ENV_NAME.fullmatch(name):
        return []
    if _ENV_EXAMPLE_SUFFIXES.intersection(name.lower().split(".")[2:]):
        return []
    observations = []
    for line_number, line in enumerate(data.decode("utf-8").splitlines(), 1):
        match = _ENV_ASSIGNMENT.fullmatch(line)
        if match is None or line_number in already_reported_lines:
            continue
        key, value = match.groups()
        key = key.upper()
        if not any(key == suffix or key.endswith("_" + suffix)
                   for suffix in _ENV_SENSITIVE_SUFFIXES):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1].strip()
        if (not value or value.startswith("#")
                or _ENV_REFERENCE.fullmatch(value)):
            continue
        identity = _sha256(json.dumps(
            [path, source_sha256, _ENV_RULE_SHA256, line_number],
            separators=(",", ":"), ensure_ascii=True).encode())
        observations.append({
            "observation_id": identity,
            "rule_id": "GITLEAKS-SECRET-CANDIDATE",
            "scanner_rule_sha256": _ENV_RULE_SHA256,
            "component": path, "line": line_number,
            "source_sha256": source_sha256,
            "evidence_sha256": identity,
            "status": "suspected", "validated": False,
        })
    return observations


def run_general_secret_source(
    root: Path, *, binary: Path, expected_binary_sha256: str,
    expected_source_sha256: str, isolation_check: Callable[[], bool],
    timeout_seconds: int = 120, cancellation_check=None, native_report_sink=None,
) -> dict:
    """Scan each bounded local text file through Gitleaks stdin, fail closed.

    Only macOS deny-network sandbox execution is enabled. The caller's
    ``isolation_check`` is an additional checkpoint and is not itself network
    isolation. Linux execution requires a separate verified container contract.
    """
    if (not isinstance(expected_binary_sha256, str)
            or expected_binary_sha256 != PINNED_BINARY_SHA256
            or not isinstance(expected_source_sha256, str)
            or not _HEX.fullmatch(expected_source_sha256)
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS
            or not callable(isolation_check)
            or native_report_sink is not None and not callable(native_report_sink)
            or cancellation_check is not None and not callable(cancellation_check)):
        raise GeneralSecretFailed("Exact source, vetted executable, isolation, and deadline required")
    if sys.platform != "darwin" or not _MAC_SANDBOX.is_file():
        raise GeneralSecretFailed("Verified macOS deny-network scanner sandbox required")
    if isolation_check() is not True:
        raise GeneralSecretFailed("Local scanner isolation is unavailable")
    if cancellation_check is not None:
        cancellation_check()
    binary_sha256 = _vetted_binary(binary)
    captured = _captured(root, cancellation_check)
    source_manifest = {path: _sha256(data) for path, data in captured.items()}
    source_digest = manifest_sha256(source_manifest)
    if source_digest != expected_source_sha256:
        raise GeneralSecretFailed("Local source differs from approved manifest")
    files = _classified_files(captured)
    to_scan = [row for row in files if row["status"] == "analyzed"]
    if not to_scan:
        raise GeneralSecretFailed("No text files are available for secret review", files)
    deadline = time.monotonic() + timeout_seconds
    observations: list[dict] = []
    report_manifest: dict[str, str] = {}
    scanned: list[str] = []
    with tempfile.TemporaryDirectory(prefix="chosenbbh-general-gitleaks-") as temporary:
        workspace = Path(temporary).resolve()
        config = workspace / "fixed-gitleaks.toml"
        with _private_file(config) as stream:
            stream.write(_GITLEAKS_CONFIG)
        ignored = workspace / "empty-gitleaks-ignore"
        with _private_file(ignored):
            pass
        try:
            _version(binary, "gitleaks", VERSION, directory=workspace,
                     environment=_environment(workspace),
                     cancellation_check=cancellation_check)
        except LocalStaticRuntimeFailed as exc:
            raise GeneralSecretFailed("Gitleaks version probe failed", _failed(files)) from exc
        if (_sha256(config.read_bytes()) != GITLEAKS_CONFIG_SHA256
                or _vetted_binary(binary) != binary_sha256):
            raise GeneralSecretFailed("Gitleaks binary or rules changed", _failed(files))
        for index, row in enumerate(to_scan):
            if cancellation_check is not None:
                cancellation_check()
            if isolation_check() is not True:
                raise GeneralSecretFailed("Local scanner isolation changed", _failed(files))
            remaining = int(deadline - time.monotonic())
            if remaining < 1:
                raise GeneralSecretFailed("Gitleaks deadline elapsed", _failed(files))
            path = row["path"]
            data = captured[path]
            source = workspace / f"input-{index:03d}.txt"
            with _private_file(source) as stream:
                stream.write(data)
            report_path = workspace / f"report-{index:03d}.json"
            error_path = workspace / f"report-{index:03d}.err"
            command = [str(binary), "stdin", "--config", str(config),
                       "--gitleaks-ignore-path", str(ignored),
                       "--ignore-gitleaks-allow", "--no-banner", "--no-color",
                       "--redact=100", "--report-format", "json",
                       "--report-path", "-", "--max-archive-depth", "0",
                       "--max-decode-depth", "0", "--timeout", str(remaining)]
            try:
                status = _run_stdin(command, workspace=workspace,
                    source_path=source, output_path=report_path,
                    error_path=error_path, deadline=deadline,
                    cancellation_check=cancellation_check)
            except GeneralSecretFailed as exc:
                raise GeneralSecretFailed(str(exc), _failed(files)) from exc
            if status not in (0, 1):
                raise GeneralSecretFailed("Gitleaks did not complete", _failed(files))
            stderr = error_path.read_bytes()
            if not _scanned_exact(stderr, len(data)):
                raise GeneralSecretFailed("Gitleaks did not confirm exact file coverage",
                                          _failed(files))
            report_bytes = report_path.read_bytes()
            if not 0 < len(report_bytes) <= MAX_REPORT_BYTES:
                raise GeneralSecretFailed("Gitleaks report unavailable or oversized",
                                          _failed(files))
            try:
                report = json.loads(report_bytes)
                count_lines = max(1, data.count(b"\n") + (not data.endswith(b"\n")))
                found = _redacted_findings(report, path=path,
                    source_sha256=row["sha256"], line_count=count_lines)
            except (UnicodeError, ValueError, GeneralSecretFailed) as exc:
                raise GeneralSecretFailed("Gitleaks report failed exact binding",
                                          _failed(files)) from exc
            if (status == 0 and report != []) or (status == 1 and not found):
                raise GeneralSecretFailed("Gitleaks exit status and report disagree",
                                          _failed(files))
            if native_report_sink is not None:
                native_report_sink("gitleaks", path, report_bytes)
            found.extend(_redacted_env_assignments(
                data, path=path, source_sha256=row["sha256"],
                already_reported_lines={item["line"] for item in found},
            ))
            observations.extend(found)
            if len(observations) > MAX_TOTAL_RESULTS:
                raise GeneralSecretFailed("Gitleaks result limit exceeded", _failed(files))
            report_manifest[path] = _sha256(report_bytes)
            scanned.append(path)
        if (_sha256(config.read_bytes()) != GITLEAKS_CONFIG_SHA256
                or _vetted_binary(binary) != binary_sha256
                or manifest_sha256({name: _sha256(data) for name, data in _captured(
                    root, cancellation_check).items()}) != source_digest
                or isolation_check() is not True):
            raise GeneralSecretFailed("Local scanner binding changed", _failed(files))
        if cancellation_check is not None:
            cancellation_check()
    rule_pack_sha256 = expected_rule_pack_sha256(binary_sha256)
    receipt = {"profile": PROFILE, "tool": "gitleaks", "tool_version": VERSION,
               "binary_sha256": binary_sha256,
               "fixed_config_sha256": GITLEAKS_CONFIG_SHA256,
               "rule_pack_sha256": rule_pack_sha256,
               "source_manifest": source_manifest,
               "source_manifest_sha256": source_digest,
               "source_sha256": source_digest,
               "scanned_paths": scanned, "files": files,
               "excluded_files": [row for row in files if row["status"] == "excluded"],
               "report_manifest": report_manifest,
               "report_sha256": manifest_sha256(report_manifest),
               "captured_files": len(files), "analyzed_files": len(scanned),
               "source_bytes": sum(map(len, captured.values())),
               "suspected_count": len(observations), "observations": observations,
               "scanner_execution_performed": True,
               "validation_performed": False, "report_eligible": False,
               "submission_authorized": False, "live_target_scanned": False,
               "coverage_kind": "fixed_builtin_plus_fixture_and_env_rules_whole_text_tree"}
    if len(json.dumps(receipt, separators=(",", ":")).encode()) > 65_536:
        raise GeneralSecretFailed("Redacted Gitleaks receipt exceeded bound", _failed(files))
    return receipt
