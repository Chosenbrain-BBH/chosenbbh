"""Bounded, offline Semgrep demonstration for local TypeScript and PHP source.

This component accepts source bytes already present on this Mac. Its fixed rules
mark code locations for review; a match is not a verified vulnerability, and
this module neither contacts a website nor creates a report for submission.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

from .code_binary import manifest_sha256
from .semgrep_runtime import (
    SemgrepRuntimeFailed, _MAC_SANDBOX, _environment, _private_file, _run,
)


VERSION = "1.181.0"
MAX_FILES = 100
MAX_SOURCE_BYTES = 2_000_000
MAX_REPORT_BYTES = 1_000_000
MAX_RESULTS = 100
MAX_SECONDS = 60
_SUFFIXES = {".ts", ".tsx", ".php"}
_EXCLUDED_DIRECTORIES = {".git", ".next", ".local", "node_modules", "vendor",
                         "dist", "build", "coverage", "php-package", "deployment-package"}
_GIT = Path("/usr/bin/git")

# These are review prompts for the application's actual source patterns. They
# deliberately do not claim an authentication bypass, upload exploit, or leak.
_RULES = b"""rules:
  - id: chosenbbh.demo.ts.agent-code-header
    languages: [typescript]
    severity: INFO
    message: Review shared agent-code authorization and request throttling.
    pattern: $REQUEST.headers.get('x-agent-code')
  - id: chosenbbh.demo.ts.form-data
    languages: [typescript]
    severity: INFO
    message: Review request-body bounds before form data is parsed.
    pattern: await $REQUEST.formData()
  - id: chosenbbh.demo.php.agent-code-header
    languages: [php]
    severity: INFO
    message: Review shared agent-code authorization and request throttling.
    pattern: $_SERVER['HTTP_X_AGENT_CODE']
  - id: chosenbbh.demo.php.upload-write
    languages: [php]
    severity: INFO
    message: Review uploaded-file validation and private destination controls.
    pattern: move_uploaded_file($SOURCE, $DESTINATION)
"""
RULE_SHA256 = hashlib.sha256(_RULES).hexdigest()
_RULE_IDS = frozenset((
    "chosenbbh.demo.ts.agent-code-header",
    "chosenbbh.demo.ts.form-data",
    "chosenbbh.demo.php.agent-code-header",
    "chosenbbh.demo.php.upload-write",
))


class WebSourceDemoFailed(RuntimeError):
    """The local source, scanner, isolation, or complete report was unavailable."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _exact_binary(path: Path) -> str:
    if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
        raise WebSourceDemoFailed("Exact installed Semgrep path required")
    try:
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111
                or not 0 < before.st_size <= 512 * 1024 * 1024):
            raise WebSourceDemoFailed("Installed Semgrep is unavailable")
        marker = (before.st_dev, before.st_ino, before.st_size,
                  before.st_mtime_ns, before.st_ctime_ns)
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if marker != (opened.st_dev, opened.st_ino, opened.st_size,
                          opened.st_mtime_ns, opened.st_ctime_ns):
                raise WebSourceDemoFailed("Installed Semgrep changed")
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
        current = path.lstat()
        for info in (after, current):
            if marker != (info.st_dev, info.st_ino, info.st_size,
                          info.st_mtime_ns, info.st_ctime_ns):
                raise WebSourceDemoFailed("Installed Semgrep changed")
        return digest.hexdigest()
    except OSError as exc:
        raise WebSourceDemoFailed("Installed Semgrep is unavailable") from exc


def _git_output(root: Path, *arguments: str) -> bytes:
    if not _GIT.is_file():
        raise WebSourceDemoFailed("Local Git index is unavailable")
    with tempfile.TemporaryFile() as output:
        try:
            completed = subprocess.run([str(_GIT), "-C", str(root), *arguments],
                                       stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=subprocess.DEVNULL, timeout=5,
                                       env={"PATH": "/usr/bin:/bin", "HOME": "/dev/null",
                                            "GIT_CONFIG_NOSYSTEM": "1",
                                            "GIT_CONFIG_GLOBAL": "/dev/null",
                                            "GIT_OPTIONAL_LOCKS": "0",
                                            "GIT_TERMINAL_PROMPT": "0"},
                                       check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise WebSourceDemoFailed("Local Git index is unavailable") from exc
        if completed.returncode != 0 or output.tell() > 1_000_000:
            raise WebSourceDemoFailed("Local Git index is unavailable or too large")
        output.seek(0)
        return output.read()


def _source_files(root: Path, cancellation_check) -> tuple[dict[str, bytes], dict[str, int]]:
    if not isinstance(root, Path) or not root.is_absolute():
        raise WebSourceDemoFailed("Absolute local source root required")
    try:
        if root.is_symlink() or root.resolve(strict=True) != root or not root.is_dir():
            raise WebSourceDemoFailed("Unaliased local source directory required")
    except OSError as exc:
        raise WebSourceDemoFailed("Local source directory unavailable") from exc
    try:
        toplevel = _git_output(root, "rev-parse", "--show-toplevel").decode("utf-8").strip()
    except UnicodeError as exc:
        raise WebSourceDemoFailed("Local Git root is invalid") from exc
    if toplevel != str(root):
        raise WebSourceDemoFailed("Exact checked repository root required")
    try:
        indexed = _git_output(root, "ls-files", "--cached", "--full-name", "-z")
        names = [part.decode("utf-8") for part in indexed.split(b"\0") if part]
    except UnicodeError as exc:
        raise WebSourceDemoFailed("Local Git index contains an invalid name") from exc
    if len(names) != len(set(names)):
        raise WebSourceDemoFailed("Local Git index contains duplicate paths")
    selected: dict[str, bytes] = {}
    line_counts: dict[str, int] = {}
    total_bytes = 0
    for relative in sorted(names):
        parts = relative.split("/")
        if (not relative or relative.startswith("/") or len(relative) > 240
                or len(parts) > 13 or any(part in {"", ".", ".."} for part in parts)
                or any(ord(char) < 32 or ord(char) == 127 for char in relative)
                or "\\" in relative):
            raise WebSourceDemoFailed("Invalid tracked source name")
        if any(part in _EXCLUDED_DIRECTORIES for part in parts[:-1]):
            continue
        path = root.joinpath(*parts)
        if path.suffix.lower() not in _SUFFIXES:
            continue
        if cancellation_check is not None:
            cancellation_check()
        if len(selected) >= MAX_FILES or path.resolve(strict=False) != path:
            raise WebSourceDemoFailed("Local source file limit or alias detected")
        try:
            before = path.lstat()
            if (not stat.S_ISREG(before.st_mode) or path.is_symlink()
                    or before.st_nlink != 1
                    or not 0 < before.st_size <= MAX_SOURCE_BYTES - total_bytes):
                raise WebSourceDemoFailed("Local source size or type unavailable")
            marker = (before.st_dev, before.st_ino, before.st_nlink, before.st_size,
                      before.st_mtime_ns, before.st_ctime_ns)
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if marker != (opened.st_dev, opened.st_ino, opened.st_nlink, opened.st_size,
                              opened.st_mtime_ns, opened.st_ctime_ns):
                    raise WebSourceDemoFailed("Local source changed")
                data = stream.read(MAX_SOURCE_BYTES - total_bytes + 1)
                after = os.fstat(stream.fileno())
            now = path.lstat()
            for info in (after, now):
                if marker != (info.st_dev, info.st_ino, info.st_nlink, info.st_size,
                              info.st_mtime_ns, info.st_ctime_ns):
                    raise WebSourceDemoFailed("Local source changed")
            if len(data) != before.st_size or len(data) + total_bytes > MAX_SOURCE_BYTES:
                raise WebSourceDemoFailed("Local source size limit exceeded")
            data.decode("utf-8")
        except (OSError, UnicodeError) as exc:
            raise WebSourceDemoFailed("Local source unreadable or non-UTF-8") from exc
        selected[relative] = data
        line_counts[relative] = data.count(b"\n") + 1
        total_bytes += len(data)
    if not selected:
        raise WebSourceDemoFailed("No bounded TypeScript or PHP source available")
    return selected, line_counts


def _relative_path(value: object) -> str:
    if type(value) is not str or not value or value.startswith("/") or "\\" in value:
        raise WebSourceDemoFailed("Scanner reported an invalid source path")
    normalized = value[2:] if value.startswith("./") else value
    if (not normalized or len(normalized) > 240
            or any(part in {"", ".", ".."} for part in normalized.split("/"))
            or any(ord(char) < 32 or ord(char) == 127 for char in normalized)):
        raise WebSourceDemoFailed("Scanner reported an invalid source path")
    return normalized


def _redacted_report(report: object, manifest: dict[str, str],
                     line_counts: dict[str, int]) -> list[dict]:
    if type(report) is not dict or report.get("errors") != []:
        raise WebSourceDemoFailed("Scanner report is incomplete")
    paths = report.get("paths")
    if type(paths) is not dict or type(paths.get("scanned")) is not list:
        raise WebSourceDemoFailed("Scanner coverage is unavailable")
    scanned = [_relative_path(value) for value in paths["scanned"]]
    if len(scanned) != len(manifest) or len(set(scanned)) != len(scanned) or set(scanned) != set(manifest):
        raise WebSourceDemoFailed("Scanner did not cover every captured source file")
    skipped = paths.get("skipped", [])
    if type(skipped) is not list or skipped:
        raise WebSourceDemoFailed("Scanner skipped a captured source file")
    results = report.get("results")
    if type(results) is not list or len(results) > MAX_RESULTS:
        raise WebSourceDemoFailed("Scanner result count exceeds bound")
    observations = []
    for item in results:
        if type(item) is not dict or item.get("check_id") not in _RULE_IDS:
            raise WebSourceDemoFailed("Scanner reported an unrecognized rule")
        component = _relative_path(item.get("path"))
        start = item.get("start")
        line = start.get("line") if type(start) is dict else None
        if component not in manifest or type(line) is not int or not 1 <= line <= line_counts[component]:
            raise WebSourceDemoFailed("Scanner reported an unbound source location")
        rule_id = item["check_id"]
        source_sha256 = manifest[component]
        identity = _sha256(json.dumps([rule_id, component, line, source_sha256],
                                      separators=(",", ":"), ensure_ascii=True).encode())
        observations.append({"observation_id": identity, "rule_id": rule_id,
                             "component": component, "line": line,
                             "source_sha256": source_sha256, "status": "suspected"})
    if len({row["observation_id"] for row in observations}) != len(observations):
        raise WebSourceDemoFailed("Scanner reported duplicate source locations")
    return sorted(observations, key=lambda row: (row["component"], row["line"], row["rule_id"]))


def run_web_source_demo(source_root: Path, *, binary: Path,
                        expected_version: str = VERSION, timeout_seconds: int = MAX_SECONDS,
                        cancellation_check=None) -> dict:
    """Scan exact local TS/TSX/PHP files under macOS isolation, returning leads only."""
    if (expected_version != VERSION or type(timeout_seconds) is not int
            or not 1 <= timeout_seconds <= MAX_SECONDS
            or cancellation_check is not None and not callable(cancellation_check)):
        raise WebSourceDemoFailed("Fixed Semgrep version, deadline, and cancellation required")
    if sys.platform != "darwin" or not _MAC_SANDBOX.is_file():
        raise WebSourceDemoFailed("Verified macOS network-denying sandbox required")
    binary_sha256 = _exact_binary(binary)
    sources, line_counts = _source_files(source_root, cancellation_check)
    manifest = {name: _sha256(data) for name, data in sources.items()}
    source_manifest_sha256 = manifest_sha256(manifest)
    deadline = time.monotonic() + timeout_seconds
    with tempfile.TemporaryDirectory(prefix="chosenbbh-web-source-demo-") as temporary:
        workspace = Path(temporary)
        source_copy = workspace / "source"
        source_copy.mkdir(mode=0o700)
        for name, data in sources.items():
            destination = source_copy / name
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with _private_file(destination) as stream:
                stream.write(data)
        rule_path = workspace / "fixed-rules.yaml"
        with _private_file(rule_path) as stream:
            stream.write(_RULES)
        environment = _environment(workspace)
        version_path, version_err = workspace / "version.txt", workspace / "version.err"
        try:
            status = _run([str(binary), "--version"], directory=source_copy,
                          environment=environment, stdout_path=version_path,
                          stderr_path=version_err, deadline=min(deadline, time.monotonic() + 5),
                          stdout_limit=128, cancellation_check=cancellation_check)
        except SemgrepRuntimeFailed as exc:
            raise WebSourceDemoFailed("Scanner version probe did not complete") from exc
        try:
            actual_version = version_path.read_text(encoding="utf-8").strip()
        except UnicodeError as exc:
            raise WebSourceDemoFailed("Scanner version is invalid") from exc
        if status != 0 or actual_version != VERSION:
            raise WebSourceDemoFailed("Scanner version differs from fixed version")
        if _sha256(rule_path.read_bytes()) != RULE_SHA256 or _exact_binary(binary) != binary_sha256:
            raise WebSourceDemoFailed("Scanner executable or fixed rules changed")
        report_path, error_path = workspace / "report.json", workspace / "scan.err"
        command = [str(binary), "scan", "--config", str(rule_path), "--json",
                   "--metrics=off", "--disable-version-check", "--no-git-ignore",
                   "--no-rewrite-rule-ids", "--jobs=1", "--max-target-bytes=2000000",
                   "--max-memory=512", "--timeout=5", "--timeout-threshold=1", "."]
        try:
            status = _run(command, directory=source_copy, environment=environment,
                          stdout_path=report_path, stderr_path=error_path,
                          deadline=deadline, stdout_limit=MAX_REPORT_BYTES,
                          cancellation_check=cancellation_check)
        except SemgrepRuntimeFailed as exc:
            raise WebSourceDemoFailed("Scanner output or deadline exceeded bound") from exc
        if status != 0 or _sha256(rule_path.read_bytes()) != RULE_SHA256:
            raise WebSourceDemoFailed("Scanner did not complete fixed local run")
        if _exact_binary(binary) != binary_sha256:
            raise WebSourceDemoFailed("Scanner executable changed")
        with report_path.open("rb") as report_file:
            report_bytes = report_file.read(MAX_REPORT_BYTES + 1)
        if not 0 < len(report_bytes) <= MAX_REPORT_BYTES:
            raise WebSourceDemoFailed("Scanner report exceeds bound")
        try:
            report = json.loads(report_bytes)
        except (UnicodeError, ValueError) as exc:
            raise WebSourceDemoFailed("Scanner report is invalid") from exc
        observations = _redacted_report(report, manifest, line_counts)
        if cancellation_check is not None:
            cancellation_check()
    return {"tool": "semgrep", "tool_version": VERSION,
            "binary_sha256": binary_sha256, "fixed_rule_sha256": RULE_SHA256,
            "source_manifest": manifest,
            "source_manifest_sha256": source_manifest_sha256,
            "report_sha256": _sha256(report_bytes), "covered_files": len(manifest),
            "source_bytes": sum(len(data) for data in sources.values()),
            "suspected_count": len(observations), "observations": observations,
            "scanner_execution_performed": True, "validation_performed": False,
            "report_eligible": False, "submission_authorized": False,
            "live_target_scanned": False}
