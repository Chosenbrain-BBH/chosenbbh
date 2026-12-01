"""Fixed-rule, offline JavaScript review for an owned local Git checkout.

This demo never executes project code or fetches dependencies. It uses only a
captured copy of Git-tracked JavaScript under macOS network-denying isolation.
Matches are review prompts, never verified vulnerabilities or reports.
SQL migrations and deployment/configuration semantics are outside this pass.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time

from ..source_language_inventory import (
    SourceInventoryDenied, _git_output, inventory_git_source,
)
from .code_binary import manifest_sha256
from .semgrep_runtime import (
    SemgrepRuntimeFailed, _MAC_SANDBOX, _environment, _private_file, _run,
)
from .web_source_demo import WebSourceDemoFailed, _exact_binary


VERSION = "1.181.0"
MAX_FILES = 25
MAX_SOURCE_BYTES = 1_000_000
MAX_REPORT_BYTES = 1_000_000
MAX_RESULTS = 100
MAX_SECONDS = 60
_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs"})
_EXCLUDED_DIRECTORIES = frozenset({
    ".git", ".next", ".local", "node_modules", "vendor", "dist", "build",
    "coverage", "php-package", "deployment-package", ".venv", "out",
})
_RULES = b"""rules:
  - id: chosenbbh.demo.js.dynamic-eval
    languages: [javascript]
    severity: INFO
    message: Review dynamic evaluation and its input provenance.
    pattern: eval($EXPR)
  - id: chosenbbh.demo.js.function-constructor
    languages: [javascript]
    severity: INFO
    message: Review runtime code generation and its input provenance.
    pattern: new Function(...)
  - id: chosenbbh.demo.js.child-process-exec
    languages: [javascript]
    severity: INFO
    message: Review shell command construction and argument provenance.
    pattern: child_process.exec($CMD, ...)
"""
RULE_SHA256 = hashlib.sha256(_RULES).hexdigest()
_RULE_IDS = frozenset({
    "chosenbbh.demo.js.dynamic-eval",
    "chosenbbh.demo.js.function-constructor",
    "chosenbbh.demo.js.child-process-exec",
})
_COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class ExpandedSourceDemoFailed(RuntimeError):
    """The bounded local JavaScript run or its exact coverage failed."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _binary_digest(binary: Path) -> str:
    try:
        return _exact_binary(binary)
    except WebSourceDemoFailed as exc:
        raise ExpandedSourceDemoFailed("Exact installed Semgrep unavailable") from exc


def _clean(source_root: Path) -> None:
    try:
        status = _git_output(source_root, "-c", "core.fsmonitor=false", "status",
                             "--porcelain=v1", "--untracked-files=no")
    except SourceInventoryDenied as exc:
        raise ExpandedSourceDemoFailed("Exact local Git checkout required") from exc
    if status:
        raise ExpandedSourceDemoFailed("Tracked checkout is dirty")


def _inventory(source_root: Path) -> dict:
    try:
        return inventory_git_source(source_root)
    except SourceInventoryDenied as exc:
        raise ExpandedSourceDemoFailed("Bounded tracked source inventory unavailable") from exc


def _capture_one(source_root: Path, parts: list[str], expected: str,
                 remaining: int) -> bytes:
    directory_fd = None
    try:
        directory_fd = os.open(source_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for part in parts[:-1]:
            child_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                               dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = child_fd
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                          dir_fd=directory_fd)
        with os.fdopen(file_fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or not 0 < before.st_size <= remaining):
                raise ExpandedSourceDemoFailed("JavaScript file type or byte bound changed")
            marker = (before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
                      before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            data = stream.read(remaining + 1)
            after = os.fstat(stream.fileno())
        if (len(data) != before.st_size or len(data) > remaining
                or marker != (after.st_dev, after.st_ino, after.st_mode, after.st_nlink,
                              after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or _sha256(data) != expected):
            raise ExpandedSourceDemoFailed("Tracked JavaScript changed during capture")
        return data
    except OSError as exc:
        raise ExpandedSourceDemoFailed("Tracked JavaScript became unavailable") from exc
    finally:
        if directory_fd is not None:
            os.close(directory_fd)


def _capture(source_root: Path, cancellation_check) -> tuple[dict, dict[str, bytes]]:
    _clean(source_root)
    before = _inventory(source_root)
    sources: dict[str, bytes] = {}
    total_bytes = 0
    for row in before["files"]:
        relative = row["path"]
        parts = relative.split("/")
        if (Path(relative).suffix.lower() not in _SUFFIXES
                or any(part in _EXCLUDED_DIRECTORIES for part in parts[:-1])):
            continue
        if (row["status"] != "readable_unscanned" or row["language"] != "javascript"
                or len(parts) > 13 or any(len(part) > 120 for part in parts)):
            raise ExpandedSourceDemoFailed("Tracked JavaScript is not fully readable")
        if cancellation_check is not None:
            cancellation_check()
        if len(sources) >= MAX_FILES:
            raise ExpandedSourceDemoFailed("JavaScript file count exceeds bound")
        data = _capture_one(source_root, parts, row["content_sha256"],
                            MAX_SOURCE_BYTES - total_bytes)
        sources[relative] = data
        total_bytes += len(data)
    if not sources:
        raise ExpandedSourceDemoFailed("No eligible Git-tracked JavaScript source")
    if _inventory(source_root) != before:
        raise ExpandedSourceDemoFailed("Checkout changed during source capture")
    _clean(source_root)
    return before, sources


def _relative(value: object) -> str:
    if (type(value) is not str or not value or value.startswith("/")
            or value.startswith("./") or "\\" in value or len(value) > 240
            or any(part in {"", ".", ".."} for part in value.split("/"))
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ExpandedSourceDemoFailed("Scanner path is invalid")
    return value


def _observations(report: object, manifest: dict[str, str],
                  line_counts: dict[str, int]) -> list[dict]:
    if type(report) is not dict or report.get("errors") != []:
        raise ExpandedSourceDemoFailed("Scanner report is incomplete")
    paths = report.get("paths")
    if type(paths) is not dict or type(paths.get("scanned")) is not list:
        raise ExpandedSourceDemoFailed("Scanner coverage is missing")
    scanned = [_relative(value) for value in paths["scanned"]]
    if (len(scanned) != len(manifest) or len(set(scanned)) != len(scanned)
            or set(scanned) != set(manifest) or paths.get("skipped", []) != []):
        raise ExpandedSourceDemoFailed("Scanner did not cover every captured file")
    results = report.get("results")
    if type(results) is not list or len(results) > MAX_RESULTS:
        raise ExpandedSourceDemoFailed("Scanner findings are missing or out of bounds")
    observations = []
    for item in results:
        if type(item) is not dict or item.get("check_id") not in _RULE_IDS:
            raise ExpandedSourceDemoFailed("Scanner emitted an unknown rule")
        path = _relative(item.get("path"))
        start = item.get("start")
        line = start.get("line") if type(start) is dict else None
        if (path not in manifest or type(line) is not int
                or not 1 <= line <= line_counts[path]):
            raise ExpandedSourceDemoFailed("Scanner finding is outside captured source")
        rule = item["check_id"]
        digest = manifest[path]
        identity = _sha256(json.dumps([rule, path, line, digest],
                        separators=(",", ":"), ensure_ascii=True).encode())
        observations.append({"observation_id": identity, "rule_id": rule,
                             "component": path, "line": line,
                             "source_sha256": digest, "status": "suspected"})
    if len({item["observation_id"] for item in observations}) != len(observations):
        raise ExpandedSourceDemoFailed("Scanner reported duplicate locations")
    return sorted(observations, key=lambda row: (row["component"], row["line"], row["rule_id"]))


def run_expanded_source_demo(source_root: Path, *, binary: Path,
                             expected_commit: str,
                             expected_binary_sha256: str | None = None,
                             expected_version: str = VERSION,
                             timeout_seconds: int = MAX_SECONDS,
                             cancellation_check=None) -> dict:
    """Run only pinned local JavaScript review rules on a clean Git checkout."""
    if (expected_version != VERSION or type(timeout_seconds) is not int
            or not 1 <= timeout_seconds <= MAX_SECONDS
            or type(expected_commit) is not str or not _COMMIT.fullmatch(expected_commit)
            or expected_binary_sha256 is not None
            and (type(expected_binary_sha256) is not str
                 or not _HEX64.fullmatch(expected_binary_sha256))
            or cancellation_check is not None and not callable(cancellation_check)):
        raise ExpandedSourceDemoFailed("Fixed scanner identity and deadline required")
    if sys.platform != "darwin" or not _MAC_SANDBOX.is_file():
        raise ExpandedSourceDemoFailed("Verified macOS network-denying sandbox required")
    digest = _binary_digest(binary)
    if expected_binary_sha256 is not None and digest != expected_binary_sha256:
        raise ExpandedSourceDemoFailed("Installed Semgrep differs from reviewed bytes")
    before, sources = _capture(source_root, cancellation_check)
    if before["git_head"] != expected_commit:
        raise ExpandedSourceDemoFailed("Checkout differs from expected Git commit")
    manifest = {name: _sha256(data) for name, data in sources.items()}
    manifest_digest = manifest_sha256(manifest)
    line_counts = {name: data.count(b"\n") + 1 for name, data in sources.items()}
    deadline = time.monotonic() + timeout_seconds
    with tempfile.TemporaryDirectory(prefix="chosenbbh-expanded-source-") as temporary:
        workspace = Path(temporary)
        copied = workspace / "source"
        copied.mkdir(mode=0o700)
        for relative, data in sources.items():
            destination = copied.joinpath(*relative.split("/"))
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with _private_file(destination) as stream:
                stream.write(data)
        rule_path = workspace / "fixed-javascript-rules.yaml"
        with _private_file(rule_path) as stream:
            stream.write(_RULES)
        environment = _environment(workspace)
        version_path, version_error = workspace / "version.txt", workspace / "version.err"
        try:
            status = _run([str(binary), "--version"], directory=copied,
                          environment=environment, stdout_path=version_path,
                          stderr_path=version_error,
                          deadline=min(deadline, time.monotonic() + 5), stdout_limit=128,
                          cancellation_check=cancellation_check)
        except SemgrepRuntimeFailed as exc:
            raise ExpandedSourceDemoFailed("Scanner version probe did not complete") from exc
        try:
            actual_version = version_path.read_text(encoding="utf-8").strip()
        except UnicodeError as exc:
            raise ExpandedSourceDemoFailed("Scanner version is invalid") from exc
        if status != 0 or actual_version != VERSION:
            raise ExpandedSourceDemoFailed("Scanner version differs from pin")
        if _sha256(rule_path.read_bytes()) != RULE_SHA256 or _binary_digest(binary) != digest:
            raise ExpandedSourceDemoFailed("Scanner or fixed rules changed")
        report_path, scan_error = workspace / "report.json", workspace / "scan.err"
        command = [str(binary), "scan", "--config", str(rule_path), "--json",
                   "--metrics=off", "--disable-version-check", "--no-git-ignore",
                   "--no-rewrite-rule-ids", "--jobs=1", "--max-target-bytes=200000",
                   "--max-memory=512", "--timeout=5", "--timeout-threshold=1", "."]
        try:
            status = _run(command, directory=copied, environment=environment,
                          stdout_path=report_path, stderr_path=scan_error,
                          deadline=deadline, stdout_limit=MAX_REPORT_BYTES,
                          cancellation_check=cancellation_check)
        except SemgrepRuntimeFailed as exc:
            raise ExpandedSourceDemoFailed("Scanner deadline or output bound exceeded") from exc
        if (status != 0 or _sha256(rule_path.read_bytes()) != RULE_SHA256
                or _binary_digest(binary) != digest):
            raise ExpandedSourceDemoFailed("Scanner did not complete fixed local run")
        with report_path.open("rb") as stream:
            report_bytes = stream.read(MAX_REPORT_BYTES + 1)
        if not 0 < len(report_bytes) <= MAX_REPORT_BYTES:
            raise ExpandedSourceDemoFailed("Scanner report exceeded bound")
        try:
            report = json.loads(report_bytes)
        except (UnicodeError, ValueError) as exc:
            raise ExpandedSourceDemoFailed("Scanner report is invalid") from exc
        observations = _observations(report, manifest, line_counts)
        if cancellation_check is not None:
            cancellation_check()
    if _inventory(source_root) != before:
        raise ExpandedSourceDemoFailed("Checkout changed during local review")
    _clean(source_root)
    return {"tool": "semgrep", "tool_version": VERSION,
            "binary_sha256": digest, "fixed_rule_sha256": RULE_SHA256,
            "git_head": before["git_head"], "source_manifest": manifest,
            "source_manifest_sha256": manifest_digest,
            "report_sha256": _sha256(report_bytes), "covered_files": len(manifest),
            "source_bytes": sum(map(len, sources.values())),
            "suspected_count": len(observations), "observations": observations,
            "coverage_kind": "fixed_javascript_review_patterns_only",
            "limitations": ["JavaScript review prompts do not verify vulnerabilities.",
                            "SQL migrations and configuration semantics remain unscanned.",
                            "Dependencies, live targets, and deployment were not evaluated."],
            "scanner_execution_performed": True, "validation_performed": False,
            "report_eligible": False, "submission_authorized": False,
            "live_target_scanned": False}
