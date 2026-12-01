"""Offline, bounded Semgrep CE review of a local source tree.

This is a fixed review-pattern runner, not a vulnerability validator or target
scanner. It copies only bounded regular files into a private directory, invokes
the exact pinned local Semgrep binary under the macOS deny-network sandbox,
and discards source text and raw Semgrep output after validating coverage.

``source_manifest_digest(root)`` and ``run_general_semgrep_source`` use the
same capture rules. The returned receipt has ``profile``, ``tool``,
``tool_version``, ``binary_sha256``, ``source_manifest`` (relative path to
SHA-256), ``source_manifest_sha256``, ``fixed_rule_sha256``, ``report_sha256``,
``scanned_paths``, ``files`` (path, SHA-256, language, status, rule IDs), and
redacted suspected ``observations``. A supported file has status ``analyzed``
only if Semgrep explicitly lists it as scanned with no skips or errors. Files
without a tested fixed rule are ``unsupported``. Any incomplete run raises
``GeneralSemgrepFailed`` with ``files`` containing ``failed`` statuses instead
of returning a partial-success receipt. No URLs, snippets, or source bytes are
returned.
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
from typing import Callable

from .code_binary import manifest_sha256
from .semgrep_runtime import (
    SemgrepRuntimeFailed, _MAC_SANDBOX, _environment, _private_file, _run,
)


PROFILE = "fixed_semgrep_ce_multilang_v1"
VERSION = "1.181.0"
MAX_FILES = 100
MAX_ENTRIES = 2_000
MAX_FILE_BYTES = 5_000_000
MAX_SUPPORTED_FILE_BYTES = 200_000
MAX_SOURCE_BYTES = 2_000_000
MAX_CAPTURE_BYTES = 10_000_000
MAX_REPORT_BYTES = 1_000_000
MAX_RESULTS = 100
MAX_SECONDS = 120
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_EXCLUDED_DIRECTORIES = frozenset({
    ".git", ".hg", ".svn", ".local", ".venv", "venv", "node_modules",
    "vendor", "dist", "build", "coverage", ".next", "__pycache__",
    "target", ".terraform", ".gradle", ".idea", "Pods", ".build",
})

# One modest review prompt per grammar. A hit says only that an operator should
# inspect the source. It is not a confirmed exploit or a substitute for deeper
# language-specific analysis. Keep this byte string fixed and local: registry
# rules or user-provided patterns are never loaded.
_RULES = b"""rules:
  - id: chosenbbh.general.python.dynamic-eval
    languages: [python]
    severity: INFO
    message: Review dynamic evaluation and input provenance.
    pattern: eval($X)
  - id: chosenbbh.general.javascript.dynamic-eval
    languages: [javascript]
    severity: INFO
    message: Review dynamic evaluation and input provenance.
    pattern: eval($X)
  - id: chosenbbh.general.typescript.dynamic-eval
    languages: [typescript]
    severity: INFO
    message: Review dynamic evaluation and input provenance.
    pattern: eval($X)
  - id: chosenbbh.general.php.dynamic-eval
    languages: [php]
    severity: INFO
    message: Review dynamic evaluation and input provenance.
    pattern: eval($X)
  - id: chosenbbh.general.go.shell-command
    languages: [go]
    severity: INFO
    message: Review shell command construction and input provenance.
    pattern: exec.Command("sh", "-c", $X)
  - id: chosenbbh.general.java.runtime-exec
    languages: [java]
    severity: INFO
    message: Review process launch arguments and input provenance.
    pattern: Runtime.getRuntime().exec($X)
  - id: chosenbbh.general.ruby.dynamic-eval
    languages: [ruby]
    severity: INFO
    message: Review dynamic evaluation and input provenance.
    pattern: eval($X)
  - id: chosenbbh.general.c.system-call
    languages: [c]
    severity: INFO
    message: Review shell command construction and input provenance.
    pattern: system($X)
  - id: chosenbbh.general.cpp.system-call
    languages: [cpp]
    severity: INFO
    message: Review shell command construction and input provenance.
    pattern: system($X)
  - id: chosenbbh.general.csharp.process-start
    languages: [csharp]
    severity: INFO
    message: Review process launch arguments and input provenance.
    pattern: System.Diagnostics.Process.Start($X)
  - id: chosenbbh.general.kotlin.runtime-exec
    languages: [kotlin]
    severity: INFO
    message: Review process launch arguments and input provenance.
    pattern: Runtime.getRuntime().exec($X)
  - id: chosenbbh.general.rust.process-command
    languages: [rust]
    severity: INFO
    message: Review process launch arguments and input provenance.
    pattern: std::process::Command::new($X)
  - id: chosenbbh.general.swift.process-launch
    languages: [swift]
    severity: INFO
    message: Review local process launch and argument provenance.
    pattern: Process().launch()
  - id: chosenbbh.general.solidity.tx-origin
    languages: [solidity]
    severity: INFO
    message: Review use of transaction origin in authorization logic.
    pattern: tx.origin
  - id: chosenbbh.general.shell.eval
    languages: [bash]
    severity: INFO
    message: Review shell evaluation and input provenance.
    pattern: eval $X
  - id: chosenbbh.general.dart.process-run
    languages: [dart]
    severity: INFO
    message: Review Dart process execution and argument provenance.
    pattern: Process.run($X, $Y)
  - id: chosenbbh.general.html.iframe-source
    languages: [html]
    severity: INFO
    message: Review embedded frame origin and content policy.
    pattern: <iframe src=$X></iframe>
  - id: chosenbbh.general.scala.runtime-exec
    languages: [scala]
    severity: INFO
    message: Review process launch arguments and input provenance.
    pattern: Runtime.getRuntime.exec($X)
  - id: chosenbbh.general.lua.dynamic-load
    languages: [lua]
    severity: INFO
    message: Review dynamic code loading and input provenance.
    pattern: load($X)
"""
RULE_SHA256 = hashlib.sha256(_RULES).hexdigest()

_SUFFIX_LANGUAGE = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript",
    ".tsx": "typescript", ".php": "php", ".go": "go",
    ".java": "java", ".rb": "ruby", ".c": "c", ".cpp": "cpp",
    ".cc": "cpp", ".cxx": "cpp", ".cs": "csharp",
    ".kt": "kotlin", ".kts": "kotlin", ".rs": "rust",
    ".swift": "swift", ".sol": "solidity", ".sh": "shell",
    ".bash": "shell", ".dart": "dart", ".html": "html",
    ".htm": "html", ".scala": "scala", ".lua": "lua",
    ".sql": "sql",
}
_RULE_IDS = {
    "python": ("chosenbbh.general.python.dynamic-eval",),
    "javascript": ("chosenbbh.general.javascript.dynamic-eval",),
    # Semgrep also applies its JavaScript grammar/rules to TypeScript files.
    "typescript": ("chosenbbh.general.javascript.dynamic-eval",
                   "chosenbbh.general.typescript.dynamic-eval"),
    "php": ("chosenbbh.general.php.dynamic-eval",),
    "go": ("chosenbbh.general.go.shell-command",),
    "java": ("chosenbbh.general.java.runtime-exec",),
    "ruby": ("chosenbbh.general.ruby.dynamic-eval",),
    "c": ("chosenbbh.general.c.system-call",),
    "cpp": ("chosenbbh.general.cpp.system-call",),
    "csharp": ("chosenbbh.general.csharp.process-start",),
    "kotlin": ("chosenbbh.general.kotlin.runtime-exec",),
    "rust": ("chosenbbh.general.rust.process-command",),
    "swift": ("chosenbbh.general.swift.process-launch",),
    "solidity": ("chosenbbh.general.solidity.tx-origin",),
    "shell": ("chosenbbh.general.shell.eval",),
    "dart": ("chosenbbh.general.dart.process-run",),
    "html": ("chosenbbh.general.html.iframe-source",),
    "scala": ("chosenbbh.general.scala.runtime-exec",),
    "lua": ("chosenbbh.general.lua.dynamic-load",),
}
class GeneralSemgrepFailed(RuntimeError):
    """The run failed closed; ``files`` contains redacted failed-file statuses."""

    def __init__(self, reason: str, files: list[dict] | None = None):
        super().__init__(reason)
        self.files = files or []


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _marker(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode)


def _valid_name(name: str) -> bool:
    return (bool(name) and name not in {".", ".."} and len(name) <= 200
            and not any(ord(char) < 32 or ord(char) == 127 for char in name)
            and "\\" not in name)


def _root(path: Path) -> Path:
    if not isinstance(path, Path) or not path.is_absolute():
        raise GeneralSemgrepFailed("Absolute local source directory required")
    try:
        if path.is_symlink() or path.resolve(strict=True) != path or not path.is_dir():
            raise GeneralSemgrepFailed("Unaliased local source directory required")
    except OSError as exc:
        raise GeneralSemgrepFailed("Local source directory unavailable") from exc
    return path


def _open_root(path: Path) -> int:
    try:
        before = path.lstat()
        if not stat.S_ISDIR(before.st_mode):
            raise GeneralSemgrepFailed("Local source directory unavailable")
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY
            | os.O_NOFOLLOW | os.O_CLOEXEC)
        opened = os.fstat(descriptor)
        current = path.lstat()
        if ((opened.st_dev, opened.st_ino, opened.st_mode)
                != (before.st_dev, before.st_ino, before.st_mode)
                or (current.st_dev, current.st_ino, current.st_mode)
                != (before.st_dev, before.st_ino, before.st_mode)):
            os.close(descriptor)
            raise GeneralSemgrepFailed("Local source directory changed during capture")
        return descriptor
    except OSError as exc:
        raise GeneralSemgrepFailed("Local source directory unavailable") from exc


def _read_exact(directory: int, name: str, before: os.stat_result,
                limit: int) -> bytes:
    """Read a descriptor-relative regular file without following aliases."""
    try:
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size < 0 or before.st_size > limit):
            raise GeneralSemgrepFailed("Local source type, alias, or size denied")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if _marker(opened) != _marker(before):
                raise GeneralSemgrepFailed("Local source changed during capture")
            data = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (len(data) > limit or len(data) != before.st_size
                or _marker(after) != _marker(before)
                or _marker(current) != _marker(before)):
            raise GeneralSemgrepFailed("Local source changed during capture")
        return data
    except OSError as exc:
        raise GeneralSemgrepFailed("Local source unavailable") from exc


def _capture(root: Path, cancellation_check) -> dict[str, bytes]:
    root = _root(root)
    captured: dict[str, bytes] = {}
    total = 0
    supported_total = 0
    entries_seen = 0

    def walk(directory: int, prefix: tuple[str, ...]) -> None:
        nonlocal total, supported_total, entries_seen
        if len(prefix) > 12:
            raise GeneralSemgrepFailed("Local source directory depth exceeded")
        before_directory = _marker(os.fstat(directory))
        try:
            entries = os.scandir(directory)
        except OSError as exc:
            raise GeneralSemgrepFailed("Local source directory unavailable") from exc
        with entries:
            for entry in entries:
                entries_seen += 1
                if entries_seen > MAX_ENTRIES:
                    raise GeneralSemgrepFailed(
                        "Local source directory entry limit exceeded")
                if cancellation_check is not None:
                    cancellation_check()
                if not _valid_name(entry.name):
                    raise GeneralSemgrepFailed("Unsafe local source path")
                parts = (*prefix, entry.name)
                relative = "/".join(parts)
                if len(relative) > 240:
                    raise GeneralSemgrepFailed("Local source path length exceeded")
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise GeneralSemgrepFailed("Local source entry unavailable") from exc
                if stat.S_ISLNK(info.st_mode):
                    raise GeneralSemgrepFailed("Local source symlink denied")
                if stat.S_ISDIR(info.st_mode):
                    if entry.name not in _EXCLUDED_DIRECTORIES:
                        try:
                            child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY
                                | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=directory)
                            opened = os.fstat(child)
                            if ((opened.st_dev, opened.st_ino, opened.st_mode)
                                    != (info.st_dev, info.st_ino, info.st_mode)):
                                raise GeneralSemgrepFailed(
                                    "Local source directory changed during capture")
                            walk(child, parts)
                        except OSError as exc:
                            raise GeneralSemgrepFailed(
                                "Local source directory unavailable") from exc
                        finally:
                            if 'child' in locals():
                                os.close(child)
                                del child
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise GeneralSemgrepFailed("Special local source entry denied")
                language = _SUFFIX_LANGUAGE.get(Path(relative).suffix.lower(), "unknown")
                supported = language in _RULE_IDS
                if (len(captured) >= MAX_FILES or info.st_size > MAX_FILE_BYTES
                        or (supported and info.st_size > MAX_SUPPORTED_FILE_BYTES)):
                    raise GeneralSemgrepFailed("Local source file limit exceeded")
                if (total + info.st_size > MAX_CAPTURE_BYTES
                        or (supported and supported_total + info.st_size > MAX_SOURCE_BYTES)):
                    raise GeneralSemgrepFailed("Local source byte limit exceeded")
                data = _read_exact(directory, entry.name, info, MAX_FILE_BYTES)
                captured[relative] = data
                total += len(data)
                if supported:
                    supported_total += len(data)
        if _marker(os.fstat(directory)) != before_directory:
            raise GeneralSemgrepFailed("Local source directory changed during capture")

    descriptor = _open_root(root)
    try:
        walk(descriptor, ())
    finally:
        os.close(descriptor)
    if not captured:
        raise GeneralSemgrepFailed("Local source tree is empty")
    return captured


def _manifest(captured: dict[str, bytes]) -> dict[str, str]:
    return {name: _sha256(data) for name, data in captured.items()}


def source_manifest_digest(root: Path) -> str:
    """Digest the exact bounded source tree that a subsequent run must match."""
    return manifest_sha256(_manifest(_capture(root, None)))


def _binary_digest(binary: Path) -> str:
    if not isinstance(binary, Path) or not binary.is_absolute() or binary.is_symlink():
        raise GeneralSemgrepFailed("Exact installed Semgrep executable required")
    try:
        if binary.resolve(strict=True) != binary:
            raise GeneralSemgrepFailed("Unaliased Semgrep executable required")
        before = binary.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not before.st_mode & 0o111 or not 0 < before.st_size <= 512_000_000):
            raise GeneralSemgrepFailed("Installed Semgrep executable unavailable")
        digest = hashlib.sha256()
        fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if _marker(os.fstat(stream.fileno())) != _marker(before):
                raise GeneralSemgrepFailed("Semgrep executable changed")
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            if _marker(os.fstat(stream.fileno())) != _marker(before):
                raise GeneralSemgrepFailed("Semgrep executable changed")
        if _marker(binary.lstat()) != _marker(before):
            raise GeneralSemgrepFailed("Semgrep executable changed")
        return digest.hexdigest()
    except OSError as exc:
        raise GeneralSemgrepFailed("Installed Semgrep executable unavailable") from exc


def _files(manifest: dict[str, str], captured: dict[str, bytes], *, failed=False) -> list[dict]:
    result = []
    for path, digest in manifest.items():
        language = _SUFFIX_LANGUAGE.get(Path(path).suffix.lower(), "unknown")
        rules = _RULE_IDS.get(language, ())
        reason = None
        if rules:
            try:
                text = captured[path].decode("utf-8")
            except UnicodeError:
                status, reason = "failed", "nontext_supported_source"
            else:
                if "\x00" in text:
                    status, reason = "failed", "nontext_supported_source"
                else:
                    status = "failed" if failed else "analyzed"
        elif len(captured[path]) > MAX_SUPPORTED_FILE_BYTES:
            status, reason = "excluded", "over_review_size"
        else:
            try:
                captured[path].decode("utf-8")
            except UnicodeError:
                status, reason = "excluded", "nontext"
            else:
                if b"\x00" in captured[path]:
                    status, reason = "excluded", "nontext"
                else:
                    status = "unsupported"
        row = {"path": path, "sha256": digest, "language": language,
               "status": status, "rule_ids": list(rules)}
        if reason is not None:
            row["reason"] = reason
        result.append(row)
    return result


def _report(report_bytes: bytes, manifest: dict[str, str], files: list[dict]) -> tuple[list[str], list[dict]]:
    try:
        report = json.loads(report_bytes)
    except (UnicodeError, ValueError) as exc:
        raise GeneralSemgrepFailed("Semgrep report is invalid", _failed(files)) from exc
    if not isinstance(report, dict) or report.get("errors") != []:
        raise GeneralSemgrepFailed("Semgrep reported an incomplete scan", _failed(files))
    paths = report.get("paths")
    if not isinstance(paths, dict) or not isinstance(paths.get("scanned"), list):
        raise GeneralSemgrepFailed("Semgrep coverage is missing", _failed(files))
    scanned = paths["scanned"]
    expected = {row["path"] for row in files if row["status"] == "analyzed"}
    if (any(type(path) is not str or path.startswith("/") or path.startswith("./")
            or path not in expected for path in scanned)
            or len(scanned) != len(set(scanned)) or set(scanned) != expected
            or paths.get("skipped") not in ([], None)):
        raise GeneralSemgrepFailed("Semgrep skipped or misidentified source", _failed(files))
    matches = report.get("results")
    if not isinstance(matches, list) or len(matches) > MAX_RESULTS:
        raise GeneralSemgrepFailed("Semgrep result limit exceeded", _failed(files))
    observations = []
    seen = set()
    for match in matches:
        if not isinstance(match, dict):
            raise GeneralSemgrepFailed("Semgrep result is malformed", _failed(files))
        path, rule_id = match.get("path"), match.get("check_id")
        start = match.get("start")
        line = start.get("line") if isinstance(start, dict) else None
        file_row = next((row for row in files if row["path"] == path), None)
        extra = match.get("extra")
        if (file_row is None or file_row["status"] != "analyzed"
                or rule_id not in file_row["rule_ids"]
                or type(line) is not int or not 1 <= line <= 100_000
                or not isinstance(extra, dict) or extra.get("engine_kind") != "OSS"):
            raise GeneralSemgrepFailed("Semgrep result escaped fixed coverage", _failed(files))
        key = (path, rule_id, line)
        if key in seen:
            continue
        seen.add(key)
        evidence_sha256 = _sha256(json.dumps(
            {"path": path, "source_sha256": manifest[path], "rule_id": rule_id,
             "line": line}, sort_keys=True, separators=(",", ":")).encode())
        observations.append({"rule_id": rule_id, "component": path,
                             "line": line, "source_sha256": manifest[path],
                             "evidence_sha256": evidence_sha256,
                             "observation_id": evidence_sha256,
                             "status": "suspected", "validated": False})
    return sorted(scanned), sorted(observations, key=lambda row: (
        row["component"], row["line"], row["rule_id"]))


def _failed(files: list[dict]) -> list[dict]:
    return [dict(row, status="failed") if row["status"] == "analyzed" else dict(row)
            for row in files]


def run_general_semgrep_source(
    root: Path, *, binary: Path, expected_binary_sha256: str,
    expected_source_sha256: str, isolation_check: Callable[[], bool],
    timeout_seconds: int = 60, cancellation_check=None, native_report_sink=None,
) -> dict:
    """Run fixed CE rules on a sealed local copy; return only bounded metadata.

    The caller must verify policy/ownership separately. On macOS, the process
    is wrapped by the existing ``sandbox-exec`` deny-network runner. Linux is
    deliberately unavailable here until a separately verified container
    isolation contract is integrated. ``isolation_check`` must return literal
    True before and after execution; it is not a substitute for the sandbox.
    """
    if (not isinstance(expected_binary_sha256, str)
            or not _HEX.fullmatch(expected_binary_sha256)
            or not isinstance(expected_source_sha256, str)
            or not _HEX.fullmatch(expected_source_sha256)
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS
            or not callable(isolation_check)
            or native_report_sink is not None and not callable(native_report_sink)):
        raise GeneralSemgrepFailed("Exact source, executable, isolation, and deadline required")
    if sys.platform != "darwin" or not _MAC_SANDBOX.is_file():
        raise GeneralSemgrepFailed("Verified macOS deny-network scanner sandbox required")
    if isolation_check() is not True:
        raise GeneralSemgrepFailed("Local scanner isolation is unavailable")
    if cancellation_check is not None:
        cancellation_check()
    digest = _binary_digest(binary)
    if digest != expected_binary_sha256:
        raise GeneralSemgrepFailed("Semgrep executable differs from pin")
    captured = _capture(root, cancellation_check)
    manifest = _manifest(captured)
    source_digest = manifest_sha256(manifest)
    if source_digest != expected_source_sha256:
        raise GeneralSemgrepFailed("Local source differs from approved manifest")
    files = _files(manifest, captured)
    if any(row["status"] == "failed" for row in files):
        raise GeneralSemgrepFailed("Supported source is not UTF-8 text", files)
    supported = {row["path"] for row in files if row["status"] == "analyzed"}
    if not supported:
        raise GeneralSemgrepFailed("No source has a fixed tested rule", files)
    deadline = time.monotonic() + timeout_seconds
    with tempfile.TemporaryDirectory(prefix="chosenbbh-general-semgrep-") as temporary:
        workspace = Path(temporary)
        copied = workspace / "source"
        copied.mkdir(mode=0o700)
        for relative in sorted(supported):
            destination = copied.joinpath(*relative.split("/"))
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with _private_file(destination) as stream:
                stream.write(captured[relative])
        rule_path = workspace / "fixed-rules.yaml"
        with _private_file(rule_path) as stream:
            stream.write(_RULES)
        environment = _environment(workspace)
        version_out, version_err = workspace / "version.txt", workspace / "version.err"
        try:
            status = _run([str(binary), "--version"], directory=copied,
                          environment=environment, stdout_path=version_out,
                          stderr_path=version_err,
                          deadline=min(deadline, time.monotonic() + 10),
                          stdout_limit=128, cancellation_check=cancellation_check)
        except SemgrepRuntimeFailed as exc:
            raise GeneralSemgrepFailed("Semgrep version probe failed", _failed(files)) from exc
        if status != 0 or version_out.read_text(encoding="utf-8").strip() != VERSION:
            raise GeneralSemgrepFailed("Semgrep version differs from pin", _failed(files))
        report_path, report_err = workspace / "report.json", workspace / "report.err"
        command = [str(binary), "scan", "--config", str(rule_path), "--json",
                   "--metrics=off", "--disable-version-check", "--no-git-ignore",
                   "--no-rewrite-rule-ids", "--jobs=1", "--max-target-bytes=200000",
                   "--max-memory=512", "--timeout=5", "--timeout-threshold=1", "."]
        try:
            status = _run(command, directory=copied, environment=environment,
                          stdout_path=report_path, stderr_path=report_err,
                          deadline=deadline, stdout_limit=MAX_REPORT_BYTES,
                          cancellation_check=cancellation_check)
        except SemgrepRuntimeFailed as exc:
            raise GeneralSemgrepFailed("Semgrep scan failed or exceeded bound", _failed(files)) from exc
        if status != 0 or report_path.stat().st_size > MAX_REPORT_BYTES:
            raise GeneralSemgrepFailed("Semgrep scan did not complete", _failed(files))
        report_bytes = report_path.read_bytes()
        if not 0 < len(report_bytes) <= MAX_REPORT_BYTES:
            raise GeneralSemgrepFailed("Semgrep report unavailable", _failed(files))
        scanned, observations = _report(report_bytes, manifest, files)
        if native_report_sink is not None:
            native_report_sink("semgrep", "source", report_bytes)
        if (_sha256(rule_path.read_bytes()) != RULE_SHA256
                or _binary_digest(binary) != digest
                or source_manifest_digest(root) != source_digest
                or isolation_check() is not True):
            raise GeneralSemgrepFailed("Local scanner binding changed", _failed(files))
        if cancellation_check is not None:
            cancellation_check()
    return {"profile": PROFILE, "tool": "semgrep", "tool_version": VERSION,
            "binary_sha256": digest, "source_manifest": manifest,
            "source_manifest_sha256": source_digest, "source_sha256": source_digest,
            "fixed_rule_sha256": RULE_SHA256, "rule_pack_sha256": RULE_SHA256,
            "rules_by_language": {language: list(rules)
                                  for language, rules in _RULE_IDS.items()},
            "report_sha256": _sha256(report_bytes), "scanned_paths": scanned,
            "files": files,
            "excluded_files": [row for row in files if row["status"] == "excluded"],
            "captured_files": len(files),
            "analyzed_files": len(scanned), "source_bytes": sum(map(len, captured.values())),
            "observations": observations, "suspected_count": len(observations),
            "scanner_execution_performed": True, "validation_performed": False,
            "report_eligible": False, "submission_authorized": False,
            "live_target_scanned": False, "coverage_kind": "fixed_review_rules_only"}
