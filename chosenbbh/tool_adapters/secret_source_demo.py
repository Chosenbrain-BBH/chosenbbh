"""Offline, suspected-only secret-pattern review of an exact local Git checkout.

The caller supplies the currently approved commit and origin. This execution
component cannot grant source access, validate a vulnerability, or submit a
report. It scans a private copy of bounded Git-tracked regular files only.
An additional fixed check marks credential assignments in actual tracked
``.env*`` files as suspected even when their values are too short for Gitleaks.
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

from .code_binary import manifest_sha256
from .local_static_runtime import (
    GITLEAKS_CONFIG_SHA256, LocalStaticRuntimeFailed, _GITLEAKS_CONFIG,
    _environment, _execute, _private_file,
)


VERSION = "8.30.1"
PINNED_BINARY_SHA256 = "ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f"
EXPECTED_ORIGIN = "https://github.com/theprology/amcyberworld.git"
MAX_FILES = 100
MAX_SOURCE_BYTES = 10_000_000
MAX_REPORT_BYTES = 65_536
MAX_FINDINGS = 100
MAX_SECONDS = 60
MAX_ENV_LINES = 100_000
_GIT = Path("/usr/bin/git")
_MAC_SANDBOX = Path("/usr/bin/sandbox-exec")
_SHA1 = re.compile(r"[0-9a-f]{40}\Z")
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,119}\Z")
_ENV_ASSIGNMENT = re.compile(
    r"^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]{0,79})[ \t]*=[ \t]*(.*?)[ \t]*$")
_ENV_SECRET_SUFFIXES = (
    "PASSWORD", "PASSCODE", "ACCESS_CODE", "ACCESS_TOKEN", "AUTH_TOKEN",
    "API_KEY", "PRIVATE_KEY", "CLIENT_SECRET", "SESSION_SECRET", "JWT_SECRET",
)
_ENV_EXAMPLE_PARTS = frozenset({"example", "sample", "template"})
_ENV_PLACEHOLDERS = frozenset({
    "", "changeme", "change_me", "replace_me", "placeholder", "not_set",
    "none", "null", "your_secret", "your_password", "your_token", "your_code",
})
_ENV_RULE_SHA256 = hashlib.sha256(b"chosenbbh-tracked-env-assignment-v1").hexdigest()


class SecretSourceDemoFailed(RuntimeError):
    """The exact local source or complete isolated scan was unavailable."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_output(root: Path, *arguments: str) -> bytes:
    if not _GIT.is_file():
        raise SecretSourceDemoFailed("Local Git executable unavailable")
    command = [str(_GIT), "-c", "core.fsmonitor=false", "-c",
               "core.hooksPath=/dev/null", "-C", str(root), *arguments]
    environment = {"PATH": "/usr/bin:/bin",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                   "GIT_CONFIG_SYSTEM": "/dev/null",
                   "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
                   "GIT_NO_LAZY_FETCH": "1"}
    with tempfile.TemporaryFile() as output:
        try:
            completed = subprocess.run(command, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.DEVNULL, env=environment,
                timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SecretSourceDemoFailed("Local Git check did not complete") from exc
        if completed.returncode != 0 or output.tell() > 1_000_000:
            raise SecretSourceDemoFailed("Local Git check unavailable or oversized")
        output.seek(0)
        return output.read()


def _identity(root: Path, expected_commit: str, expected_origin: str) -> None:
    if (not isinstance(root, Path) or not root.is_absolute()
            or type(expected_commit) is not str or not _SHA1.fullmatch(expected_commit)
            or expected_origin != EXPECTED_ORIGIN):
        raise SecretSourceDemoFailed("Exact approved demo source identity required")
    try:
        if (root.is_symlink() or root.resolve(strict=True) != root
                or not root.is_dir() or not (root / ".git").is_dir()
                or (root / ".git").is_symlink()):
            raise SecretSourceDemoFailed("Unaliased local Git checkout required")
        toplevel = _git_output(root, "rev-parse", "--show-toplevel").decode("utf-8").strip()
        commit = _git_output(root, "rev-parse", "HEAD").decode("ascii").strip()
        origin = _git_output(root, "remote", "get-url", "origin").decode("utf-8").strip()
        object_format = _git_output(root, "rev-parse", "--show-object-format").decode("ascii").strip()
        status = _git_output(root, "status", "--porcelain=v1", "-z",
                             "--untracked-files=all")
    except (OSError, UnicodeError) as exc:
        raise SecretSourceDemoFailed("Local Git identity unavailable") from exc
    if (toplevel != str(root) or commit != expected_commit or origin != expected_origin
            or object_format != "sha1" or status):
        raise SecretSourceDemoFailed("Checkout differs from approved clean commit and origin")


def _safe_name(relative: str) -> list[str]:
    parts = relative.split("/")
    if (not relative or relative.startswith("/") or len(relative) > 240
            or len(parts) > 13 or any(part in {"", ".", ".."} for part in parts)
            or any(ord(char) < 32 or ord(char) == 127 for char in relative)
            or "\\" in relative):
        raise SecretSourceDemoFailed("Invalid tracked source name")
    return parts


def _read_file(root: Path, relative: str, indexed_sha1: str, available: int) -> bytes:
    parts = _safe_name(relative)
    path = root
    try:
        for component in parts[:-1]:
            path = path / component
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise SecretSourceDemoFailed("Tracked source parent is aliased")
        path = path / parts[-1]
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size > available):
            raise SecretSourceDemoFailed("Tracked source type or size exceeds bound")
        marker = (before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
                  before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                             | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if marker != (opened.st_dev, opened.st_ino, opened.st_mode,
                          opened.st_nlink, opened.st_size, opened.st_mtime_ns,
                          opened.st_ctime_ns):
                raise SecretSourceDemoFailed("Tracked source changed during capture")
            data = stream.read(available + 1)
            after = os.fstat(stream.fileno())
        current = path.lstat()
        for info in (after, current):
            if marker != (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                          info.st_size, info.st_mtime_ns, info.st_ctime_ns):
                raise SecretSourceDemoFailed("Tracked source changed during capture")
        if len(data) != before.st_size or len(data) > available:
            raise SecretSourceDemoFailed("Tracked source exceeded byte bound")
        git_blob = hashlib.sha1(
            b"blob " + str(len(data)).encode("ascii") + b"\0" + data,
            usedforsecurity=False,
        )
        if git_blob.hexdigest() != indexed_sha1:
            raise SecretSourceDemoFailed("Tracked source differs from clean Git index")
        return data
    except OSError as exc:
        raise SecretSourceDemoFailed("Tracked source unavailable") from exc


def _capture(root: Path, expected_commit: str, expected_origin: str,
             cancellation_check) -> dict[str, bytes]:
    _identity(root, expected_commit, expected_origin)
    indexed = _git_output(root, "ls-files", "--cached", "--stage", "-z")
    sources: dict[str, bytes] = {}
    total = 0
    for entry in indexed.split(b"\0"):
        if not entry:
            continue
        try:
            descriptor, name = entry.split(b"\t", 1)
            mode, object_sha1, stage = descriptor.decode("ascii").split(" ")
            relative = name.decode("utf-8")
        except (ValueError, UnicodeError) as exc:
            raise SecretSourceDemoFailed("Invalid Git index entry") from exc
        if (mode not in {"100644", "100755"} or stage != "0"
                or not _SHA1.fullmatch(object_sha1) or relative in sources
                or len(sources) >= MAX_FILES):
            raise SecretSourceDemoFailed("Unsupported, aliased, or excessive tracked source")
        if cancellation_check is not None:
            cancellation_check()
        data = _read_file(root, relative, object_sha1, MAX_SOURCE_BYTES - total)
        sources[relative] = data
        total += len(data)
    if not sources:
        raise SecretSourceDemoFailed("No tracked regular source files available")
    _identity(root, expected_commit, expected_origin)
    return sources


def _binary_hash(binary: Path) -> str:
    if not isinstance(binary, Path) or not binary.is_absolute() or binary.is_symlink():
        raise SecretSourceDemoFailed("Exact vetted Gitleaks executable required")
    try:
        before = binary.lstat()
        if (not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111
                or not 0 < before.st_size <= 50_000_000):
            raise SecretSourceDemoFailed("Vetted Gitleaks executable unavailable")
        marker = (before.st_dev, before.st_ino, before.st_size,
                  before.st_mtime_ns, before.st_ctime_ns)
        digest = hashlib.sha256()
        descriptor = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if marker != (opened.st_dev, opened.st_ino, opened.st_size,
                          opened.st_mtime_ns, opened.st_ctime_ns):
                raise SecretSourceDemoFailed("Gitleaks executable changed")
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
        current = binary.lstat()
        for info in (after, current):
            if marker != (info.st_dev, info.st_ino, info.st_size,
                          info.st_mtime_ns, info.st_ctime_ns):
                raise SecretSourceDemoFailed("Gitleaks executable changed")
        if digest.hexdigest() != PINNED_BINARY_SHA256:
            raise SecretSourceDemoFailed("Gitleaks executable differs from vetted bytes")
        return digest.hexdigest()
    except OSError as exc:
        raise SecretSourceDemoFailed("Vetted Gitleaks executable unavailable") from exc


def _redacted_report(report: object, source_copy: Path,
                     manifest: dict[str, str], line_counts: dict[str, int]) -> list[dict]:
    if type(report) is not list or len(report) > MAX_FINDINGS:
        raise SecretSourceDemoFailed("Gitleaks report is malformed or excessive")
    observations: dict[str, dict] = {}
    for item in report:
        if type(item) is not dict:
            raise SecretSourceDemoFailed("Gitleaks finding is malformed")
        rule = item.get("RuleID")
        raw_path = item.get("File")
        line = item.get("StartLine")
        if (type(rule) is not str or not _RULE.fullmatch(rule)
                or type(raw_path) is not str or not 0 < len(raw_path) <= 1024
                or type(line) is not int or item.get("SymlinkFile") not in (None, "", False)):
            raise SecretSourceDemoFailed("Gitleaks finding identity is invalid")
        reported = Path(raw_path)
        if not reported.is_absolute() or ".." in reported.parts:
            raise SecretSourceDemoFailed("Gitleaks reported an unbound source path")
        try:
            relative = reported.relative_to(source_copy).as_posix()
        except ValueError as exc:
            raise SecretSourceDemoFailed("Gitleaks reported an unbound source path") from exc
        _safe_name(relative)
        if relative not in manifest or not 1 <= line <= line_counts[relative]:
            raise SecretSourceDemoFailed("Gitleaks reported an unbound source location")
        source_sha256 = manifest[relative]
        rule_sha256 = _sha256(rule.encode("ascii"))
        identity = _sha256(json.dumps([rule_sha256, relative, line, source_sha256],
                                    separators=(",", ":"), ensure_ascii=True).encode())
        # Secret, Match, Message, Description and Fingerprint are never copied.
        observations[identity] = {
            "observation_id": identity, "rule_id": "GITLEAKS-SECRET-CANDIDATE",
            "scanner_rule_sha256": rule_sha256, "component": relative,
            "line": line, "source_sha256": source_sha256, "status": "suspected",
        }
    return sorted(observations.values(), key=lambda row: (row["component"], row["line"],
                                                         row["scanner_rule_sha256"]))


def _actual_env_path(relative: str) -> bool:
    name = relative.rsplit("/", 1)[-1]
    if name == ".env":
        return True
    if not name.startswith(".env."):
        return False
    return not _ENV_EXAMPLE_PARTS.intersection(name[5:].lower().split("."))


def _credential_key(key: str) -> bool:
    if key.startswith(("PUBLIC_", "NEXT_PUBLIC_", "VITE_")):
        return False
    return any(key == suffix or key.endswith("_" + suffix)
               for suffix in _ENV_SECRET_SUFFIXES)


def _placeholder(value: str) -> bool:
    value = value.strip()
    if len(value) >= 2 and value[0] in {"'", '"'} and value[-1] == value[0]:
        value = value[1:-1].strip()
    normalized = value.casefold().replace("-", "_")
    return (normalized in _ENV_PLACEHOLDERS
            or normalized.startswith(("your_", "replace_", "example_", "sample_"))
            or value.startswith("${") and value.endswith("}")
            or value.startswith("<") and value.endswith(">"))


def _env_assignment_observations(sources: dict[str, bytes],
                                 manifest: dict[str, str],
                                 gitleaks: list[dict]) -> list[dict]:
    """Mark actual tracked env assignments, without returning their values.

    This detects assignments, not usable credentials or exploitable access.
    Gitleaks takes precedence for a file/line it already reported.
    """
    locations = {(row["component"], row["line"]) for row in gitleaks}
    observations = []
    for relative, data in sources.items():
        if not _actual_env_path(relative):
            continue
        if manifest.get(relative) != _sha256(data):
            raise SecretSourceDemoFailed("Tracked env bytes differ from source manifest")
        try:
            decoded = data.decode("utf-8")
        except UnicodeError as exc:
            raise SecretSourceDemoFailed("Tracked env assignment file is not UTF-8") from exc
        if "\x00" in decoded:
            raise SecretSourceDemoFailed("Tracked env assignment file is not text")
        for line, content in enumerate(decoded.split("\n"), start=1):
            if line > MAX_ENV_LINES:
                raise SecretSourceDemoFailed("Tracked env line bound exceeded")
            match = _ENV_ASSIGNMENT.fullmatch(content.removesuffix("\r"))
            if (match is None or not _credential_key(match.group(1))
                    or _placeholder(match.group(2))
                    or (relative, line) in locations):
                continue
            identity = _sha256(json.dumps([
                _ENV_RULE_SHA256, relative, line, manifest[relative]],
                separators=(",", ":"), ensure_ascii=True).encode("ascii"))
            observations.append({
                "observation_id": identity, "rule_id": "ENV-ASSIGNMENT-SUSPECTED",
                "scanner_rule_sha256": _ENV_RULE_SHA256, "component": relative,
                "line": line, "source_sha256": manifest[relative],
                "status": "suspected",
            })
    return sorted(observations, key=lambda row: (row["component"], row["line"]))


def run_secret_source_demo(source_root: Path, *, binary: Path,
                           expected_commit: str, expected_origin: str,
                           cancellation_check=None, timeout_seconds: int = MAX_SECONDS) -> dict:
    """Return redacted suspected leads from one approved, clean local checkout."""
    if (type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS
            or cancellation_check is not None and not callable(cancellation_check)
            or sys.platform != "darwin" or not _MAC_SANDBOX.is_file()):
        raise SecretSourceDemoFailed("Bounded macOS offline scanner isolation required")
    binary_sha256 = _binary_hash(binary)
    sources = _capture(source_root, expected_commit, expected_origin, cancellation_check)
    manifest = {name: _sha256(data) for name, data in sources.items()}
    line_counts = {name: max(1, data.count(b"\n") + (not data.endswith(b"\n")))
                   for name, data in sources.items()}
    source_manifest_sha256 = manifest_sha256(manifest)
    deadline = time.monotonic() + timeout_seconds
    with tempfile.TemporaryDirectory(prefix="chosenbbh-secret-source-demo-") as temporary:
        workspace = Path(temporary).resolve()
        source_copy = workspace / "source"
        source_copy.mkdir(mode=0o700)
        for name, data in sources.items():
            destination = source_copy / name
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with _private_file(destination) as stream:
                stream.write(data)
        config = workspace / "fixed-gitleaks.toml"
        with _private_file(config) as stream:
            stream.write(_GITLEAKS_CONFIG)
        ignored = workspace / "empty-gitleaks-ignore"
        with _private_file(ignored):
            pass
        environment = _environment(workspace)
        version_path, version_error = workspace / "version.txt", workspace / "version.err"
        try:
            status = _execute([str(binary), "version"], directory=workspace,
                environment=environment, output_path=version_path, error_path=version_error,
                seconds=min(5, timeout_seconds), output_limit=128,
                cancellation_check=cancellation_check)
        except LocalStaticRuntimeFailed as exc:
            raise SecretSourceDemoFailed("Gitleaks version probe did not complete") from exc
        try:
            actual_version = version_path.read_text(encoding="utf-8").strip()
        except UnicodeError as exc:
            raise SecretSourceDemoFailed("Gitleaks version is invalid") from exc
        if status != 0 or actual_version != VERSION:
            raise SecretSourceDemoFailed("Gitleaks version differs from vetted version")
        if (_binary_hash(binary) != binary_sha256
                or _sha256(config.read_bytes()) != GITLEAKS_CONFIG_SHA256):
            raise SecretSourceDemoFailed("Scanner binary or fixed rule changed")
        remaining = int(deadline - time.monotonic())
        if remaining < 1:
            raise SecretSourceDemoFailed("Scanner deadline elapsed")
        report_path, error_path = workspace / "report.json", workspace / "scan.err"
        command = [str(binary), "dir", "--config", str(config),
                   "--gitleaks-ignore-path", str(ignored), "--ignore-gitleaks-allow",
                   "--no-banner", "--no-color", "--redact=100", "--report-format",
                   "json", "--report-path", "-", "--max-archive-depth", "0",
                   "--max-decode-depth", "0", "--max-target-megabytes", "10",
                   "--timeout", str(remaining), str(source_copy)]
        try:
            status = _execute(command, directory=workspace, environment=environment,
                output_path=report_path, error_path=error_path, seconds=remaining,
                output_limit=MAX_REPORT_BYTES, cancellation_check=cancellation_check)
        except LocalStaticRuntimeFailed as exc:
            raise SecretSourceDemoFailed("Gitleaks output or deadline exceeded bound") from exc
        if status not in {0, 1} or _sha256(config.read_bytes()) != GITLEAKS_CONFIG_SHA256:
            raise SecretSourceDemoFailed("Gitleaks did not complete fixed local run")
        if _binary_hash(binary) != binary_sha256:
            raise SecretSourceDemoFailed("Gitleaks executable changed during run")
        with report_path.open("rb") as stream:
            report_bytes = stream.read(MAX_REPORT_BYTES + 1)
        if not 0 < len(report_bytes) <= MAX_REPORT_BYTES:
            raise SecretSourceDemoFailed("Gitleaks report unavailable or oversized")
        try:
            report = json.loads(report_bytes)
        except (UnicodeError, ValueError) as exc:
            raise SecretSourceDemoFailed("Gitleaks report is invalid") from exc
        gitleaks_observations = _redacted_report(report, source_copy, manifest, line_counts)
        if (status == 0 and report != []) or (status == 1 and not gitleaks_observations):
            raise SecretSourceDemoFailed("Gitleaks exit status and report disagree")
        env_observations = _env_assignment_observations(sources, manifest,
                                                        gitleaks_observations)
        observations = sorted(gitleaks_observations + env_observations,
            key=lambda row: (row["component"], row["line"], row["scanner_rule_sha256"]))
        if len(observations) > MAX_FINDINGS:
            raise SecretSourceDemoFailed("Redacted suspected lead bound exceeded")
        report_sha256 = _sha256(report_bytes)
        if cancellation_check is not None:
            cancellation_check()
        after = _capture(source_root, expected_commit, expected_origin, cancellation_check)
        if after != sources:
            raise SecretSourceDemoFailed("Local checkout changed during scan")
        if time.monotonic() > deadline:
            raise SecretSourceDemoFailed("Scanner deadline elapsed")
    receipt = {"tool": "gitleaks", "tool_version": VERSION,
            "binary_sha256": binary_sha256,
            "fixed_rule_sha256": GITLEAKS_CONFIG_SHA256,
            "env_assignment_rule_sha256": _ENV_RULE_SHA256,
            "env_assignment_suspected_count": len(env_observations),
            "source_manifest_sha256": source_manifest_sha256,
            "source_commit": expected_commit, "captured_files": len(manifest),
            "captured_bytes": sum(map(len, sources.values())),
            "report_sha256": report_sha256, "suspected_count": len(observations),
            "observations": observations, "scanner_execution_performed": True,
            "validation_performed": False, "report_eligible": False,
            "submission_authorized": False, "live_target_scanned": False}
    if len(json.dumps(receipt, separators=(",", ":")).encode("utf-8")) > MAX_REPORT_BYTES:
        raise SecretSourceDemoFailed("Redacted result exceeds retention bound")
    return receipt
