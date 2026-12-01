"""One bounded Semgrep run over an already approved, captured Python repository.

This is a local execution component, not a job scheduler or a platform-policy
reader. A trusted caller must supply an existing Semgrep executable and the
SHA-256 of the current policy it has checked. This module never selects a
remote rule pack, scans a URL, or submits a result.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

from chosenbbh.policy import PolicyDenied
from chosenbbh.research import RepositoryGrant, capture_repository

from .code_binary import (
    ArtifactImportDenied, ImportBinding, MAX_REPORT_BYTES, import_report,
    manifest_sha256,
)


# This deliberately small, code-owned rule is an execution/transport fixture,
# not a claim of comprehensive security coverage. No project or registry rules
# are loaded. Broad rule selection needs its own reviewed policy boundary.
_FIXED_RULE = b"""rules:
  - id: chosenbbh.local.python.eval-call
    languages: [python]
    severity: WARNING
    message: Potential dynamic evaluation in owned Python source.
    pattern: eval($X)
"""
RULE_SHA256 = hashlib.sha256(_FIXED_RULE).hexdigest()
MAX_SECONDS = 60
MAX_STDERR_BYTES = 64 * 1024
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.]+)?\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_MAC_SANDBOX = Path("/usr/bin/sandbox-exec")


class SemgrepRuntimeFailed(RuntimeError):
    """The scanner was unavailable, incomplete, changed, or out of bounds."""


def _executable(path: Path) -> Path:
    if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
        raise SemgrepRuntimeFailed("An absolute installed scanner executable is required")
    try:
        before = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise SemgrepRuntimeFailed("Scanner executable is unavailable") from exc
    if not stat.S_ISREG(before.st_mode) or not os.access(path, os.X_OK):
        raise SemgrepRuntimeFailed("Scanner executable is unavailable")
    return path


def _environment(private_home: Path) -> dict[str, str]:
    # Do not give the scanner credentials, proxy settings, inherited Semgrep
    # flags, or the owner's home directory. The local --config path is fixed.
    return {
        "HOME": str(private_home), "TMPDIR": str(private_home),
        "XDG_CONFIG_HOME": str(private_home), "XDG_CACHE_HOME": str(private_home),
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "SEMGREP_APP_TOKEN": "",
    }


def _private_file(path: Path):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    return os.fdopen(descriptor, "wb")


def _isolated_command(command: list[str], workspace: Path) -> list[str]:
    if sys.platform != "darwin":
        # Linux execution requires a separately verified isolated container.
        return command
    if not _MAC_SANDBOX.is_file():
        raise SemgrepRuntimeFailed("macOS scanner sandbox is unavailable")
    profile = ("(version 1)\n(allow default)\n(deny network*)\n"
               "(deny file-write*)\n"
               "(allow file-write* (literal \"/dev/null\"))\n"
               "(allow file-write* (subpath " + json.dumps(str(workspace.resolve())) + "))\n")
    return [str(_MAC_SANDBOX), "-p", profile, *command]


def _stop(process: subprocess.Popen) -> None:
    # A scanner may spawn helpers. The entire private process group is ended
    # even if its original parent already returned.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    if process.poll() is None:
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if process.poll() is None:
        process.wait()


def _run(command: list[str], *, directory: Path, environment: dict[str, str],
         stdout_path: Path, stderr_path: Path, deadline: float,
         stdout_limit: int, cancellation_check) -> int:
    with _private_file(stdout_path) as stdout, _private_file(stderr_path) as stderr:
        try:
            process = subprocess.Popen(_isolated_command(command, stdout_path.parent),
                cwd=directory, env=environment,
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                start_new_session=True, close_fds=True)
        except (OSError, ValueError) as exc:
            raise SemgrepRuntimeFailed("Scanner could not start") from exc
        try:
            while True:
                if cancellation_check is not None:
                    cancellation_check()
                if stdout_path.stat().st_size > stdout_limit or stderr_path.stat().st_size > MAX_STDERR_BYTES:
                    raise SemgrepRuntimeFailed("Scanner output limit exceeded")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise SemgrepRuntimeFailed("Scanner deadline exceeded")
                try:
                    status = process.wait(timeout=min(0.25, remaining))
                    if (stdout_path.stat().st_size > stdout_limit
                            or stderr_path.stat().st_size > MAX_STDERR_BYTES):
                        raise SemgrepRuntimeFailed("Scanner output limit exceeded")
                    return status
                except subprocess.TimeoutExpired:
                    continue
        finally:
            _stop(process)


def run_semgrep(grant: RepositoryGrant, owner_id: str, program_id: str, *,
                binary: Path, expected_version: str, policy_sha256: str,
                cancellation_check=None, timeout_seconds: int = MAX_SECONDS,
                native_report_sink=None) -> dict:
    """Run the fixed local rule on captured source and import suspected leads.

    Authorization and current policy must already be checked by the caller.
    ``RepositoryGrant`` is rechecked before capture and after import; a queue
    worker should pass its lease/stop checkpoint as ``cancellation_check``.
    A scanner result is not vulnerability validation or submission authority.
    """
    if not isinstance(grant, RepositoryGrant) or grant.source_language != "python":
        raise PolicyDenied("Semgrep requires an approved Python repository")
    if native_report_sink is not None and not callable(native_report_sink):
        raise SemgrepRuntimeFailed("Native report sink must be callable")
    if (not isinstance(expected_version, str) or not _VERSION.fullmatch(expected_version)
            or not isinstance(policy_sha256, str) or not _HEX.fullmatch(policy_sha256)
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS):
        raise SemgrepRuntimeFailed("Fixed scanner version, policy hash and deadline required")
    grant.require(owner_id, program_id)
    executable = _executable(binary)
    sources, _ = capture_repository(grant, owner_id, program_id,
        cancellation_check=cancellation_check)
    manifest = {name: hashlib.sha256(data).hexdigest() for name, data in sources.items()}
    asset_sha256 = manifest_sha256(manifest)
    if cancellation_check is not None:
        cancellation_check()
    with tempfile.TemporaryDirectory(prefix="chosenbbh-semgrep-") as temporary:
        workspace = Path(temporary)
        source_root = workspace / "source"
        source_root.mkdir(mode=0o700)
        for name, data in sources.items():
            destination = source_root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            with _private_file(destination) as stream:
                stream.write(data)
        rule_path = workspace / "fixed-rule.yaml"
        with _private_file(rule_path) as stream:
            stream.write(_FIXED_RULE)
        environment = _environment(workspace)
        version_path, version_error = workspace / "version.txt", workspace / "version.err"
        version_status = _run([str(executable), "--version"], directory=source_root,
            environment=environment, stdout_path=version_path, stderr_path=version_error,
            deadline=time.monotonic() + min(timeout_seconds, 5), stdout_limit=128,
            cancellation_check=cancellation_check)
        try:
            actual_version = version_path.read_text(encoding="utf-8").strip()
        except UnicodeError as exc:
            raise SemgrepRuntimeFailed("Scanner version is invalid") from exc
        if version_status != 0 or actual_version != expected_version:
            raise SemgrepRuntimeFailed("Scanner version differs from pinned version")
        if hashlib.sha256(rule_path.read_bytes()).hexdigest() != RULE_SHA256:
            raise SemgrepRuntimeFailed("Fixed local scanner rule changed")
        report_path, stderr_path = workspace / "report.json", workspace / "scan.err"
        command = [str(executable), "scan", "--config", str(rule_path), "--json",
            "--metrics=off", "--disable-version-check", "--no-git-ignore",
            "--no-rewrite-rule-ids", "--jobs=1", "--max-target-bytes=2000000",
            "--max-memory=512", "--timeout=5", "--timeout-threshold=1", "."]
        status = _run(command, directory=source_root, environment=environment,
            stdout_path=report_path, stderr_path=stderr_path,
            deadline=time.monotonic() + timeout_seconds, stdout_limit=MAX_REPORT_BYTES,
            cancellation_check=cancellation_check)
        if status != 0 or report_path.stat().st_size > MAX_REPORT_BYTES:
            raise SemgrepRuntimeFailed("Scanner did not complete a bounded local run")
        if hashlib.sha256(rule_path.read_bytes()).hexdigest() != RULE_SHA256:
            raise SemgrepRuntimeFailed("Fixed local scanner rule changed")
        if cancellation_check is not None:
            cancellation_check()
        grant.require(owner_id, program_id)
        with report_path.open("rb") as report:
            report_bytes = report.read(MAX_REPORT_BYTES + 1)
        if len(report_bytes) > MAX_REPORT_BYTES:
            raise SemgrepRuntimeFailed("Scanner output limit exceeded")
        report_sha256 = hashlib.sha256(report_bytes).hexdigest()
        binding = ImportBinding(owner_id=owner_id, program_id=program_id,
            policy_reference=grant.policy_reference, policy_sha256=policy_sha256,
            asset_id=hashlib.sha256(str(grant.root).encode()).hexdigest(),
            asset_sha256=asset_sha256, source_root=source_root, source_manifest=manifest,
            tool="semgrep", tool_version=expected_version,
            method="offline_source_report_import", report_sha256=report_sha256,
            expires_at=grant.expires_at, approved=True)
        try:
            imported = import_report(report_path, binding=binding,
                now=datetime.now(timezone.utc))
        except ArtifactImportDenied as exc:
            raise SemgrepRuntimeFailed("Scanner report or captured source failed integrity checks") from exc
        # A clean result is meaningful only if Semgrep says it visited every
        # captured file. The importer validates result locations; this check
        # additionally rejects silently skipped sources.
        reported = json.loads(report_path.read_text(encoding="utf-8"))
        paths = reported.get("paths")
        scanned = paths.get("scanned") if isinstance(paths, dict) else None
        if (not isinstance(scanned, list) or any(type(name) is not str for name in scanned)
                or set(scanned) != set(manifest) or len(scanned) != len(manifest)):
            raise SemgrepRuntimeFailed("Scanner did not cover the captured source manifest")
        if cancellation_check is not None:
            cancellation_check()
        grant.require(owner_id, program_id)
        if native_report_sink is not None:
            native_report_sink(report_bytes)
        return dict(imported, scanner_execution_performed=True,
            fixed_local_rule_sha256=RULE_SHA256,
            source_manifest=manifest)
