"""Bounded local-file runs for Checkov, Gitleaks and Trivy.

This module is an execution component, not a job queue or an authorization
source. A trusted caller must derive ``LocalStaticRunGrant`` from current
owner/program policy and supply vetted, already installed executables. Each
run scans only a private copy of one owned local file. Results remain suspected
metadata; the component performs no platform request or submission.
"""

from __future__ import annotations

from dataclasses import dataclass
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

from . import config_cloud
from .code_binary import ArtifactImportDenied, ImportBinding, import_report, manifest_sha256


MAX_SECONDS = 60
MAX_SOURCE_BYTES = 2_000_000
MAX_REPORT_BYTES = 2_000_000
MAX_STDERR_BYTES = 64 * 1024
MAX_FINDINGS = 200
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_NAME = re.compile(r"[A-Za-z0-9._-]{1,120}\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,79}\Z")
_MAC_SANDBOX = Path("/usr/bin/sandbox-exec")

# Built-in Gitleaks rules remain enabled. The additional synthetic rule makes
# owned fixture acceptance deterministic and is not a claim of bug coverage.
_GITLEAKS_CONFIG = b"""title = "ChosenBBH owned local-file rules"
[extend]
useDefault = true
[[rules]]
id = "chosenbbh-fixture-token"
description = "Synthetic token in an owned local fixture"
regex = "fixture-only-[A-Z0-9]{6}"
secretGroup = 0
"""
GITLEAKS_CONFIG_SHA256 = hashlib.sha256(_GITLEAKS_CONFIG).hexdigest()


class LocalStaticRuntimeFailed(RuntimeError):
    """The local scanner did not complete one exact bounded run.

    ``failure_category`` is a stable, non-sensitive diagnostic for callers
    which need to distinguish stale advisory data from a scanner defect. It
    never contains stderr, source text, or a local path.
    """

    def __init__(self, message: str, *, failure_category: str = "scanner_runtime_failure"):
        super().__init__(message)
        self.failure_category = failure_category


@dataclass(frozen=True)
class LocalStaticRunGrant:
    """Caller-supplied local-file authority commitment, never self-approval."""

    owner_id: str
    program_id: str
    asset_id: str
    policy_reference: str
    policy_sha256: str
    policy_collected_at: datetime
    policy_expires_at: datetime
    source_path: Path
    source_sha256: str
    tool: str
    expected_version: str
    expires_at: datetime
    retained_until: datetime
    approved: bool = False
    framework: str = ""
    max_source_bytes: int = MAX_SOURCE_BYTES
    max_report_bytes: int = MAX_REPORT_BYTES
    max_findings: int = MAX_FINDINGS
    expected_db_metadata_sha256: str | None = None
    expected_db_sha256: str | None = None

    def require(self, owner_id: str, program_id: str) -> None:
        now = datetime.now(timezone.utc)
        if (self.approved is not True or (self.owner_id, self.program_id) != (owner_id, program_id)
                or self.tool not in {"checkov", "gitleaks", "trivy"}
                or not isinstance(self.source_path, Path) or not self.source_path.is_absolute()
                or not _NAME.fullmatch(self.source_path.name) or self.source_path.name in {".", ".."}
                or not isinstance(self.policy_sha256, str) or not _SHA.fullmatch(self.policy_sha256)
                or not isinstance(self.source_sha256, str) or not _SHA.fullmatch(self.source_sha256)
                or not isinstance(self.expected_version, str) or not _VERSION.fullmatch(self.expected_version)):
            raise PolicyDenied("Current exact owned local-file permission required")
        for value, limit in ((self.owner_id, 200), (self.program_id, 200),
                             (self.asset_id, 200), (self.policy_reference, 2000)):
            if type(value) is not str or not 1 <= len(value.strip()) <= limit or "\x00" in value:
                raise PolicyDenied("Bounded owner, asset and policy provenance required")
        for date in (self.policy_collected_at, self.policy_expires_at,
                     self.expires_at, self.retained_until):
            if not isinstance(date, datetime) or date.tzinfo is None or date.utcoffset() is None:
                raise PolicyDenied("Timezone-aware policy and retention limits required")
        if not (self.policy_collected_at <= now < self.retained_until
                <= self.expires_at <= self.policy_expires_at):
            raise PolicyDenied("Current bounded policy and retention required")
        if (type(self.max_source_bytes) is not int or not 0 < self.max_source_bytes <= MAX_SOURCE_BYTES
                or type(self.max_report_bytes) is not int or not 0 < self.max_report_bytes <= MAX_REPORT_BYTES
                or type(self.max_findings) is not int or not 0 < self.max_findings <= MAX_FINDINGS):
            raise PolicyDenied("Finite local scanner resources required")
        if ((self.tool == "checkov" and
             (self.framework != "dockerfile" or self.source_path.name != "Dockerfile"))
                or (self.tool == "trivy" and
                    (self.framework != "" or self.source_path.name != "requirements.txt"))
                or (self.tool == "gitleaks" and self.framework != "")):
            raise PolicyDenied("Exact supported local source profile required")
        db_hashes = (self.expected_db_metadata_sha256, self.expected_db_sha256)
        if self.tool == "trivy":
            if any(type(value) is not str or not _SHA.fullmatch(value) for value in db_hashes):
                raise PolicyDenied("Exact approved local Trivy DB hashes required")
        elif db_hashes != (None, None):
            raise PolicyDenied("Local Trivy DB hashes apply only to Trivy")


def _executable(path: Path) -> Path:
    if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
        raise LocalStaticRuntimeFailed("Absolute installed scanner executable required")
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise LocalStaticRuntimeFailed("Scanner executable unavailable") from exc
    if not stat.S_ISREG(info.st_mode) or not os.access(path, os.X_OK):
        raise LocalStaticRuntimeFailed("Scanner executable unavailable")
    return path


def _environment(private_home: Path) -> dict[str, str]:
    # No inherited platform tokens, proxy settings, cloud credentials or
    # scanner-specific flags. All tools receive only local file paths.
    return {"HOME": str(private_home), "TMPDIR": str(private_home),
            "XDG_CONFIG_HOME": str(private_home), "XDG_CACHE_HOME": str(private_home),
            "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
            "CHECKOV_ENABLE_ANALYTICS": "False", "BC_API_KEY": "",
            "TRIVY_DISABLE_VEX_NOTICE": "true"}


def _private_file(path: Path):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    return os.fdopen(descriptor, "wb")


def _isolated_command(command: list[str], workspace: Path) -> list[str]:
    if sys.platform != "darwin":
        # Linux isolation belongs to the container runtime and must be
        # verified before enabling its worker in production.
        return command
    if not _MAC_SANDBOX.is_file():
        raise LocalStaticRuntimeFailed("macOS scanner sandbox is unavailable")
    profile = ("(version 1)\n(allow default)\n(deny network*)\n"
               "(deny file-write*)\n"
               "(allow file-write* (literal \"/dev/null\"))\n"
               "(allow file-write* (subpath " + json.dumps(str(workspace.resolve())) + "))\n")
    return [str(_MAC_SANDBOX), "-p", profile, *command]


def _end_process_group(process: subprocess.Popen) -> None:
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


def _execute(command: list[str], *, directory: Path, environment: dict[str, str],
             output_path: Path, error_path: Path, seconds: int, output_limit: int,
             cancellation_check=None) -> int:
    with _private_file(output_path) as output, _private_file(error_path) as errors:
        try:
            process = subprocess.Popen(_isolated_command(command, directory),
                cwd=directory, env=environment,
                stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                start_new_session=True, close_fds=True)
        except (OSError, ValueError) as exc:
            raise LocalStaticRuntimeFailed("Scanner could not start") from exc
        deadline = time.monotonic() + seconds
        try:
            while True:
                if cancellation_check is not None:
                    cancellation_check()
                if (output_path.stat().st_size > output_limit
                        or error_path.stat().st_size > MAX_STDERR_BYTES):
                    raise LocalStaticRuntimeFailed("Scanner output limit exceeded")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LocalStaticRuntimeFailed("Scanner deadline exceeded")
                try:
                    status = process.wait(timeout=min(0.25, remaining))
                except subprocess.TimeoutExpired:
                    continue
                if (output_path.stat().st_size > output_limit
                        or error_path.stat().st_size > MAX_STDERR_BYTES):
                    raise LocalStaticRuntimeFailed("Scanner output limit exceeded")
                return status
        finally:
            _end_process_group(process)


def _version(binary: Path, tool: str, expected: str, *, directory: Path,
             environment: dict[str, str], cancellation_check) -> None:
    command = [str(binary), "version" if tool == "gitleaks" else "--version"]
    output = directory / "version.out"
    errors = directory / "version.err"
    status = _execute(command, directory=directory, environment=environment,
        output_path=output, error_path=errors,
        seconds=20 if tool == "checkov" else 5, output_limit=256,
        cancellation_check=cancellation_check)
    try:
        actual = output.read_text(encoding="utf-8").strip()
    except UnicodeError as exc:
        raise LocalStaticRuntimeFailed("Scanner version is invalid") from exc
    if tool == "trivy":
        actual = actual.removeprefix("Version: ")
    if status != 0 or actual != expected:
        raise LocalStaticRuntimeFailed("Scanner version differs from pinned version")


def _report_digest(report_path: Path, limit: int) -> str:
    with report_path.open("rb") as report:
        data = report.read(limit + 1)
    if not data or len(data) > limit:
        raise LocalStaticRuntimeFailed("Scanner report unavailable or oversized")
    return hashlib.sha256(data).hexdigest()


def _db_cache(path: Path) -> Path:
    if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
        raise LocalStaticRuntimeFailed("An explicit unaliased local Trivy DB is required")
    try:
        if path.resolve(strict=True) != path:
            raise LocalStaticRuntimeFailed("An explicit unaliased local Trivy DB is required")
    except OSError as exc:
        raise LocalStaticRuntimeFailed("Local Trivy DB is unavailable") from exc
    for relative, limit in (("db/metadata.json", 65536), ("db/trivy.db", 3_000_000_000)):
        candidate = path / relative
        try:
            info = os.stat(candidate, follow_symlinks=False)
        except OSError as exc:
            raise LocalStaticRuntimeFailed("Local Trivy DB is incomplete") from exc
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= limit or candidate.is_symlink()):
            raise LocalStaticRuntimeFailed("Local Trivy DB is incomplete")
    try:
        metadata = json.loads((path / "db/metadata.json").read_text(encoding="utf-8"))
        next_update = metadata["NextUpdate"]
        match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z", next_update)
        due = datetime.fromisoformat(match.group(1) + "+00:00") if match else None
    except (OSError, UnicodeError, ValueError, KeyError, TypeError):
        raise LocalStaticRuntimeFailed("Local Trivy DB freshness is unavailable") from None
    if metadata.get("Version") != 2 or due is None or due <= datetime.now(timezone.utc):
        raise LocalStaticRuntimeFailed(
            "Local Trivy DB is expired or incompatible",
            failure_category="advisory_database_expired")
    return path


def _db_state(path: Path) -> tuple[tuple, tuple]:
    return tuple(tuple(getattr(os.stat(path / relative, follow_symlinks=False), key)
                       for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"))
                 for relative in ("db/metadata.json", "db/trivy.db"))


def _db_hashes(path: Path, expected: tuple[str, str], cancellation_check=None) -> tuple[str, str]:
    """Bind bounded DB bytes to the grant, rejecting path swaps during capture."""
    actual = []
    for relative, limit, pinned in (("db/metadata.json", 65536, expected[0]),
                                    ("db/trivy.db", 3_000_000_000, expected[1])):
        candidate = path / relative
        try:
            before = os.stat(candidate, follow_symlinks=False)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or not 0 < before.st_size <= limit):
                raise LocalStaticRuntimeFailed("Local Trivy DB file is not bounded and regular")
            marker = tuple(getattr(before, key) for key in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
            descriptor = os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(descriptor, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if tuple(getattr(opened, key) for key in
                         ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")) != marker:
                    raise LocalStaticRuntimeFailed("Local Trivy DB changed during capture")
                digest = hashlib.sha256()
                size = 0
                while chunk := stream.read(8 * 1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        raise LocalStaticRuntimeFailed("Local Trivy DB exceeded its byte bound")
                    digest.update(chunk)
                    if cancellation_check is not None:
                        cancellation_check()
                after = os.fstat(stream.fileno())
            current = os.stat(candidate, follow_symlinks=False)
            for info in (after, current):
                if tuple(getattr(info, key) for key in
                         ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")) != marker:
                    raise LocalStaticRuntimeFailed("Local Trivy DB changed during capture")
            value = digest.hexdigest()
            if size != before.st_size or value != pinned:
                raise LocalStaticRuntimeFailed("Local Trivy DB differs from approved bytes")
            actual.append(value)
        except OSError as exc:
            raise LocalStaticRuntimeFailed("Local Trivy DB is unavailable") from exc
    return actual[0], actual[1]


def run_local_static(grant: LocalStaticRunGrant, owner_id: str, program_id: str, *,
                     binary: Path, trivy_db_cache: Path | None = None,
                     cancellation_check=None, timeout_seconds: int = MAX_SECONDS,
                     native_report_sink=None) -> dict:
    """Execute one fixed, offline local-file profile and import its report."""
    if not isinstance(grant, LocalStaticRunGrant):
        raise PolicyDenied("Exact local static run grant required")
    if native_report_sink is not None and not callable(native_report_sink):
        raise LocalStaticRuntimeFailed("Native report sink must be callable")
    grant.require(owner_id, program_id)
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS:
        raise LocalStaticRuntimeFailed("Finite scanner deadline required")
    executable = _executable(binary)
    if grant.tool == "trivy":
        cache = _db_cache(trivy_db_cache)
        db_before = _db_state(cache)
        db_hashes = _db_hashes(cache,
            (grant.expected_db_metadata_sha256, grant.expected_db_sha256),
            cancellation_check)
    elif trivy_db_cache is not None:
        raise LocalStaticRuntimeFailed("Local DB applies only to Trivy")
    source_bytes, original_meta = config_cloud._read_exact(
        grant.source_path, grant.source_sha256, grant.max_source_bytes)
    if cancellation_check is not None:
        cancellation_check()
    with tempfile.TemporaryDirectory(prefix="chosenbbh-local-static-") as temporary:
        workspace = Path(temporary).resolve()
        source_root = workspace / "source"
        source_root.mkdir(mode=0o700)
        staged_source = source_root / grant.source_path.name
        with _private_file(staged_source) as source:
            source.write(source_bytes)
        environment = _environment(workspace)
        _version(executable, grant.tool, grant.expected_version,
            directory=workspace, environment=environment,
            cancellation_check=cancellation_check)
        report = workspace / "report.json"
        error = workspace / "scan.err"
        if grant.tool == "checkov":
            command = [str(executable), "--file", str(staged_source), "--framework",
                "dockerfile", "--skip-download", "--output", "json", "--quiet"]
        elif grant.tool == "gitleaks":
            config = workspace / "fixed-gitleaks.toml"
            with _private_file(config) as rules:
                rules.write(_GITLEAKS_CONFIG)
            command = [str(executable), "dir", "--config", str(config),
                "--no-banner", "--redact=100", "--report-format", "json",
                "--report-path", "-", str(source_root)]
        else:
            command = [str(executable), "fs", "--cache-dir", str(cache),
                "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
                "--offline-scan", "--scanners", "vuln", "--format", "json",
                "--quiet", "--timeout", str(timeout_seconds) + "s", str(source_root)]
        status = _execute(command, directory=workspace, environment=environment,
            output_path=report, error_path=error, seconds=timeout_seconds,
            output_limit=grant.max_report_bytes, cancellation_check=cancellation_check)
        if status not in ((0, 1) if grant.tool != "trivy" else (0,)):
            raise LocalStaticRuntimeFailed("Scanner failed or did not finish its local run")
        if grant.tool == "gitleaks" and hashlib.sha256(config.read_bytes()).hexdigest() != GITLEAKS_CONFIG_SHA256:
            raise LocalStaticRuntimeFailed("Fixed local Gitleaks rules changed")
        if grant.tool == "trivy" and _db_state(cache) != db_before:
            raise LocalStaticRuntimeFailed("Local Trivy DB changed during scan")
        if cancellation_check is not None:
            cancellation_check()
        grant.require(owner_id, program_id)
        config_cloud._assert_same(grant.source_path, original_meta)
        digest = _report_digest(report, grant.max_report_bytes)
        report_bytes = report.read_bytes()
        if (not report_bytes or len(report_bytes) > grant.max_report_bytes
                or hashlib.sha256(report_bytes).hexdigest() != digest):
            raise LocalStaticRuntimeFailed("Scanner report changed before evidence handoff")
        if grant.tool in {"checkov", "gitleaks"}:
            import_grant = config_cloud.ConfigCloudImportGrant(
                owner_id=grant.owner_id, program_id=grant.program_id, asset_id=grant.asset_id,
                policy_reference=grant.policy_reference, policy_sha256=grant.policy_sha256,
                policy_collected_at=grant.policy_collected_at,
                policy_expires_at=grant.policy_expires_at, source_path=staged_source,
                source_sha256=grant.source_sha256, report_path=report,
                report_sha256=digest, tool=grant.tool, tool_version=grant.expected_version,
                method=config_cloud.METHODS[grant.tool], framework=grant.framework,
                expires_at=grant.expires_at, retained_until=grant.retained_until,
                max_source_bytes=grant.max_source_bytes,
                max_report_bytes=grant.max_report_bytes,
                max_findings=grant.max_findings, approved=True)
            imported = config_cloud.import_local_report(import_grant, owner_id, program_id)
            count = imported["suspected_count"]
            if (status == 0 and count != 0) or (status == 1 and count == 0):
                raise LocalStaticRuntimeFailed("Scanner exit status and report disagree")
            observations = [dict(item, execution_mode="bounded_local_tool_execution",
                native_execution=True) for item in imported["observations"]]
            result = dict(imported, observations=observations,
                execution_mode="bounded_local_tool_execution", native_execution=True)
        else:
            manifest = {staged_source.name: grant.source_sha256}
            import_binding = ImportBinding(owner_id=grant.owner_id,
                program_id=grant.program_id, policy_reference=grant.policy_reference,
                policy_sha256=grant.policy_sha256, asset_id=grant.asset_id,
                asset_sha256=manifest_sha256(manifest), source_root=source_root,
                source_manifest=manifest, tool="trivy",
                tool_version=grant.expected_version,
                method="offline_dependency_report_import", report_sha256=digest,
                expires_at=grant.expires_at, approved=True,
                allowed_report_targets={"requirements.txt": "requirements.txt"})
            try:
                imported = import_report(report, binding=import_binding,
                    now=datetime.now(timezone.utc))
            except ArtifactImportDenied as exc:
                raise LocalStaticRuntimeFailed("Trivy report or source failed integrity checks") from exc
            if len(imported["findings"]) > grant.max_findings:
                raise LocalStaticRuntimeFailed("Trivy finding limit exceeded")
            report_content = json.loads(report.read_text(encoding="utf-8"))
            scan_results = report_content.get("Results")
            if (not isinstance(scan_results, list) or len(scan_results) != 1
                    or scan_results[0].get("Target") != "requirements.txt"
                    or scan_results[0].get("Class") != "lang-pkgs"):
                raise LocalStaticRuntimeFailed("Trivy did not cover the local dependency file")
            result = dict(imported, scanner_execution_performed=True,
                local_db_supplied=True, db_metadata_sha256=db_hashes[0],
                db_sha256=db_hashes[1])
        if cancellation_check is not None:
            cancellation_check()
        grant.require(owner_id, program_id)
        config_cloud._assert_same(grant.source_path, original_meta)
        if grant.tool == "trivy":
            if _db_state(cache) != db_before or _db_hashes(cache, db_hashes,
                    cancellation_check) != db_hashes:
                raise LocalStaticRuntimeFailed("Local Trivy DB changed during scan")
        if native_report_sink is not None:
            native_report_sink(report_bytes)
        return result
