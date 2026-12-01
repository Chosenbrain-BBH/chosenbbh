"""Bounded, offline Slither execution for one captured Solidity source file.

This internal runner is deliberately narrower than the contract report importer.
It accepts one approved, digest-bound standalone ``.sol`` file, copies it and
pinned local executables into a private workspace, denies network access and
outside writes with the macOS sandbox, then imports Slither's JSON from a
private stdout file. It cannot execute Forge/Echidna, fetch chain state, select
remote rules, prove a vulnerability, or submit a report. The trusted caller
must first establish the current policy and scope; this value object cannot
independently attest to those facts.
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

from . import smart_contract


MAX_SECONDS = 60
MAX_STDIO_BYTES = 64 * 1024
MAX_EXECUTABLE_BYTES = 64 * 1024 * 1024
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.]+)?\Z")
_IMPORT = re.compile(r"\bimport\b")
_SANDBOX = Path("/usr/bin/sandbox-exec")


class ContractRuntimeFailed(RuntimeError):
    """A tool was missing, incomplete, changed, or exceeded its bounds."""


@dataclass(frozen=True)
class ContractRunGrant:
    """Caller-supplied, expiring approval and byte commitments for one run."""

    owner_id: str
    program_id: str
    asset_id: str
    policy_reference: str
    policy_sha256: str
    policy_collected_at: datetime
    policy_expires_at: datetime
    source_path: Path
    source_sha256: str
    expires_at: datetime
    retained_until: datetime
    max_source_bytes: int
    max_report_bytes: int
    max_findings: int
    approved: bool = False

    def require(self, owner_id: str, program_id: str) -> None:
        # The existing import boundary owns all policy/expiry/path/resource
        # validation. A placeholder report commitment is used *only* for
        # validation; the real digest and private path are supplied after the
        # scanner finishes and are checked by import_local_report.
        smart_contract.ContractImportGrant(
            owner_id=self.owner_id, program_id=self.program_id,
            asset_id=self.asset_id, policy_reference=self.policy_reference,
            policy_sha256=self.policy_sha256,
            policy_collected_at=self.policy_collected_at,
            policy_expires_at=self.policy_expires_at,
            source_path=self.source_path, source_sha256=self.source_sha256,
            report_path=self.source_path.with_suffix(".json"),
            report_sha256="0" * 64, tool="slither", tool_version="0.0.0",
            method=smart_contract.METHODS["slither"],
            expires_at=self.expires_at, retained_until=self.retained_until,
            max_source_bytes=self.max_source_bytes,
            max_report_bytes=self.max_report_bytes,
            max_findings=self.max_findings, approved=self.approved,
        ).require(owner_id, program_id)


def _installed_bytes(path: Path, expected_sha256: str) -> bytes:
    if (not isinstance(path, Path) or not path.is_absolute()
            or any(part in {".", ".."} for part in path.parts)):
        raise ContractRuntimeFailed("Absolute installed executable path required")
    try:
        content, metadata = smart_contract._read_exact(
            path, expected_sha256, MAX_EXECUTABLE_BYTES)
        descriptor = smart_contract._open_without_links(path)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111
                    or info.st_mode & 0o002 or info.st_uid != os.getuid()
                    or smart_contract._metadata(info) != metadata):
                raise ContractRuntimeFailed("Installed executable is unavailable or mutable")
        finally:
            os.close(descriptor)
    except PolicyDenied as exc:
        raise ContractRuntimeFailed("Installed executable bytes differ from the pin") from exc
    except OSError as exc:
        raise ContractRuntimeFailed("Installed executable is unavailable") from exc
    return content


def _write_private(path: Path, content: bytes, *, executable: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if executable:
            os.fchmod(descriptor, 0o500)
    finally:
        os.close(descriptor)


def _private_sink(path: Path):
    descriptor = os.open(path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    return os.fdopen(descriptor, "wb")


def _environment(workspace: Path) -> dict[str, str]:
    return {
        "HOME": str(workspace), "TMPDIR": str(workspace),
        "XDG_CACHE_HOME": str(workspace), "XDG_CONFIG_HOME": str(workspace),
        "PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
    }


def _sandbox_profile(workspace: Path) -> str:
    # TemporaryDirectory.resolve() is essential on macOS: /var aliases
    # /private/var, while sandbox profiles match the canonical path.
    return ("(version 1)\n(allow default)\n(deny network*)\n"
            "(deny file-write*)\n"
            "(allow file-write* (subpath " + json.dumps(str(workspace)) + "))\n")


def _stop(process: subprocess.Popen) -> None:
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


def _invoke(command: list[str], workspace: Path, stdout_path: Path,
            stderr_path: Path, deadline: float, stdout_limit: int,
            cancellation_check) -> int:
    with _private_sink(stdout_path) as stdout, _private_sink(stderr_path) as stderr:
        try:
            process = subprocess.Popen(command, cwd=workspace,
                env=_environment(workspace), stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, start_new_session=True,
                close_fds=True)
        except (OSError, ValueError) as exc:
            raise ContractRuntimeFailed("Contract scanner could not start") from exc
        try:
            while True:
                if cancellation_check is not None:
                    cancellation_check()
                if (stdout_path.stat().st_size > stdout_limit
                        or stderr_path.stat().st_size > MAX_STDIO_BYTES):
                    raise ContractRuntimeFailed("Contract scanner output limit exceeded")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ContractRuntimeFailed("Contract scanner deadline exceeded")
                try:
                    status = process.wait(timeout=min(0.25, remaining))
                    if (stdout_path.stat().st_size > stdout_limit
                            or stderr_path.stat().st_size > MAX_STDIO_BYTES):
                        raise ContractRuntimeFailed("Contract scanner output limit exceeded")
                    return status
                except subprocess.TimeoutExpired:
                    continue
        finally:
            _stop(process)


def run_slither(grant: ContractRunGrant, owner_id: str, program_id: str, *,
                slither_binary: Path, slither_sha256: str,
                compiler_binary: Path, compiler_sha256: str,
                expected_version: str, cancellation_check=None,
                timeout_seconds: int = MAX_SECONDS,
                native_report_sink=None) -> dict:
    """Run pinned Slither and solc on one owned, standalone local fixture.

    ``cancellation_check`` should enforce the calling job's lease/stop state.
    Findings remain suspected; no external target, RPC, or platform action is
    performed. Unsupported OSes fail closed until an equivalent sandbox exists.
    """
    if not isinstance(grant, ContractRunGrant):
        raise PolicyDenied("Exact local contract approval required")
    if native_report_sink is not None and not callable(native_report_sink):
        raise ContractRuntimeFailed("Native report sink must be callable")
    grant.require(owner_id, program_id)
    if (sys.platform != "darwin" or not _SANDBOX.is_file()
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS
            or type(expected_version) is not str or not _VERSION.fullmatch(expected_version)):
        raise ContractRuntimeFailed("Supported offline sandbox, version and deadline required")
    source_bytes, source_meta = smart_contract._read_exact(
        grant.source_path, grant.source_sha256, grant.max_source_bytes)
    try:
        source_text = source_bytes.decode("utf-8")
    except UnicodeError as exc:
        raise PolicyDenied("UTF-8 standalone Solidity source required") from exc
    if "\x00" in source_text or _IMPORT.search(source_text):
        raise PolicyDenied("Standalone Solidity source without imports required")
    slither_bytes = _installed_bytes(slither_binary, slither_sha256)
    compiler_bytes = _installed_bytes(compiler_binary, compiler_sha256)
    if cancellation_check is not None:
        cancellation_check()
    with tempfile.TemporaryDirectory(prefix="chosenbbh-contract-") as temporary:
        workspace = Path(temporary).resolve()
        source_path = workspace / "source.sol"
        # The installed Slither launcher resolves its Python interpreter
        # relative to its own location, so it cannot be relocated. Its bytes
        # are pinned before and after the run; all writes are still confined
        # to the private workspace by the sandbox profile.
        scanner = slither_binary
        compiler = workspace / "solc"
        _write_private(source_path, source_bytes)
        _write_private(compiler, compiler_bytes, executable=True)
        profile = _sandbox_profile(workspace)
        prefix = [str(_SANDBOX), "-p", profile, str(scanner)]
        version_path, version_error = workspace / "version.txt", workspace / "version.err"
        version_status = _invoke(prefix + ["--version"], workspace,
            version_path, version_error, time.monotonic() + min(timeout_seconds, 5),
            128, cancellation_check)
        try:
            actual_version = version_path.read_text(encoding="utf-8").strip()
        except UnicodeError as exc:
            raise ContractRuntimeFailed("Invalid contract scanner version") from exc
        if version_status != 0 or actual_version != expected_version:
            raise ContractRuntimeFailed("Contract scanner version differs from pin")
        report_path, stderr_path = workspace / "report.json", workspace / "scan.err"
        command = prefix + [str(source_path), "--solc", str(compiler),
            "--json", "-", "--json-types", "detectors",
            "--fail-none", "--disable-color"]
        status = _invoke(command, workspace, report_path, stderr_path,
            time.monotonic() + timeout_seconds, grant.max_report_bytes,
            cancellation_check)
        if status != 0 or not report_path.stat().st_size:
            raise ContractRuntimeFailed("Contract scanner did not complete")
        if (hashlib.sha256(source_path.read_bytes()).hexdigest() != grant.source_sha256
                or _installed_bytes(scanner, slither_sha256) != slither_bytes
                or hashlib.sha256(compiler.read_bytes()).hexdigest() != compiler_sha256):
            raise ContractRuntimeFailed("Captured contract or scanner changed")
        if cancellation_check is not None:
            cancellation_check()
        grant.require(owner_id, program_id)
        smart_contract._assert_same(grant.source_path, source_meta)
        native_report_bytes = report_path.read_bytes()
        report_sha256 = hashlib.sha256(native_report_bytes).hexdigest()
        imported = smart_contract.import_local_report(smart_contract.ContractImportGrant(
            owner_id=grant.owner_id, program_id=grant.program_id,
            asset_id=grant.asset_id, policy_reference=grant.policy_reference,
            policy_sha256=grant.policy_sha256,
            policy_collected_at=grant.policy_collected_at,
            policy_expires_at=grant.policy_expires_at,
            source_path=source_path, source_sha256=grant.source_sha256,
            report_path=report_path, report_sha256=report_sha256,
            tool="slither", tool_version=expected_version,
            method=smart_contract.METHODS["slither"],
            expires_at=grant.expires_at, retained_until=grant.retained_until,
            max_source_bytes=grant.max_source_bytes,
            max_report_bytes=grant.max_report_bytes,
            max_findings=grant.max_findings, approved=grant.approved,
        ), owner_id, program_id)
        if cancellation_check is not None:
            cancellation_check()
        grant.require(owner_id, program_id)
        smart_contract._assert_same(grant.source_path, source_meta)
        result = dict(imported,
            scanner_execution_performed=True, native_execution=True,
            execution_mode="bounded_offline_slither",
            network_access_allowed=False, chain_execution=False,
            scanner_sha256=slither_sha256, compiler_sha256=compiler_sha256,
            sandbox_profile_sha256=hashlib.sha256(profile.encode()).hexdigest())
        result["observations"] = [dict(row, native_execution=True,
            execution_mode="bounded_offline_slither", network_access_allowed=False)
            for row in imported["observations"]]
        if native_report_sink is not None:
            native_report_sink(native_report_bytes)
        return result


def unavailable_runtime(tool: str) -> dict:
    """Explicit, non-ready status for unimplemented contract executors."""
    if tool not in {"forge", "echidna"}:
        raise ValueError("Unsupported contract tool")
    return {"tool": tool, "native_execution_supported": False,
            "verified_local_execution": False,
            "reason": "No bounded offline executor or native fixture verification"}
