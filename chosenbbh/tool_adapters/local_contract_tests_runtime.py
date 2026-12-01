"""Offline Forge compilation and Echidna property checks for one approved .sol.

This is a local executor, not a scope authorizer or vulnerability validator.
The caller must bind the exact source, current program policy, executable bytes,
and retention deadline. Only a generated private workspace and fixed commands
are accepted: no project root, tests, build script, RPC URL, wallet, or user
supplied command line is loaded. The macOS sandbox denies network and writes
outside that workspace. All raw compiler/fuzzer output is discarded with the
workspace; results contain only hashes and suspected-only status metadata.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
import tempfile
import time

from chosenbbh.policy import PolicyDenied
from . import smart_contract


MAX_SECONDS = 60
MAX_ENGINE_BYTES = 160 * 1024 * 1024
MAX_COMPILER_BYTES = 64 * 1024 * 1024
MAX_DEPENDENCY_BYTES = 1024 * 1024
MAX_STDOUT_BYTES = 256 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_ECHIDNA_TESTS = 100
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){2}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,79}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_IMPORT = re.compile(r"\bimport\b")
_HOST_ESCAPE = re.compile(r"\bffi\b|\bvm\s*\.", re.IGNORECASE)
_PROPERTY = re.compile(r"^(echidna_[A-Za-z0-9_]{1,79}): (passing|failed!)", re.MULTILINE)
_SANDBOX = Path("/usr/bin/sandbox-exec")


class LocalContractTestFailed(RuntimeError):
    """The local tool, sandbox, report, or resource bound failed closed."""


@dataclass(frozen=True)
class LocalContractTestGrant:
    """Caller-supplied policy and source commitment for one fixed local run."""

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
    contract_name: str
    expires_at: datetime
    retained_until: datetime
    max_source_bytes: int
    max_report_bytes: int
    max_findings: int
    approved: bool = False

    def require(self, owner_id: str, program_id: str, expected_version: str) -> None:
        if (self.tool not in {"forge", "echidna"}
                or type(self.contract_name) is not str
                or not _IDENTIFIER.fullmatch(self.contract_name)
                or type(expected_version) is not str
                or not _VERSION.fullmatch(expected_version)):
            raise PolicyDenied("Exact supported local contract test required")
        smart_contract.ContractImportGrant(
            owner_id=self.owner_id, program_id=self.program_id,
            asset_id=self.asset_id, policy_reference=self.policy_reference,
            policy_sha256=self.policy_sha256,
            policy_collected_at=self.policy_collected_at,
            policy_expires_at=self.policy_expires_at,
            source_path=self.source_path, source_sha256=self.source_sha256,
            report_path=self.source_path.with_suffix(".json"),
            report_sha256="0" * 64, tool=self.tool,
            tool_version=expected_version,
            method=smart_contract.METHODS[self.tool],
            expires_at=self.expires_at, retained_until=self.retained_until,
            max_source_bytes=self.max_source_bytes,
            max_report_bytes=self.max_report_bytes,
            max_findings=self.max_findings, approved=self.approved,
        ).require(owner_id, program_id)


def _pinned_executable(path: Path, digest: str, size_limit: int) -> tuple:
    if (not isinstance(path, Path) or not path.is_absolute()
            or any(part in {".", ".."} for part in path.parts)
            or type(digest) is not str or not _SHA.fullmatch(digest)):
        raise LocalContractTestFailed("Absolute pinned executable required")
    try:
        descriptor = smart_contract._open_without_links(path)
        try:
            before = os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or not before.st_mode & stat.S_IXUSR
                    or before.st_mode & stat.S_IWOTH
                    or before.st_uid != os.getuid()
                    or not 0 < before.st_size <= size_limit):
                raise LocalContractTestFailed("Executable type, owner, or size rejected")
            marker = smart_contract._metadata(before)
            sha = hashlib.sha256()
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    sha.update(chunk)
            if sha.hexdigest() != digest or smart_contract._metadata(os.fstat(descriptor)) != marker:
                raise LocalContractTestFailed("Executable differs from pinned bytes")
            return marker
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise LocalContractTestFailed("Pinned executable unavailable or linked") from exc


def _profile(workspace: Path) -> str:
    return ("(version 1)\n(allow default)\n(deny network*)\n"
            "(deny file-write*)\n"
            "(allow file-write* (literal \"/dev/null\"))\n"
            "(allow file-write* (subpath " + json.dumps(str(workspace)) + "))\n")


def _stop(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


def _run(command: list[str], workspace: Path, label: str, *, deadline: float,
         stdout_limit: int, env: dict[str, str], cancellation_check) -> tuple[int, bytes, bytes]:
    stdout_path, stderr_path = workspace / f"{label}.out", workspace / f"{label}.err"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(stdout_path, flags, 0o600), "wb") as stdout, \
            os.fdopen(os.open(stderr_path, flags, 0o600), "wb") as stderr:
        if cancellation_check is not None:
            cancellation_check()
        file_limit = max(stdout_limit, MAX_STDERR_BYTES, 2 * 1024 * 1024)

        def limits() -> None:
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))
            cpu_limit = max(1, int(deadline - time.monotonic()) + 1)
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))

        try:
            process = subprocess.Popen(command, cwd=workspace, env=env,
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                start_new_session=True, close_fds=True, preexec_fn=limits)
        except (OSError, ValueError) as exc:
            raise LocalContractTestFailed("Local contract tool could not start") from exc
        try:
            while True:
                if cancellation_check is not None:
                    cancellation_check()
                if (stdout_path.stat().st_size > stdout_limit
                        or stderr_path.stat().st_size > MAX_STDERR_BYTES):
                    raise LocalContractTestFailed("Contract tool output bound exceeded")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LocalContractTestFailed("Contract tool deadline exceeded")
                try:
                    status = process.wait(timeout=min(0.25, remaining))
                    if (stdout_path.stat().st_size > stdout_limit
                            or stderr_path.stat().st_size > MAX_STDERR_BYTES):
                        raise LocalContractTestFailed("Contract tool output bound exceeded")
                    return status, stdout_path.read_bytes(), stderr_path.read_bytes()
                except subprocess.TimeoutExpired:
                    continue
        finally:
            _stop(process)


def _tool_command(profile: str, binary: Path, *args: str) -> list[str]:
    return [str(_SANDBOX), "-p", profile, str(binary), *args]


def _version(binary: Path, expected: str, *, workspace: Path, profile: str,
             env: dict[str, str], label: str, deadline: float, cancellation_check) -> None:
    status, stdout, stderr = _run(_tool_command(profile, binary, "--version"),
        workspace, label, deadline=deadline, stdout_limit=512,
        env=env, cancellation_check=cancellation_check)
    actual = (stdout + stderr).decode("utf-8", "replace")
    if status != 0 or not re.search(r"(?<![0-9.])" + re.escape(expected) + r"(?![0-9.])", actual):
        raise LocalContractTestFailed("Contract tool version differs from pin")


def _parse_echidna(output: bytes, *, source_sha256: str,
                   output_sha256: str, max_findings: int) -> list[dict]:
    try:
        text = output.decode("utf-8")
    except UnicodeError as exc:
        raise LocalContractTestFailed("Echidna output is not UTF-8") from exc
    total = re.search(r"^Total calls: ([1-9][0-9]*)$", text, re.MULTILINE)
    properties = _PROPERTY.findall(text)
    visible = re.findall(r"^echidna_[A-Za-z0-9_]{1,79}: ", text, re.MULTILINE)
    if not total or not properties or len(properties) != len(visible):
        raise LocalContractTestFailed("Echidna property results are incomplete")
    if len({name for name, _ in properties}) != len(properties):
        raise LocalContractTestFailed("Echidna property results are duplicated")
    failures = [name for name, status in properties if status == "failed!"]
    if len(failures) > max_findings:
        raise LocalContractTestFailed("Echidna property result bound exceeded")
    return [{"observation_id": hashlib.sha256(
                f"echidna:{source_sha256}:{name}:{output_sha256}".encode()).hexdigest(),
             "rule_id": "echidna.property_failure",
             "source_sha256": source_sha256,
             "evidence_sha256": hashlib.sha256(
                 f"{output_sha256}:{name}".encode()).hexdigest(),
             "status": "suspected", "validation_performed": False,
             "report_eligible": False, "submission_authorized": False}
            for name in failures]


def _private_artifact(path: Path, size_limit: int) -> bytes:
    try:
        descriptor = smart_contract._open_without_links(path)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or not 0 < info.st_size <= size_limit):
                raise LocalContractTestFailed("Forge artifact type or size rejected")
            before = smart_contract._metadata(info)
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                content = stream.read(size_limit + 1)
            if (len(content) != info.st_size
                    or smart_contract._metadata(os.fstat(descriptor)) != before):
                raise LocalContractTestFailed("Forge artifact changed during reading")
            return content
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise LocalContractTestFailed("Forge artifact unavailable or linked") from exc


def run_local_contract_test(grant: LocalContractTestGrant, owner_id: str,
                            program_id: str, *, engine_binary: Path,
                            engine_sha256: str, compiler_binary: Path,
                            compiler_sha256: str, expected_version: str,
                            compiler_version: str, crytic_binary: Path | None = None,
                            crytic_sha256: str | None = None,
                            crytic_version: str = "0.4.2",
                            cancellation_check=None,
                            timeout_seconds: int = MAX_SECONDS,
                            native_report_sink=None) -> dict:
    """Run a fixed Forge build or bounded Echidna campaign without a network."""
    if not isinstance(grant, LocalContractTestGrant):
        raise PolicyDenied("Exact local contract test approval required")
    if native_report_sink is not None and not callable(native_report_sink):
        raise LocalContractTestFailed("Native report sink must be callable")
    grant.require(owner_id, program_id, expected_version)
    if (sys.platform != "darwin" or not _SANDBOX.is_file()
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS
            or type(compiler_version) is not str or not _VERSION.fullmatch(compiler_version)):
        raise LocalContractTestFailed("Supported offline sandbox and finite deadline required")
    if grant.tool == "echidna" and (crytic_binary is None or crytic_sha256 is None
            or type(crytic_version) is not str or not _VERSION.fullmatch(crytic_version)):
        raise LocalContractTestFailed("Pinned crytic-compile required for Echidna")
    source_bytes, source_meta = smart_contract._read_exact(
        grant.source_path, grant.source_sha256, grant.max_source_bytes)
    try:
        source_text = source_bytes.decode("utf-8")
    except UnicodeError as exc:
        raise PolicyDenied("UTF-8 standalone Solidity source required") from exc
    if ("\x00" in source_text or _IMPORT.search(source_text)
            or _HOST_ESCAPE.search(source_text)):
        raise PolicyDenied("Standalone contract without imports or host escapes required")
    engine_meta = _pinned_executable(engine_binary, engine_sha256, MAX_ENGINE_BYTES)
    compiler_meta = _pinned_executable(compiler_binary, compiler_sha256, MAX_COMPILER_BYTES)
    crytic_meta = (_pinned_executable(crytic_binary, crytic_sha256, MAX_DEPENDENCY_BYTES)
                   if grant.tool == "echidna" else None)
    if cancellation_check is not None:
        cancellation_check()
    with tempfile.TemporaryDirectory(prefix="chosenbbh-local-contract-") as raw:
        workspace = Path(raw).resolve()
        (workspace / "src").mkdir()
        source = workspace / "src/source.sol"
        source.write_bytes(source_bytes)
        source.chmod(0o400)
        bin_dir = workspace / "bin"
        bin_dir.mkdir()
        (bin_dir / "solc").symlink_to(compiler_binary)
        if crytic_meta is not None:
            (bin_dir / "crytic-compile").symlink_to(crytic_binary)
        profile = _profile(workspace)
        env = {"HOME": str(workspace), "TMPDIR": str(workspace),
            "XDG_CACHE_HOME": str(workspace), "XDG_CONFIG_HOME": str(workspace),
            "PATH": f"{bin_dir}:/usr/bin:/bin", "FOUNDRY_OFFLINE": "true",
            "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        deadline = time.monotonic() + timeout_seconds
        _version(engine_binary, expected_version, workspace=workspace,
            profile=profile, env=env, label="engine-version", deadline=deadline,
            cancellation_check=cancellation_check)
        _version(compiler_binary, compiler_version, workspace=workspace,
            profile=profile, env=env, label="compiler-version", deadline=deadline,
            cancellation_check=cancellation_check)
        if crytic_meta is not None:
            _version(crytic_binary, crytic_version, workspace=workspace,
                profile=profile, env=env, label="crytic-version", deadline=deadline,
                cancellation_check=cancellation_check)
        if grant.tool == "forge":
            command = _tool_command(profile, engine_binary, "build", "--root", str(workspace),
                "--contracts", str(source.parent), "--out", str(workspace / "out"),
                "--cache-path", str(workspace / "cache"), "--use", str(compiler_binary),
                "--offline")
        else:
            command = _tool_command(profile, engine_binary, str(source), "--contract",
                grant.contract_name, "--test-limit", str(MAX_ECHIDNA_TESTS),
                "--seq-len", "2", "--workers", "1", "--disable-slither",
                "--format", "text", "--timeout", str(min(timeout_seconds, 15)),
                "--seed", "1", "--corpus-dir", str(workspace / "corpus"))
        status, stdout, _ = _run(command, workspace, "result", deadline=deadline,
            stdout_limit=min(grant.max_report_bytes, MAX_STDOUT_BYTES),
            env=env, cancellation_check=cancellation_check)
        output_sha256 = hashlib.sha256(stdout).hexdigest()
        if grant.tool == "forge":
            artifact = workspace / "out/source.sol" / f"{grant.contract_name}.json"
            try:
                encoded = _private_artifact(artifact, grant.max_report_bytes)
                compiled = json.loads(encoded)
            except (OSError, ValueError) as exc:
                raise LocalContractTestFailed("Forge contract artifact unavailable") from exc
            if (status != 0 or type(compiled) is not dict
                    or not isinstance(compiled.get("abi"), list)
                    or not compiled.get("bytecode", {}).get("object")):
                raise LocalContractTestFailed("Forge offline compilation failed")
            observations = []
            artifact_sha256 = hashlib.sha256(encoded).hexdigest()
            native_report_bytes = encoded
        else:
            if status not in {0, 1}:
                raise LocalContractTestFailed("Echidna campaign failed to complete")
            observations = _parse_echidna(stdout,
                source_sha256=grant.source_sha256,
                output_sha256=output_sha256,
                max_findings=grant.max_findings)
            observations = [dict(item, tool=grant.tool, owner_id=grant.owner_id,
                program_id=grant.program_id,
                policy_reference=grant.policy_reference,
                policy_sha256=grant.policy_sha256) for item in observations]
            if (status == 1) != bool(observations):
                raise LocalContractTestFailed("Echidna exit and property status differ")
            artifact_sha256 = None
            native_report_bytes = stdout
        if (hashlib.sha256(source.read_bytes()).hexdigest() != grant.source_sha256
                or _pinned_executable(engine_binary, engine_sha256, MAX_ENGINE_BYTES) != engine_meta
                or _pinned_executable(compiler_binary, compiler_sha256, MAX_COMPILER_BYTES) != compiler_meta
                or crytic_meta is not None and _pinned_executable(
                    crytic_binary, crytic_sha256, MAX_DEPENDENCY_BYTES) != crytic_meta):
            raise LocalContractTestFailed("Captured contract or executable changed")
        if cancellation_check is not None:
            cancellation_check()
        grant.require(owner_id, program_id, expected_version)
        smart_contract._assert_same(grant.source_path, source_meta)
        if native_report_sink is not None:
            native_report_sink(native_report_bytes)
        result = {"tool": grant.tool, "tool_version": expected_version,
            "owner_id": grant.owner_id, "program_id": grant.program_id,
            "asset_id": grant.asset_id, "policy_reference": grant.policy_reference,
            "policy_sha256": grant.policy_sha256,
            "source_sha256": grant.source_sha256,
            "scanner_execution_performed": True, "native_execution": True,
            "execution_mode": "bounded_offline_" + grant.tool,
            "network_access_allowed": False, "chain_execution": False,
            "validation_performed": False, "report_eligible": False,
            "submission_authorized": False, "suspected_count": len(observations),
            "observations": observations,
            "engine_sha256": engine_sha256,
            "compiler_sha256": compiler_sha256,
            "output_sha256": output_sha256,
            "report_sha256": artifact_sha256 or output_sha256,
            "sandbox_profile_sha256": hashlib.sha256(profile.encode()).hexdigest()}
        if artifact_sha256 is not None:
            result["artifact_sha256"] = artifact_sha256
        if crytic_sha256 is not None and grant.tool == "echidna":
            result["crytic_sha256"] = crytic_sha256
        return result
