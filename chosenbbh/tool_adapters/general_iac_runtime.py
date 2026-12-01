"""Bounded, offline Checkov analysis of exact owned local IaC files.

The caller supplies current owner/policy authority and a hash-pinned source
inventory. This component copies only selected files into a private workspace,
passes each one to a fixed Checkov profile, and returns suspected metadata.
It never validates a vulnerability, tests a live target, or submits a report.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
import time
from types import MappingProxyType
from typing import Mapping

from chosenbbh.policy import PolicyDenied

from . import config_cloud
from .code_binary import ArtifactImportDenied, _read_local, manifest_sha256
from .local_static_runtime import (
    LocalStaticRuntimeFailed, _environment, _execute, _executable,
    _private_file, _report_digest, _version,
)


TOOL_VERSION = "3.3.29"
MAX_FILES = 8
MAX_SOURCE_BYTES = 2_000_000
MAX_TOTAL_SOURCE_BYTES = 8_000_000
MAX_REPORT_BYTES = 2_000_000
MAX_TOTAL_SECONDS = 180
MAX_FILE_SECONDS = 30
MAX_FINDINGS = 200
MAX_RUNTIME_FILES = 25_000
MAX_RUNTIME_BYTES = 512_000_000
MAX_RUNTIME_FILE_BYTES = 128_000_000
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_LABEL = re.compile(r"[A-Za-z0-9_.:/@+\-]{1,200}\Z")
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,119}\Z")


class GeneralIacRuntimeFailed(RuntimeError):
    """No clean/success claim may be made for this entire exact file batch."""


def _framework(name: str) -> str | None:
    parts = name.split("/")
    leaf = parts[-1]
    if leaf == "Dockerfile":
        return "dockerfile"
    if leaf.endswith(".tf") and len(leaf) > 3:
        return "terraform"
    if (leaf.endswith((".yaml", ".yml"))
            and any(part in {"k8s", "kubernetes"} for part in parts[:-1])):
        return "kubernetes"
    return None


def select_iac_sources(source_manifest: Mapping[str, str]) -> dict[str, str]:
    """Select only conservatively named IaC paths from a pinned inventory."""
    try:
        manifest_sha256(source_manifest)
    except ArtifactImportDenied as exc:
        raise PolicyDenied("Invalid pinned source inventory") from exc
    selected = {name: digest for name, digest in sorted(source_manifest.items())
                if _framework(name) is not None}
    if len(selected) > MAX_FILES:
        raise PolicyDenied("IaC source count exceeds this bounded profile")
    return selected


def _runtime_roots(binary: Path) -> tuple[Path, Path, Path]:
    """Require one private virtualenv and its exact local Python distribution."""
    venv = binary.parent.parent
    python_link = venv / "bin/python"
    try:
        if (binary.name != "checkov" or binary.parent.name != "bin"
                or venv.resolve(strict=True) != venv or not python_link.is_symlink()):
            raise GeneralIacRuntimeFailed("Private Checkov virtualenv is required")
        interpreter = python_link.resolve(strict=True)
        python_root = interpreter.parent.parent
        if (not interpreter.is_file() or not os.access(interpreter, os.X_OK)
                or python_root.resolve(strict=True) != python_root
                or interpreter.parent.name != "bin"):
            raise GeneralIacRuntimeFailed("Pinned private Python interpreter is required")
    except OSError as exc:
        raise GeneralIacRuntimeFailed("Private Checkov Python runtime is unavailable") from exc
    return venv, python_root, interpreter


def _runtime_tree(root: Path, *, prefix: str, interpreter: Path,
                  digest, counters: list[int], cancellation_check=None) -> None:
    def add(value: str) -> None:
        data = value.encode("utf-8", errors="surrogateescape")
        digest.update(len(data).to_bytes(4, "big"))
        digest.update(data)

    def walk(directory: Path, relative: str, depth: int) -> None:
        if depth > 24:
            raise GeneralIacRuntimeFailed("Checkov runtime directory depth exceeded")
        info = os.stat(directory, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
            raise GeneralIacRuntimeFailed("Checkov runtime directory is unsafe")
        try:
            entries = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as exc:
            raise GeneralIacRuntimeFailed("Checkov runtime directory changed") from exc
        for entry in entries:
            name = entry.name
            rel = (relative + "/" if relative else "") + name
            if len(rel) > 400:
                raise GeneralIacRuntimeFailed("Checkov runtime path exceeded limit")
            path = directory / name
            try:
                info = os.stat(path, follow_symlinks=False)
            except OSError as exc:
                raise GeneralIacRuntimeFailed("Checkov runtime entry changed") from exc
            counters[0] += 1
            if counters[0] > MAX_RUNTIME_FILES:
                raise GeneralIacRuntimeFailed("Checkov runtime file count exceeded limit")
            if stat.S_ISDIR(info.st_mode):
                add(prefix + "/d/" + rel)
                walk(path, rel, depth + 1)
            elif stat.S_ISLNK(info.st_mode):
                try:
                    target = os.readlink(path)
                    resolved = path.resolve(strict=True)
                except (OSError, RuntimeError) as exc:
                    raise GeneralIacRuntimeFailed("Checkov runtime link is invalid") from exc
                allowed = (prefix == "venv" and rel in {
                    "bin/python", "bin/python3", "bin/python3.12"}
                    and resolved == interpreter)
                if not allowed and not resolved.is_relative_to(root):
                    raise GeneralIacRuntimeFailed("Checkov runtime link escapes its approved root")
                add(prefix + "/l/" + rel + "\0" + target)
            elif stat.S_ISREG(info.st_mode):
                if (info.st_nlink != 1 or info.st_mode & 0o022
                        or info.st_size > MAX_RUNTIME_FILE_BYTES):
                    raise GeneralIacRuntimeFailed("Checkov runtime file is unsafe")
                marker = (info.st_dev, info.st_ino, info.st_mode,
                          info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    with os.fdopen(fd, "rb") as stream:
                        opened = os.fstat(stream.fileno())
                        if marker != (opened.st_dev, opened.st_ino, opened.st_mode,
                                      opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns):
                            raise GeneralIacRuntimeFailed("Checkov runtime file changed during hash")
                        file_digest = hashlib.sha256()
                        size = 0
                        while chunk := stream.read(1024 * 1024):
                            size += len(chunk)
                            counters[1] += len(chunk)
                            if (size > MAX_RUNTIME_FILE_BYTES
                                    or counters[1] > MAX_RUNTIME_BYTES):
                                raise GeneralIacRuntimeFailed("Checkov runtime exceeded byte limit")
                            file_digest.update(chunk)
                            if cancellation_check is not None:
                                cancellation_check()
                        after = os.fstat(stream.fileno())
                    current = os.stat(path, follow_symlinks=False)
                except OSError as exc:
                    raise GeneralIacRuntimeFailed("Checkov runtime file unavailable") from exc
                if (size != info.st_size or any(marker != (item.st_dev, item.st_ino,
                        item.st_mode, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
                        for item in (after, current))):
                    raise GeneralIacRuntimeFailed("Checkov runtime file changed during hash")
                add(prefix + "/f/" + rel + "\0" + file_digest.hexdigest())
            else:
                raise GeneralIacRuntimeFailed("Checkov runtime contains an unsafe entry")
            if cancellation_check is not None:
                cancellation_check()

    walk(root, "", 0)


def checkov_environment_sha256(binary: Path, *, cancellation_check=None) -> str:
    """Fingerprint all venv/import files plus its local Python distribution.

    The caller must retain and approve this digest independently; computing a
    fresh value inside a grant would self-approve changes and is insufficient.
    """
    executable = _executable(binary)
    venv, python_root, interpreter = _runtime_roots(executable)
    digest = hashlib.sha256()
    counters = [0, 0]
    digest.update((str(venv) + "\0" + str(python_root) + "\0" + str(interpreter)).encode())
    _runtime_tree(venv, prefix="venv", interpreter=interpreter, digest=digest,
                  counters=counters, cancellation_check=cancellation_check)
    _runtime_tree(python_root, prefix="python", interpreter=interpreter, digest=digest,
                  counters=counters, cancellation_check=cancellation_check)
    return digest.hexdigest()


@dataclass(frozen=True)
class GeneralIacGrant:
    owner_id: str
    program_id: str
    policy_reference: str
    policy_sha256: str
    policy_collected_at: datetime
    policy_expires_at: datetime
    source_root: Path
    source_manifest: Mapping[str, str]
    checkov_binary: Path
    checkov_sha256: str
    checkov_environment_sha256: str
    expires_at: datetime
    retained_until: datetime
    approved: bool = False

    def require(self, owner_id: str, program_id: str) -> str:
        now = datetime.now(timezone.utc)
        if self.approved is not True or (self.owner_id, self.program_id) != (owner_id, program_id):
            raise PolicyDenied("Current exact owned-IaC permission required")
        for value in (self.owner_id, self.program_id):
            if type(value) is not str or not _LABEL.fullmatch(value):
                raise PolicyDenied("Bounded owner and program provenance required")
        if (type(self.policy_reference) is not str or not 1 <= len(self.policy_reference) <= 2000
                or "\x00" in self.policy_reference):
            raise PolicyDenied("Bounded policy reference required")
        for value in (self.policy_sha256, self.checkov_sha256,
                      self.checkov_environment_sha256):
            if type(value) is not str or not _HEX.fullmatch(value):
                raise PolicyDenied("Exact policy and Checkov digest required")
        for date in (self.policy_collected_at, self.policy_expires_at,
                     self.expires_at, self.retained_until):
            if not isinstance(date, datetime) or date.tzinfo is None or date.utcoffset() is None:
                raise PolicyDenied("Timezone-aware policy and retention limits required")
        if not (self.policy_collected_at <= now < self.retained_until
                <= self.expires_at <= self.policy_expires_at):
            raise PolicyDenied("Current bounded policy and retention required")
        for path in (self.source_root, self.checkov_binary):
            if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
                raise PolicyDenied("Absolute unaliased local paths required")
            try:
                if path.resolve(strict=True) != path:
                    raise PolicyDenied("Unaliased local paths required")
            except OSError as exc:
                raise PolicyDenied("Local path unavailable") from exc
        if not self.source_root.is_dir() or self.source_root.stat().st_mode & 0o002:
            raise PolicyDenied("Owned source directory must be private")
        if (not isinstance(self.source_manifest, Mapping)
                or not 1 <= len(self.source_manifest) <= MAX_FILES):
            raise PolicyDenied("Finite exact IaC inventory required")
        try:
            identity = manifest_sha256(self.source_manifest)
        except ArtifactImportDenied as exc:
            raise PolicyDenied("Invalid local IaC manifest") from exc
        if any(_framework(name) is None for name in self.source_manifest):
            raise PolicyDenied("Unsupported source type is outside this IaC profile")
        return identity


def _snapshot(grant: GeneralIacGrant, *, cancellation_check=None) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    total = 0
    for name, expected in sorted(grant.source_manifest.items()):
        try:
            data = _read_local(grant.source_root, name, MAX_SOURCE_BYTES)
        except ArtifactImportDenied as exc:
            raise GeneralIacRuntimeFailed("Local IaC source unavailable or changed") from exc
        total += len(data)
        if total > MAX_TOTAL_SOURCE_BYTES or hashlib.sha256(data).hexdigest() != expected:
            raise GeneralIacRuntimeFailed("Local IaC source differs from approved bytes")
        # Terraform local modules can lead a static tool outside the staged
        # source snapshot. This profile supports self-contained .tf files only.
        if _framework(name) == "terraform" and re.search(rb"\bmodule\b", data):
            raise GeneralIacRuntimeFailed("Terraform module references are outside the offline profile")
        files[name] = data
        if cancellation_check is not None:
            cancellation_check()
    return files


def _parse_checkov(raw: bytes, *, framework: str, staged_path: Path,
                   name: str, source_sha256: str, report_sha256: str) -> tuple[dict, list[dict]]:
    try:
        report = config_cloud._parse(raw)
    except PolicyDenied as exc:
        raise GeneralIacRuntimeFailed("Checkov report is invalid JSON") from exc
    if type(report) is not dict or report.get("check_type") != framework:
        raise GeneralIacRuntimeFailed("Checkov report framework differs from exact input")
    summary, results = report.get("summary"), report.get("results")
    if type(summary) is not dict or type(results) is not dict:
        raise GeneralIacRuntimeFailed("Checkov coverage summary is missing")
    for key in ("passed", "failed", "skipped", "parsing_errors", "resource_count"):
        if type(summary.get(key)) is not int or summary[key] < 0:
            raise GeneralIacRuntimeFailed("Checkov coverage summary is invalid")
    if (summary.get("checkov_version") != TOOL_VERSION or summary["parsing_errors"] != 0
            or summary["skipped"] != 0 or summary["resource_count"] == 0
            or not 0 < summary["passed"] + summary["failed"] <= 100_000):
        raise GeneralIacRuntimeFailed("Checkov did not completely analyze the exact input")
    failed = results.get("failed_checks")
    if (type(failed) is not list or len(failed) != summary["failed"]
            or len(failed) > MAX_FINDINGS):
        raise GeneralIacRuntimeFailed("Checkov failed-check count is ambiguous")
    if "parsing_errors" in results and results["parsing_errors"] != []:
        raise GeneralIacRuntimeFailed("Checkov parser reported source errors")
    if "skipped_checks" in results and results["skipped_checks"] != []:
        raise GeneralIacRuntimeFailed("Checkov skipped checks")
    if "passed_checks" in results and (type(results["passed_checks"]) is not list
                                       or len(results["passed_checks"]) != summary["passed"]):
        raise GeneralIacRuntimeFailed("Checkov passed-check count is ambiguous")
    leads: list[dict] = []
    for index, item in enumerate(failed):
        if type(item) is not dict:
            raise GeneralIacRuntimeFailed("Checkov finding is malformed")
        rule = item.get("check_id")
        result = item.get("check_result")
        absolute = item.get("file_abs_path")
        relative = item.get("file_path")
        resource = item.get("resource")
        if (type(rule) is not str or not _RULE.fullmatch(rule)
                or type(result) is not dict or result.get("result") != "FAILED"
                or absolute != str(staged_path) or type(relative) is not str
                or PurePosixPath(relative).name != staged_path.name
                or ".." in PurePosixPath(relative).parts
                or type(resource) is not str or len(resource) > 1024 or "\x00" in resource):
            raise GeneralIacRuntimeFailed("Checkov finding escaped exact staged input")
        leads.append({"source_path": name, "source_sha256": source_sha256,
                      "check_id": rule,
                      "resource_key_sha256": hashlib.sha256(resource.encode()).hexdigest(),
                      "observation_id": hashlib.sha256((source_sha256 + "\0" + report_sha256
                          + "\0" + str(index)).encode()).hexdigest(),
                      "status": "suspected", "validation_performed": False,
                      "report_eligible": False, "submission_authorized": False})
    coverage = {"path": name, "sha256": source_sha256, "framework": framework,
                "resource_count": summary["resource_count"],
                "checked_count": summary["passed"] + summary["failed"],
                "suspected_count": len(leads), "report_sha256": report_sha256}
    return coverage, leads


def _run(grant: GeneralIacGrant, owner_id: str, program_id: str, *,
         cancellation_check=None, timeout_seconds: int = MAX_TOTAL_SECONDS,
         native_report_sink=None) -> dict:
    if not isinstance(grant, GeneralIacGrant):
        raise PolicyDenied("Exact IaC run grant required")
    identity = grant.require(owner_id, program_id)
    grant = replace(grant, source_manifest=MappingProxyType(dict(grant.source_manifest)))
    if manifest_sha256(grant.source_manifest) != identity:
        raise PolicyDenied("IaC inventory changed during grant validation")
    if (type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_TOTAL_SECONDS
            or native_report_sink is not None and not callable(native_report_sink)):
        raise GeneralIacRuntimeFailed("Finite Checkov deadline required")
    if sys.platform != "darwin":
        raise GeneralIacRuntimeFailed("Offline Checkov execution requires verified macOS sandbox")
    started = time.monotonic()

    def check():
        if cancellation_check is not None:
            cancellation_check()
        if time.monotonic() - started >= timeout_seconds:
            raise GeneralIacRuntimeFailed("Checkov batch deadline exceeded")
        grant.require(owner_id, program_id)

    executable = _executable(grant.checkov_binary)
    try:
        _, binary_before = config_cloud._read_exact(executable, grant.checkov_sha256, 2_000_000)
    except PolicyDenied as exc:
        raise GeneralIacRuntimeFailed("Checkov executable differs from approved bytes") from exc
    if checkov_environment_sha256(executable, cancellation_check=check) != grant.checkov_environment_sha256:
        raise GeneralIacRuntimeFailed("Checkov environment differs from approved bytes")
    source = _snapshot(grant, cancellation_check=check)
    coverage: list[dict] = []
    leads: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="chosenbbh-general-iac-") as temporary:
        workspace = Path(temporary).resolve()
        staged_root = workspace / "source"
        staged_root.mkdir(mode=0o700)
        for name, data in source.items():
            path = staged_root / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with _private_file(path) as file:
                file.write(data)
        environment = _environment(workspace)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        _version(executable, "checkov", TOOL_VERSION, directory=workspace,
                 environment=environment, cancellation_check=check)
        for index, name in enumerate(sorted(source)):
            check()
            framework = _framework(name)
            staged = staged_root / name
            report = workspace / f"report-{index}.json"
            errors = workspace / f"scan-{index}.err"
            command = [str(executable), "--file", str(staged), "--framework", framework,
                       "--skip-download", "--output", "json", "--quiet"]
            remaining = max(1, min(MAX_FILE_SECONDS,
                int(timeout_seconds - (time.monotonic() - started))))
            status = _execute(command, directory=workspace, environment=environment,
                              output_path=report, error_path=errors,
                              seconds=remaining, output_limit=MAX_REPORT_BYTES,
                              cancellation_check=check)
            if status not in {0, 1}:
                raise GeneralIacRuntimeFailed("Checkov did not finish the exact local file")
            try:
                staged_after = _read_local(staged_root, name, MAX_SOURCE_BYTES)
            except ArtifactImportDenied as exc:
                raise GeneralIacRuntimeFailed("Staged IaC source changed during scan") from exc
            if hashlib.sha256(staged_after).hexdigest() != grant.source_manifest[name]:
                raise GeneralIacRuntimeFailed("Staged IaC source changed during scan")
            digest = _report_digest(report, MAX_REPORT_BYTES)
            raw_report = report.read_bytes()
            row, findings = _parse_checkov(raw_report, framework=framework,
                staged_path=staged, name=name, source_sha256=grant.source_manifest[name],
                report_sha256=digest)
            if native_report_sink is not None:
                native_report_sink("checkov", name, raw_report)
            if status != (1 if findings else 0):
                raise GeneralIacRuntimeFailed("Checkov exit status and findings disagree")
            coverage.append(row)
            leads.extend(findings)
            if len(leads) > MAX_FINDINGS:
                raise GeneralIacRuntimeFailed("Checkov finding count exceeded limit")
    check()
    _snapshot(grant, cancellation_check=check)
    try:
        config_cloud._assert_same(executable, binary_before)
    except PolicyDenied as exc:
        raise GeneralIacRuntimeFailed("Checkov executable changed during scan") from exc
    if checkov_environment_sha256(executable, cancellation_check=check) != grant.checkov_environment_sha256:
        raise GeneralIacRuntimeFailed("Checkov environment changed during scan")
    check()
    return {"source_manifest": dict(sorted(grant.source_manifest.items())),
            "source_manifest_sha256": identity, "analyzed_files": coverage,
            "failed_files": [], "tool_version": TOOL_VERSION,
            "tool_sha256": grant.checkov_sha256,
            "tool_environment_sha256": grant.checkov_environment_sha256,
            "scanner_execution_performed": True,
            "verification": "suspected_configuration_leads",
            "suspected_leads": leads, "suspected_count": len(leads),
            "report_eligible": False, "submission_authorized": False}


def run_general_iac(grant: GeneralIacGrant, owner_id: str, program_id: str, *,
                    cancellation_check=None, timeout_seconds: int = MAX_TOTAL_SECONDS,
                    native_report_sink=None) -> dict:
    """Public fail-closed interface for one exact offline Checkov batch."""
    try:
        return _run(grant, owner_id, program_id, cancellation_check=cancellation_check,
                    timeout_seconds=timeout_seconds,
                    native_report_sink=native_report_sink)
    except LocalStaticRuntimeFailed as exc:
        raise GeneralIacRuntimeFailed(str(exc)) from exc
