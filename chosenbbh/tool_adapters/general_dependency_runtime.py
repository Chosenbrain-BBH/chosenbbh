"""Offline, bounded dependency-manifest analysis with a pinned local Trivy DB.

This is an execution component, not a permission source or a vulnerability
validator. A trusted caller must supply a current, exact owner/source/tool/DB
grant. The only scanner input is a private copy of the named local manifests.
No package manager, network update, target URL, or submission is invoked.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from types import MappingProxyType
from typing import Mapping

from chosenbbh.policy import PolicyDenied

from .code_binary import ArtifactImportDenied, _read_local, manifest_sha256
from .local_static_runtime import (
    LocalStaticRuntimeFailed, _db_cache, _db_hashes, _db_state,
    _environment, _execute, _executable, _private_file, _report_digest,
    _version,
)


TOOL_VERSION = "0.76.0"
MAX_SECONDS = 60
MAX_MANIFESTS = 32
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 8_000_000
MAX_REPORT_BYTES = 2_000_000
MAX_ADVISORIES = 200
MAX_BINARY_BYTES = 250_000_000
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_LABEL = re.compile(r"[A-Za-z0-9_.:/@+\-]{1,200}\Z")
_ADVISORY = re.compile(r"[A-Za-z0-9_.:+\-]{1,160}\Z")

# Each supported entry has been observed in a separate, generated fixture
# with the pinned native Trivy CLI and local DB. A lockfile absent from this
# table is never silently declared analyzed.
SUPPORTED_MANIFESTS = {
    "requirements.txt": "pip",
    "package-lock.json": "npm",
    "Cargo.lock": "cargo",
    "go.mod": "gomod",
    "composer.lock": "composer",
    "Gemfile.lock": "bundler",
    "gradle.lockfile": "gradle",
    "packages.lock.json": "nuget",
    "pom.xml": "pom",
}
KNOWN_UNSUPPORTED = frozenset({
    "package.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "build.gradle", "build.gradle.kts", "mix.lock",
    "pubspec.lock", "Podfile.lock",
})


def select_dependency_manifests(source_manifest: Mapping[str, str]) -> dict[str, str]:
    """Select known dependency filenames only from an already pinned inventory.

    An empty result means no dependency run should be issued. Known but
    unsupported formats remain selected so coverage can state that explicitly.
    """
    try:
        manifest_sha256(source_manifest)
    except ArtifactImportDenied as exc:
        raise PolicyDenied("Invalid pinned source inventory") from exc
    selected = {name: digest for name, digest in sorted(source_manifest.items())
                if name.split("/")[-1] in SUPPORTED_MANIFESTS
                or name.split("/")[-1] in KNOWN_UNSUPPORTED}
    if len(selected) > MAX_MANIFESTS:
        raise PolicyDenied("Dependency manifest count exceeded limit")
    return selected


class GeneralDependencyRuntimeFailed(RuntimeError):
    """One exact offline analysis failed; do not treat it as a clean result."""

    def __init__(self, reason: str, failed_manifests: list[dict] | None = None,
                 *, failure_category: str = "scanner_runtime_failure"):
        super().__init__(reason)
        self.failed_manifests = failed_manifests or []
        self.failure_category = failure_category


@dataclass(frozen=True)
class GeneralDependencyGrant:
    """Caller-supplied authority to analyze an exact local source snapshot."""

    owner_id: str
    program_id: str
    policy_reference: str
    policy_sha256: str
    policy_collected_at: datetime
    policy_expires_at: datetime
    source_root: Path
    source_manifest: Mapping[str, str]
    trivy_binary: Path
    trivy_sha256: str
    db_cache: Path
    db_metadata_sha256: str
    db_sha256: str
    expires_at: datetime
    retained_until: datetime
    approved: bool = False

    def require(self, owner_id: str, program_id: str) -> str:
        now = datetime.now(timezone.utc)
        if self.approved is not True or (self.owner_id, self.program_id) != (owner_id, program_id):
            raise PolicyDenied("Current exact owned-source permission required")
        for value in (self.owner_id, self.program_id, self.policy_reference):
            if type(value) is not str or not _LABEL.fullmatch(value):
                raise PolicyDenied("Bounded owner and policy provenance required")
        for value in (self.policy_sha256, self.trivy_sha256,
                      self.db_metadata_sha256, self.db_sha256):
            if type(value) is not str or not _HEX.fullmatch(value):
                raise PolicyDenied("Exact policy, executable and DB hashes required")
        for date in (self.policy_collected_at, self.policy_expires_at,
                     self.expires_at, self.retained_until):
            if not isinstance(date, datetime) or date.tzinfo is None or date.utcoffset() is None:
                raise PolicyDenied("Timezone-aware policy and retention limits required")
        if not (self.policy_collected_at <= now < self.retained_until
                <= self.expires_at <= self.policy_expires_at):
            raise PolicyDenied("Current bounded policy and retention required")
        for path in (self.source_root, self.trivy_binary, self.db_cache):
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
                or not 1 <= len(self.source_manifest) <= MAX_MANIFESTS):
            raise PolicyDenied("Finite exact manifest inventory required")
        try:
            identity = manifest_sha256(self.source_manifest)
        except ArtifactImportDenied as exc:
            raise PolicyDenied("Invalid local manifest inventory") from exc
        for name in self.source_manifest:
            if name.split("/")[-1] not in SUPPORTED_MANIFESTS and name.split("/")[-1] not in KNOWN_UNSUPPORTED:
                raise PolicyDenied("Unknown manifest format is outside this profile")
        return identity


def _hash_file(path: Path, *, expected: str, limit: int, cancellation_check=None) -> str:
    """Stream hash a single-link regular file, rejecting replacement or edits."""
    try:
        before = os.stat(path, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not 0 < before.st_size <= limit):
            raise GeneralDependencyRuntimeFailed("Scanner executable is not a bounded regular file")
        marker = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != marker:
                raise GeneralDependencyRuntimeFailed("Scanner executable changed during capture")
            digest = hashlib.sha256()
            size = 0
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise GeneralDependencyRuntimeFailed("Scanner executable exceeded byte limit")
                digest.update(chunk)
                if cancellation_check is not None:
                    cancellation_check()
            after = os.fstat(stream.fileno())
        current = os.stat(path, follow_symlinks=False)
        if any((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != marker
               for info in (after, current)) or size != before.st_size or digest.hexdigest() != expected:
            raise GeneralDependencyRuntimeFailed("Scanner executable differs from approved bytes")
        return digest.hexdigest()
    except OSError as exc:
        raise GeneralDependencyRuntimeFailed("Scanner executable unavailable") from exc


def _snapshot(grant: GeneralDependencyGrant, *, keep_bytes: bool,
              cancellation_check=None) -> tuple[dict[str, bytes], list[dict], int]:
    files: dict[str, bytes] = {}
    unsupported: list[dict] = []
    total = 0
    for name, expected in sorted(grant.source_manifest.items()):
        try:
            data = _read_local(grant.source_root, name, MAX_FILE_BYTES)
        except ArtifactImportDenied as exc:
            raise GeneralDependencyRuntimeFailed("Local manifest unavailable or changed") from exc
        total += len(data)
        if total > MAX_TOTAL_BYTES or hashlib.sha256(data).hexdigest() != expected:
            raise GeneralDependencyRuntimeFailed("Local manifest differs from approved bytes")
        if name.split("/")[-1] in SUPPORTED_MANIFESTS:
            if keep_bytes:
                files[name] = data
        else:
            unsupported.append({"path": name, "sha256": expected, "reason": "unsupported_manifest"})
        if cancellation_check is not None:
            cancellation_check()
    return files, unsupported, total


def _parse_report(raw: bytes, expected: Mapping[str, str], hashes: Mapping[str, str]) -> tuple[list[dict], list[dict]]:
    def unique_pairs(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError) as exc:
        raise GeneralDependencyRuntimeFailed("Trivy report is invalid JSON") from exc
    if (not isinstance(report, dict) or type(report.get("SchemaVersion")) is not int
            or report.get("SchemaVersion") != 2 or report.get("ArtifactType") != "filesystem"):
        raise GeneralDependencyRuntimeFailed("Trivy report schema is unexpected")
    results = report.get("Results")
    if not isinstance(results, list) or len(results) > len(expected):
        raise GeneralDependencyRuntimeFailed("Trivy manifest coverage is ambiguous")
    analyzed: list[dict] = []
    leads: list[dict] = []
    seen: set[str] = set()
    for row in results:
        if not isinstance(row, dict):
            raise GeneralDependencyRuntimeFailed("Trivy result is invalid")
        name = row.get("Target")
        if (type(name) is not str or name not in expected or name in seen
                or row.get("Class") != "lang-pkgs" or row.get("Type") != expected[name]):
            raise GeneralDependencyRuntimeFailed("Trivy result escaped exact manifest inventory")
        seen.add(name)
        packages = row.get("Packages")
        vulnerabilities = row.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        if (not isinstance(packages, list) or not packages
                or not all(isinstance(item, dict) for item in packages)
                or not isinstance(vulnerabilities, list)):
            raise GeneralDependencyRuntimeFailed("Trivy package or advisory list is invalid")
        if len(packages) > 10000 or len(vulnerabilities) > MAX_ADVISORIES:
            raise GeneralDependencyRuntimeFailed("Trivy package or advisory count exceeded limit")
        for item in vulnerabilities:
            if not isinstance(item, dict):
                raise GeneralDependencyRuntimeFailed("Trivy advisory is invalid")
            advisory = item.get("VulnerabilityID")
            package = item.get("PkgName")
            version = item.get("InstalledVersion")
            if (type(advisory) is not str or not _ADVISORY.fullmatch(advisory)
                    or type(package) is not str or not package or len(package) > 512
                    or type(version) is not str or len(version) > 256):
                raise GeneralDependencyRuntimeFailed("Trivy advisory identity is invalid")
            identity = hashlib.sha256((package + "\0" + version).encode("utf-8")).hexdigest()
            leads.append({"manifest_path": name, "manifest_sha256": hashes[name],
                          "advisory_id": advisory, "package_identity_sha256": identity,
                          "status": "unverified"})
            if len(leads) > MAX_ADVISORIES:
                raise GeneralDependencyRuntimeFailed("Trivy advisory count exceeded limit")
        analyzed.append({"path": name, "sha256": hashes[name], "ecosystem": expected[name],
                         "package_count": len(packages), "advisory_count": len(vulnerabilities)})
    missing = sorted(set(expected) - seen)
    if missing:
        raise GeneralDependencyRuntimeFailed("Trivy did not report every selected manifest", [
            {"path": name, "sha256": hashes[name], "reason": "scanner_did_not_report_manifest"}
            for name in missing])
    return sorted(analyzed, key=lambda item: item["path"]), leads


def _run_general_dependency(grant: GeneralDependencyGrant, owner_id: str, program_id: str, *,
                            cancellation_check=None, timeout_seconds: int = MAX_SECONDS,
                            native_report_sink=None) -> dict:
    """Run one offline Trivy filesystem scan over exact staged local manifests."""
    if not isinstance(grant, GeneralDependencyGrant):
        raise PolicyDenied("Exact dependency run grant required")
    identity = grant.require(owner_id, program_id)
    grant = replace(grant, source_manifest=MappingProxyType(dict(grant.source_manifest)))
    if manifest_sha256(grant.source_manifest) != identity:
        raise PolicyDenied("Local manifest inventory changed during grant validation")
    if (type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS
            or native_report_sink is not None and not callable(native_report_sink)):
        raise GeneralDependencyRuntimeFailed("Finite scanner deadline required")
    if sys.platform != "darwin":
        # macOS has a per-process network-denying sandbox. Linux must have an
        # externally attested network-isolated worker before this can be enabled.
        raise GeneralDependencyRuntimeFailed("Offline dependency execution requires verified macOS sandbox")
    started = time.monotonic()

    def check():
        if cancellation_check is not None:
            cancellation_check()
        if time.monotonic() - started >= timeout_seconds:
            raise GeneralDependencyRuntimeFailed("Dependency analysis deadline exceeded")
        grant.require(owner_id, program_id)

    executable = _executable(grant.trivy_binary)
    _hash_file(executable, expected=grant.trivy_sha256,
               limit=MAX_BINARY_BYTES, cancellation_check=check)
    cache = _db_cache(grant.db_cache)
    db_before = _db_state(cache)
    db_hashes = _db_hashes(cache, (grant.db_metadata_sha256, grant.db_sha256), check)
    files, unsupported, _ = _snapshot(grant, keep_bytes=True, cancellation_check=check)
    expected = {name: SUPPORTED_MANIFESTS[name.split("/")[-1]] for name in files}
    report_hash: str | None = None
    analyzed: list[dict] = []
    leads: list[dict] = []
    if files:
        with tempfile.TemporaryDirectory(prefix="chosenbbh-dependency-") as temporary:
            workspace = Path(temporary).resolve()
            source_root = workspace / "source"
            source_root.mkdir(mode=0o700)
            for name, data in files.items():
                destination = source_root / name
                destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with _private_file(destination) as output:
                    output.write(data)
            environment = _environment(workspace)
            _version(executable, "trivy", TOOL_VERSION, directory=workspace,
                     environment=environment, cancellation_check=check)
            report = workspace / "report.json"
            errors = workspace / "scan.err"
            command = [str(executable), "fs", "--cache-dir", str(cache),
                       "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
                       "--offline-scan", "--scanners", "vuln", "--format", "json",
                       "--quiet", "--timeout", str(timeout_seconds) + "s", str(source_root)]
            remaining = max(1, min(timeout_seconds, int(timeout_seconds - (time.monotonic() - started))))
            status = _execute(command, directory=workspace, environment=environment,
                              output_path=report, error_path=errors, seconds=remaining,
                              output_limit=MAX_REPORT_BYTES, cancellation_check=check)
            if status != 0:
                raise GeneralDependencyRuntimeFailed("Offline Trivy scan failed")
            for name in files:
                try:
                    staged = _read_local(source_root, name, MAX_FILE_BYTES)
                except ArtifactImportDenied as exc:
                    raise GeneralDependencyRuntimeFailed("Staged manifest changed during scan") from exc
                if hashlib.sha256(staged).hexdigest() != grant.source_manifest[name]:
                    raise GeneralDependencyRuntimeFailed("Staged manifest changed during scan")
            report_hash = _report_digest(report, MAX_REPORT_BYTES)
            raw = report.read_bytes()
            analyzed, leads = _parse_report(raw, expected, grant.source_manifest)
            if native_report_sink is not None:
                native_report_sink("trivy", "manifests", raw)
    check()
    _snapshot(grant, keep_bytes=False, cancellation_check=check)
    _hash_file(executable, expected=grant.trivy_sha256,
               limit=MAX_BINARY_BYTES, cancellation_check=check)
    if _db_state(cache) != db_before or _db_hashes(cache, db_hashes, check) != db_hashes:
        raise GeneralDependencyRuntimeFailed("Local Trivy DB changed during scan")
    check()
    return {"source_manifest": dict(sorted(grant.source_manifest.items())),
            "source_manifest_sha256": identity,
            "analyzed_manifests": analyzed, "unsupported_manifests": unsupported,
            "failed_manifests": [], "tool_version": TOOL_VERSION,
            "tool_sha256": grant.trivy_sha256,
            "db_metadata_sha256": db_hashes[0], "db_sha256": db_hashes[1],
            "report_sha256": report_hash, "scanner_execution_performed": bool(files),
            "verification": "unverified_advisory_leads", "advisory_leads": leads,
            "advisory_count": len(leads), "report_eligible": False,
            "submission_authorized": False}


def run_general_dependency(grant: GeneralDependencyGrant, owner_id: str, program_id: str, *,
                           cancellation_check=None, timeout_seconds: int = MAX_SECONDS,
                           native_report_sink=None) -> dict:
    """Public fail-closed interface for one approved offline manifest batch."""
    try:
        return _run_general_dependency(grant, owner_id, program_id,
            cancellation_check=cancellation_check, timeout_seconds=timeout_seconds,
            native_report_sink=native_report_sink)
    except LocalStaticRuntimeFailed as exc:
        raise GeneralDependencyRuntimeFailed(
            str(exc), failure_category=exc.failure_category) from exc
