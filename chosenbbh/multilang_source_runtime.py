"""Bounded source-only scans of the exact owned AmCyberWorld Git checkout.

The caller must independently authorize the source and attest an externally
enforced no-network execution boundary. This module never grants target or
submission permission. On macOS the existing scanner subprocess helper also
uses sandbox-exec; on Linux the caller must supply container isolation and an
installed /usr/bin/git for the exact clean-checkout and blob verification.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from typing import Callable

from .tool_adapters.code_binary import manifest_sha256
from .tool_adapters import expanded_source_demo as javascript
from .tool_adapters import npm_vulnerability_demo as npm
from .tool_adapters import secret_source_demo as source
from .tool_adapters import web_source_demo as web
from .tool_adapters.local_static_runtime import (
    LocalStaticRuntimeFailed, _db_cache, _db_hashes, _db_state,
    _environment as static_environment,
)
from .tool_adapters.semgrep_runtime import (
    SemgrepRuntimeFailed, _environment as semgrep_environment,
    _private_file, _run,
)


EXPECTED_COMMIT = "2322b53e76074d4c6feb593518ee85bae4b2e4fd"
EXPECTED_ORIGIN = source.EXPECTED_ORIGIN
PROFILES = {"semgrep_ts_php", "semgrep_js", "trivy_npm"}
AGGREGATE_PROFILE = "amcyberworld_offline_source_v1"
MAX_SECONDS = 60
MAX_AGGREGATE_SECONDS = 180
MAX_RESULT_BYTES = 65_536
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_SUFFIXES = {
    "semgrep_ts_php": frozenset({".ts", ".tsx", ".php"}),
    "semgrep_js": frozenset({".js", ".jsx", ".mjs", ".cjs"}),
}
_LIMITS = {"semgrep_ts_php": (100, 2_000_000),
           "semgrep_js": (25, 1_000_000), "trivy_npm": (2, 1_500_000)}
_EXCLUDED = frozenset({".git", ".next", ".local", "node_modules", "vendor",
                       "dist", "build", "coverage", "php-package",
                       "deployment-package", ".venv", "out"})


class MultilangSourceDenied(RuntimeError):
    """The owned source, isolation, scanner, offline DB, or report failed closed."""

    def __init__(self, message: str, *, failure_category: str = "scanner_runtime_failure"):
        super().__init__(message)
        self.failure_category = failure_category


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_git() -> None:
    # secret_source_demo intentionally invokes this one fixed Git path. The
    # candidate Linux scanner image currently lacks Git; fail before scanning
    # instead of silently weakening source identity checks.
    git = source._GIT
    if (not git.is_absolute() or git.is_symlink() or not git.is_file()
            or not os.access(git, os.X_OK)):
        raise MultilangSourceDenied("Pinned checkout requires installed /usr/bin/git")


def _check(isolation_check: Callable[[], bool], cancellation_check) -> None:
    # A true callback is a required *external attestation*, not independently
    # proven network denial. Deployment must provide the actual boundary.
    if not callable(isolation_check) or isolation_check() is not True:
        raise MultilangSourceDenied("Externally verified no-network isolation required")
    if cancellation_check is not None:
        cancellation_check()


def _selected(root: Path, profile: str, cancellation_check) -> dict[str, bytes]:
    if profile not in PROFILES:
        raise MultilangSourceDenied("Unknown fixed source profile")
    _require_git()
    try:
        files = source._capture(root, EXPECTED_COMMIT, EXPECTED_ORIGIN,
                                cancellation_check)
    except source.SecretSourceDemoFailed as exc:
        raise MultilangSourceDenied("Exact clean owned Git checkout required") from exc
    if profile == "trivy_npm":
        names = ("package.json", "package-lock.json")
        if any(name not in files for name in names):
            raise MultilangSourceDenied("Both tracked npm manifests required")
        selected = {name: files[name] for name in names}
        for name, data in selected.items():
            try:
                parsed = json.loads(data.decode("utf-8"),
                    object_pairs_hook=npm._unique_pairs,
                    parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (UnicodeError, ValueError, RecursionError) as exc:
                raise MultilangSourceDenied("Npm manifest is malformed") from exc
            if type(parsed) is not dict or (name == "package-lock.json" and
                    parsed.get("lockfileVersion") not in (1, 2, 3)):
                raise MultilangSourceDenied("Npm manifest format is unsupported")
    else:
        selected = {}
        for name, data in files.items():
            parts = name.split("/")
            if (Path(name).suffix.lower() not in _SUFFIXES[profile]
                    or any(part in _EXCLUDED for part in parts[:-1])):
                continue
            try:
                data.decode("utf-8")
            except UnicodeError as exc:
                raise MultilangSourceDenied("Tracked source is not UTF-8") from exc
            if not data:
                raise MultilangSourceDenied("Tracked source is empty")
            selected[name] = data
    maximum_files, maximum_bytes = _LIMITS[profile]
    if (not selected or len(selected) > maximum_files or
            sum(map(len, selected.values())) > maximum_bytes):
        raise MultilangSourceDenied("Fixed source coverage exceeds bounds")
    return dict(sorted(selected.items()))


def source_digest(root: Path, profile: str) -> str:
    """Return the manifest digest for one fixed profile at the clean pinned HEAD."""
    if profile == AGGREGATE_PROFILE:
        _require_git()
        try:
            files = source._capture(root, EXPECTED_COMMIT, EXPECTED_ORIGIN, None)
        except source.SecretSourceDemoFailed as exc:
            raise MultilangSourceDenied("Exact clean owned Git checkout required") from exc
        return manifest_sha256({name: _sha(data) for name, data in files.items()})
    return manifest_sha256({name: _sha(data) for name, data in
                            _selected(root, profile, None).items()})


def _binary_hash(binary: Path, expected: str) -> str:
    if (not isinstance(binary, Path) or not binary.is_absolute() or binary.is_symlink()
            or type(expected) is not str or not _HEX.fullmatch(expected)):
        raise MultilangSourceDenied("Exact pinned scanner executable required")
    try:
        if binary.resolve(strict=True) != binary:
            raise MultilangSourceDenied("Unaliased scanner executable required")
        before = binary.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not before.st_mode & 0o111
                or not 0 < before.st_size <= 512_000_000):
            raise MultilangSourceDenied("Scanner executable unavailable")
        marker = (before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
                  before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        digest = hashlib.sha256()
        descriptor = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if marker != (opened.st_dev, opened.st_ino, opened.st_mode,
                          opened.st_nlink, opened.st_size, opened.st_mtime_ns,
                          opened.st_ctime_ns):
                raise MultilangSourceDenied("Scanner executable changed")
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
        current = binary.lstat()
        for info in (after, current):
            if marker != (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                          info.st_size, info.st_mtime_ns, info.st_ctime_ns):
                raise MultilangSourceDenied("Scanner executable changed")
        value = digest.hexdigest()
        if value != expected:
            raise MultilangSourceDenied("Scanner executable differs from approval")
        return value
    except OSError as exc:
        raise MultilangSourceDenied("Scanner executable unavailable") from exc


def _read_report(path: Path, limit: int) -> tuple[dict, bytes]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
        if not 0 < len(raw) <= limit:
            raise MultilangSourceDenied("Scanner report exceeded bound")
        parsed = json.loads(raw.decode("utf-8"),
            object_pairs_hook=npm._unique_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if type(parsed) is not dict:
            raise MultilangSourceDenied("Scanner report is not an object")
        return parsed, raw
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise MultilangSourceDenied("Scanner report is malformed") from exc


def _run_checked(command: list[str], *, directory: Path, environment: dict,
                 output: Path, errors: Path, deadline: float, limit: int,
                 isolation_check, cancellation_check) -> int:
    def checkpoint():
        _check(isolation_check, cancellation_check)
    checkpoint()
    try:
        return _run(command, directory=directory, environment=environment,
                    stdout_path=output, stderr_path=errors, deadline=deadline,
                    stdout_limit=limit, cancellation_check=checkpoint)
    except SemgrepRuntimeFailed as exc:
        raise MultilangSourceDenied("Bounded offline scanner process failed") from exc


def run_source_profile(root: Path, *, profile: str, binary: Path,
                       expected_executable_sha256: str,
                       expected_source_sha256: str,
                       isolation_check: Callable[[], bool],
                       trivy_binary: Path | None = None,
                       trivy_sha256: str | None = None,
                       db_cache: Path | None = None,
                       expected_db_metadata_sha256: str | None = None,
                       expected_db_sha256: str | None = None,
                       cancellation_check=None,
                       timeout_seconds: int = MAX_SECONDS) -> dict:
    """Execute one fixed offline profile; return bounded suspected-only metadata.

    The caller must provide a no-network container or equivalent boundary and
    independently verify it in ``isolation_check``. This function cannot make
    a Linux process network-isolated merely by scrubbing its environment.
    """
    if profile == AGGREGATE_PROFILE:
        return _run_aggregate(root, binary=binary,
            expected_executable_sha256=expected_executable_sha256,
            expected_source_sha256=expected_source_sha256,
            isolation_check=isolation_check, trivy_binary=trivy_binary,
            trivy_sha256=trivy_sha256, db_cache=db_cache,
            expected_db_metadata_sha256=expected_db_metadata_sha256,
            expected_db_sha256=expected_db_sha256,
            cancellation_check=cancellation_check,
            timeout_seconds=timeout_seconds)
    if (profile not in PROFILES or type(timeout_seconds) is not int
            or not 1 <= timeout_seconds <= MAX_SECONDS
            or type(expected_source_sha256) is not str
            or not _HEX.fullmatch(expected_source_sha256)
            or cancellation_check is not None and not callable(cancellation_check)
            or trivy_binary is not None or trivy_sha256 is not None
            or profile != "trivy_npm" and any(item is not None for item in
                (db_cache, expected_db_metadata_sha256, expected_db_sha256))
            or profile == "trivy_npm" and (
                db_cache is None or any(type(item) is not str or
                    not _HEX.fullmatch(item) for item in
                    (expected_db_metadata_sha256, expected_db_sha256)))):
        raise MultilangSourceDenied("Exact fixed profile, pins and finite deadline required")
    _check(isolation_check, cancellation_check)
    executable_sha = _binary_hash(binary, expected_executable_sha256)
    selected = _selected(root, profile, cancellation_check)
    manifest = {name: _sha(data) for name, data in selected.items()}
    manifest_sha = manifest_sha256(manifest)
    if manifest_sha != expected_source_sha256:
        raise MultilangSourceDenied("Approved source manifest differs from clean checkout")
    if profile == "trivy_npm":
        try:
            cache = _db_cache(db_cache)
            db_before = _db_state(cache)
            db_hashes = (expected_db_metadata_sha256, expected_db_sha256)
            _db_hashes(cache, db_hashes, lambda: _check(isolation_check, cancellation_check))
            metadata = json.loads((cache / "db/metadata.json").read_text(encoding="utf-8"))
            db_next_update = metadata["NextUpdate"]
        except (LocalStaticRuntimeFailed, OSError, ValueError, KeyError) as exc:
            category = (exc.failure_category
                        if isinstance(exc, LocalStaticRuntimeFailed)
                        else "advisory_database_unavailable")
            raise MultilangSourceDenied(
                "Current pinned offline Trivy DB required",
                failure_category=category) from exc
        if npm._db_deadline(db_next_update) <= datetime.now(timezone.utc):
            raise MultilangSourceDenied(
                "Offline Trivy DB expired",
                failure_category="advisory_database_expired")
        version = npm.VERSION
    else:
        version = web.VERSION
    deadline = time.monotonic() + timeout_seconds
    with tempfile.TemporaryDirectory(prefix="chosenbbh-multilang-") as temporary:
        workspace = Path(temporary).resolve()
        workspace.chmod(0o700)
        copied = workspace / "source"
        copied.mkdir(mode=0o700)
        for name, data in selected.items():
            destination = copied.joinpath(*name.split("/"))
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with _private_file(destination) as stream:
                stream.write(data)
        environment = (static_environment(workspace) if profile == "trivy_npm"
                       else semgrep_environment(workspace))
        version_output = workspace / "version.out"
        version_error = workspace / "version.err"
        status = _run_checked([str(binary), "--version"], directory=workspace,
            environment=environment, output=version_output, errors=version_error,
            deadline=min(deadline, time.monotonic() + 5), limit=256,
            isolation_check=isolation_check, cancellation_check=cancellation_check)
        try:
            actual = version_output.read_text(encoding="utf-8").strip()
        except UnicodeError as exc:
            raise MultilangSourceDenied("Scanner version output is invalid") from exc
        expected_output = "Version: " + version if profile == "trivy_npm" else version
        if status != 0 or actual != expected_output:
            raise MultilangSourceDenied("Scanner version differs from fixed profile")
        if profile == "trivy_npm":
            command = [str(binary), "fs", "--cache-dir", str(cache),
                "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
                "--skip-version-check", "--offline-scan", "--disable-telemetry",
                "--scanners", "vuln", "--pkg-types", "library", "--include-dev-deps",
                "--format", "json", "--quiet", "--no-progress",
                "--timeout", str(timeout_seconds) + "s", str(copied)]
            rule_sha = None
            limit = npm.MAX_REPORT_BYTES
        else:
            rules = web._RULES if profile == "semgrep_ts_php" else javascript._RULES
            rule_sha = web.RULE_SHA256 if profile == "semgrep_ts_php" else javascript.RULE_SHA256
            rule_path = workspace / "fixed-rules.yaml"
            with _private_file(rule_path) as stream:
                stream.write(rules)
            if _sha(rule_path.read_bytes()) != rule_sha:
                raise MultilangSourceDenied("Fixed Semgrep rules changed")
            command = [str(binary), "scan", "--config", str(rule_path), "--json",
                "--metrics=off", "--disable-version-check", "--no-git-ignore",
                "--no-rewrite-rule-ids", "--jobs=1", "--max-target-bytes=2000000",
                "--max-memory=512", "--timeout=5", "--timeout-threshold=1", "."]
            limit = web.MAX_REPORT_BYTES
        report_path = workspace / "report.json"
        error_path = workspace / "scan.err"
        status = _run_checked(command, directory=copied, environment=environment,
            output=report_path, errors=error_path, deadline=deadline, limit=limit,
            isolation_check=isolation_check, cancellation_check=cancellation_check)
        if status != 0:
            raise MultilangSourceDenied("Scanner did not complete fixed offline profile")
        report, raw = _read_report(report_path, limit)
        report_sha = _sha(raw)
        if profile == "trivy_npm":
            try:
                observations, affected = npm._report(report,
                    source_manifest=manifest, report_sha256=report_sha,
                    db_sha256=expected_db_sha256)
            except npm.NpmVulnerabilityDemoFailed as exc:
                raise MultilangSourceDenied("Trivy report differs from npm profile") from exc
        else:
            lines = {name: data.count(b"\n") + 1 for name, data in selected.items()}
            try:
                observations = (web._redacted_report(report, manifest, lines)
                    if profile == "semgrep_ts_php" else
                    javascript._observations(report, manifest, lines))
            except (web.WebSourceDemoFailed, javascript.ExpandedSourceDemoFailed) as exc:
                raise MultilangSourceDenied("Semgrep report lacks complete fixed-rule coverage") from exc
            if _sha(rule_path.read_bytes()) != rule_sha:
                raise MultilangSourceDenied("Fixed Semgrep rules changed")
        _check(isolation_check, cancellation_check)
        if _binary_hash(binary, expected_executable_sha256) != executable_sha:
            raise MultilangSourceDenied("Scanner executable changed during run")
        if source_digest(root, profile) != manifest_sha:
            raise MultilangSourceDenied("Owned checkout changed during run")
        if profile == "trivy_npm":
            try:
                if (_db_state(cache) != db_before or
                        _db_hashes(cache, db_hashes,
                            lambda: _check(isolation_check, cancellation_check)) != db_hashes):
                    raise MultilangSourceDenied("Offline DB changed during run")
            except (LocalStaticRuntimeFailed, OSError) as exc:
                category = (exc.failure_category
                            if isinstance(exc, LocalStaticRuntimeFailed)
                            else "advisory_database_unavailable")
                raise MultilangSourceDenied(
                    "Offline DB changed during run",
                    failure_category=category) from exc
    result = {"tool": "trivy" if profile == "trivy_npm" else "semgrep",
        "profile": profile, "tool_version": version,
        "binary_sha256": executable_sha, "source_commit": EXPECTED_COMMIT,
        "source_manifest": manifest, "source_sha256": manifest_sha,
        "report_sha256": report_sha, "covered_files": len(manifest),
        "suspected_count": len(observations), "observations": observations,
        "scanner_execution_performed": True,
        "validation_performed": False, "report_eligible": False,
        "submission_authorized": False, "live_target_scanned": False,
        "isolation_external_check_required": True}
    if profile == "trivy_npm":
        result.update(db_metadata_sha256=expected_db_metadata_sha256,
                      db_sha256=expected_db_sha256,
                      db_next_update_utc=db_next_update,
                      affected_package_version_count=affected)
    else:
        result["fixed_rule_sha256"] = rule_sha
    if len(json.dumps(result, separators=(",", ":"), ensure_ascii=True).encode()) > MAX_RESULT_BYTES:
        raise MultilangSourceDenied("Redacted scanner result exceeds byte bound")
    return result


def _run_aggregate(root: Path, *, binary: Path,
                   expected_executable_sha256: str,
                   expected_source_sha256: str,
                   isolation_check: Callable[[], bool],
                   trivy_binary: Path | None, trivy_sha256: str | None,
                   db_cache: Path | None,
                   expected_db_metadata_sha256: str | None,
                   expected_db_sha256: str | None,
                   cancellation_check, timeout_seconds: int) -> dict:
    if (type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_AGGREGATE_SECONDS
            or type(expected_source_sha256) is not str
            or not _HEX.fullmatch(expected_source_sha256)
            or not isinstance(trivy_binary, Path)
            or type(trivy_sha256) is not str or not _HEX.fullmatch(trivy_sha256)
            or db_cache is None
            or any(type(value) is not str or not _HEX.fullmatch(value) for value in
                   (expected_db_metadata_sha256, expected_db_sha256))
            or cancellation_check is not None and not callable(cancellation_check)):
        raise MultilangSourceDenied("Exact aggregate scanner, source, DB pins and deadline required")
    _check(isolation_check, cancellation_check)
    _require_git()
    try:
        all_files = source._capture(root, EXPECTED_COMMIT, EXPECTED_ORIGIN,
                                    cancellation_check)
    except source.SecretSourceDemoFailed as exc:
        raise MultilangSourceDenied("Exact clean owned Git checkout required") from exc
    full_manifest = {name: _sha(data) for name, data in all_files.items()}
    full_digest = manifest_sha256(full_manifest)
    if full_digest != expected_source_sha256:
        raise MultilangSourceDenied("Approved full source digest differs")
    deadline = time.monotonic() + timeout_seconds
    runs = []
    all_observations = []
    for kind in ("semgrep_ts_php", "semgrep_js", "trivy_npm"):
        _check(isolation_check, cancellation_check)
        remaining = int(deadline - time.monotonic())
        if remaining <= 0:
            raise MultilangSourceDenied("Aggregate scanner deadline exceeded")
        result = run_source_profile(root, profile=kind,
            binary=trivy_binary if kind == "trivy_npm" else binary,
            expected_executable_sha256=(trivy_sha256 if kind == "trivy_npm"
                                        else expected_executable_sha256),
            expected_source_sha256=source_digest(root, kind),
            isolation_check=isolation_check,
            db_cache=db_cache if kind == "trivy_npm" else None,
            expected_db_metadata_sha256=(expected_db_metadata_sha256
                                         if kind == "trivy_npm" else None),
            expected_db_sha256=(expected_db_sha256 if kind == "trivy_npm" else None),
            cancellation_check=cancellation_check,
            timeout_seconds=min(MAX_SECONDS, remaining))
        if source_digest(root, AGGREGATE_PROFILE) != full_digest:
            raise MultilangSourceDenied("Full owned checkout changed between profiles")
        runs.append({key: result[key] for key in
            ("profile", "tool", "tool_version", "binary_sha256",
             "source_sha256", "report_sha256", "covered_files", "suspected_count")})
        if kind == "trivy_npm":
            runs[-1].update(db_metadata_sha256=expected_db_metadata_sha256,
                            db_sha256=expected_db_sha256)
        else:
            runs[-1]["fixed_rule_sha256"] = result["fixed_rule_sha256"]
        for row in result["observations"]:
            source_hash = (row["source_sha256"] if kind != "trivy_npm" else
                           result["source_manifest"]["package-lock.json"])
            normalized = {"observation_id": row["observation_id"],
                "tool": result["tool"], "profile": kind,
                "rule_id": (row["rule_id"] if kind != "trivy_npm" else row["advisory_id"]),
                "component": row["component"], "source_sha256": source_hash,
                "evidence_sha256": row.get("evidence_sha256") or
                    _sha((row["observation_id"] + result["report_sha256"]).encode("ascii")),
                "status": "suspected", "validation_performed": False,
                "report_eligible": False, "submission_authorized": False}
            if kind == "trivy_npm":
                normalized["package_version_sha256"] = row["package_version_sha256"]
                normalized["severity_hypothesis"] = row["severity_hypothesis"]
            else:
                normalized["line"] = row["line"]
            all_observations.append(normalized)
        if len(all_observations) > 200:
            raise MultilangSourceDenied("Aggregate suspected observation count exceeded")
    _check(isolation_check, cancellation_check)
    if source_digest(root, AGGREGATE_PROFILE) != full_digest:
        raise MultilangSourceDenied("Full owned checkout changed after profiles")
    report_digest = _sha(json.dumps([run["report_sha256"] for run in runs],
                                   separators=(",", ":")).encode("ascii"))
    combined = {"tool": "multilang_source", "tool_version": "1",
        "profile": AGGREGATE_PROFILE, "source_commit": EXPECTED_COMMIT,
        "source_manifest": full_manifest, "source_sha256": full_digest,
        "report_sha256": report_digest, "runs": runs,
        "covered_files": sum(item["covered_files"] for item in runs),
        "suspected_count": len(all_observations),
        "observations": all_observations,
        "scanner_execution_performed": True,
        "validation_performed": False, "report_eligible": False,
        "submission_authorized": False, "live_target_scanned": False,
        "isolation_external_check_required": True}
    if len(json.dumps(combined, separators=(",", ":"), ensure_ascii=True).encode()) > MAX_RESULT_BYTES:
        raise MultilangSourceDenied("Redacted aggregate result exceeds byte bound")
    return combined
