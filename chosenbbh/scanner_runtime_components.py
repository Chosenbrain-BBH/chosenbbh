"""Built-in provider boundary for the persisted HackerOne scanner runtime.

This module deliberately does not load arbitrary deployment callback modules.
It constructs concrete owner-private current-source and report adapters from
protected references. Independent signed proof consumption is supported; no
verification result is invented and no scanner is launched during construction.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
from dataclasses import dataclass, field
from typing import Mapping

from .scanner_runtime import ScannerRuntimeConfigurationError


MANIFEST_ENV = "CHOSENBBH_SCANNER_RUNTIME_COMPONENTS_CONFIG"
REVIEW_MANIFEST_ENV = "CHOSENBBH_SCANNER_REVIEW_COMPONENTS_CONFIG"
MANIFEST_PROFILE = "chosenbbh_scanner_runtime_components_v1"
MAX_MANIFEST_BYTES = 32 * 1024

# These names mirror the constructors in scanner_runtime.py, server.py,
# scanner_workflow.py, scanner_verification_dispatch.py and the route store.
# They are intentionally categories, not user-supplied Python entrypoints.
_STORE_ROOTS = (
    "method_review", "scanner_grants", "job_origins", "job_runs",
    "tool_reports", "collector_archive", "submission_queue",
    "platform_routes", "report_drafts", "submission_approvals",
    "dispositions", "native_evidence", "independent_proofs",
    "submission_grants", "queue_receipts",
)
_TRUST_KEYS = (
    "method_review", "scanner_grants", "job_origins", "job_runs",
    "submission_approvals", "native_evidence", "submission_grants", "queue_receipts",
)


@dataclass(frozen=True)
class ScannerRuntimeCore:
    """Concrete package-owned stores built from protected path references."""

    owner_actor: dict
    method_review_store: object
    grant_authority: object
    origin_store: object
    job_run_store: object
    tool_report_store: object
    collector_archive: object
    submission_queue: object
    disposition_store: object
    native_evidence_handoff: object
    native_evidence_key: bytes = field(repr=False, compare=False)
    independent_proof_store: object
    independent_verifier_id: str
    independent_verifier_public_key: bytes = field(repr=False, compare=False)
    submission_credential: object
    load_current_opportunity: object
    authenticate_current_opportunity: object
    load_current_grant: object
    authenticate_current_grant: object
    load_current_policy_focus: object
    load_current_program_review: object
    authenticate_current_policy: object


def _read_key(path: Path, category: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode)
                    or before.st_uid != os.geteuid()
                    or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_nlink != 1 or before.st_size != 32):
                raise ValueError
            value = os.read(fd, 33)
            after = os.fstat(fd)
            if (len(value) != 32 or (before.st_dev, before.st_ino,
                    before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    != (after.st_dev, after.st_ino, after.st_size,
                        after.st_mtime_ns, after.st_ctime_ns)):
                raise ValueError
            return value
        finally:
            os.close(fd)
    except (OSError, ValueError):
        raise ScannerRuntimeConfigurationError(
            "Protected scanner trust key unavailable",
            missing_bindings=(category,)) from None


def _checked_private_root(value: object, category: str) -> Path:
    if type(value) is not str or not value:
        raise ScannerRuntimeConfigurationError(
            "Protected scanner store root unavailable",
            missing_bindings=(category,))
    path = Path(value)
    try:
        if (not path.is_absolute() or path.is_symlink()
                or path.resolve(strict=True) != path):
            raise ValueError
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise ValueError
        return path
    except (OSError, ValueError):
        raise ScannerRuntimeConfigurationError(
            "Protected scanner store root unavailable",
            missing_bindings=(category,)) from None


def build_scanner_runtime_core(engine, manifest: dict, *,
                               include_submission_credential: bool = True) -> ScannerRuntimeCore:
    """Build existing owner/policy/trust stores from an exact manifest.

    This is the package-owned half of the runtime graph. The independent raw
    verifier and route readback sources remain separate required bindings; the
    caller must not treat this partial core as worker readiness.
    """
    if (type(manifest) is not dict or engine is None
            or type(include_submission_credential) is not bool):
        raise ScannerRuntimeConfigurationError(
            "Current engine and protected manifest required",
            missing_bindings=("database.current_migrated_engine",
                              "manifest.owner_private_canonical_json_0600"))
    owner_id = manifest.get("owner_id")
    roots_value = manifest.get("private_roots")
    keys_value = manifest.get("trust_key_files")
    missing = []
    if type(owner_id) is not str or not owner_id:
        missing.append("owner_actor.id")
    if type(roots_value) is not dict:
        missing.extend(f"private_roots.{name}" for name in _STORE_ROOTS)
    if type(keys_value) is not dict:
        missing.extend(f"trust_key_files.{name}" for name in _TRUST_KEYS)
    if missing:
        raise ScannerRuntimeConfigurationError(
            "Protected scanner store references incomplete",
            missing_bindings=missing)

    roots = {name: _checked_private_root(roots_value.get(name),
        f"private_roots.{name}") for name in _STORE_ROOTS}
    if len({path.resolve() for path in roots.values()}) != len(roots):
        raise ScannerRuntimeConfigurationError(
            "Scanner stores require distinct private roots",
            missing_bindings=("private_roots.distinct_store_directories",))
    key_paths = {}
    for name in _TRUST_KEYS:
        raw_path = keys_value.get(name)
        if type(raw_path) is not str or not raw_path:
            raise ScannerRuntimeConfigurationError(
                "Protected scanner trust key unavailable",
                missing_bindings=(f"trust_key_files.{name}",))
        path = Path(raw_path)
        try:
            if (not path.is_absolute() or path.is_symlink()
                    or path.resolve(strict=True) != path):
                raise ValueError
        except (OSError, ValueError):
            raise ScannerRuntimeConfigurationError(
                "Protected scanner trust key unavailable",
                missing_bindings=(f"trust_key_files.{name}",))
        key_paths[name] = path
    if ({path.resolve(strict=True) for path in key_paths.values()}
            & {path.resolve(strict=True) for path in roots.values()}):
        raise ScannerRuntimeConfigurationError(
            "Scanner trust keys require separate private files",
            missing_bindings=("trust_key_files.separate_from_store_roots",))
    if len({path.resolve(strict=True) for path in key_paths.values()}) != len(key_paths):
        raise ScannerRuntimeConfigurationError(
            "Independent scanner trust keys required",
            missing_bindings=("trust_key_files.distinct_key_files",))
    keys = {name: _read_key(path, f"trust_key_files.{name}")
            for name, path in key_paths.items()}
    if len(set(keys.values())) != len(keys):
        raise ScannerRuntimeConfigurationError(
            "Independent scanner trust keys required",
            missing_bindings=("trust_key_files.distinct_32_byte_values",))

    verifier = manifest.get("independent_verifier")
    if type(verifier) is not dict:
        raise ScannerRuntimeConfigurationError(
            "Pinned independent verifier identity unavailable",
            missing_bindings=("independent_verifier.verifier_id",
                              "independent_verifier.public_key_file"))
    verifier_id = verifier.get("verifier_id")
    public_key_text = verifier.get("public_key_file")
    if type(verifier_id) is not str or not verifier_id:
        raise ScannerRuntimeConfigurationError(
            "Pinned independent verifier identity unavailable",
            missing_bindings=("independent_verifier.verifier_id",))
    if type(public_key_text) is not str or not public_key_text:
        raise ScannerRuntimeConfigurationError(
            "Pinned independent verifier public key unavailable",
            missing_bindings=("independent_verifier.public_key_file",))
    public_key_path = Path(public_key_text)
    try:
        if (not public_key_path.is_absolute() or public_key_path.is_symlink()
                or public_key_path.resolve(strict=True) != public_key_path):
            raise ValueError
    except (OSError, ValueError):
        raise ScannerRuntimeConfigurationError(
            "Pinned independent verifier public key unavailable",
            missing_bindings=("independent_verifier.public_key_file",)) from None
    if (public_key_path.resolve(strict=True) in
            ({path.resolve(strict=True) for path in roots.values()} |
             {path.resolve(strict=True) for path in key_paths.values()})):
        raise ScannerRuntimeConfigurationError(
            "Verifier public key must be a separate protected file",
            missing_bindings=("independent_verifier.public_key_file_separate",))
    verifier_public_key = _read_key(
        public_key_path, "independent_verifier.public_key_file")
    if verifier_public_key in set(keys.values()):
        raise ScannerRuntimeConfigurationError(
            "Verifier public key must not reuse a local trust key",
            missing_bindings=("independent_verifier.public_key_distinct",))

    from .scanner_hackerone_method_review_store import (
        PrivateHackerOneMethodReviewStore,
    )
    from .scanner_grant_authority import PrivateScannerGrantAuthority
    from .scanner_job_origin_store import HackerOneJobOriginStore
    from .scanner_hackerone_job_runs import PrivateHackerOneJobRunStore
    from .scanner_campaign_execution import PrivateToolReportStore
    from .scanner_collector_archive import ScannerCollectorArchive
    from .scanner_submission_queue import OfflineSubmissionQueue
    from .scanner_disposition_store import OfflineDispositionStore
    from .scanner_native_evidence_store import NativeEvidenceStore
    from .scanner_native_evidence_handoff import NativeEvidenceHandoff
    from .scanner_source_proof_store import SourceProofStore
    from .scanner_hackerone_current_review import (
        CurrentHackerOneProgramReviewReader,
    )
    from .scanner_hackerone_opportunity import (
        CurrentProgramOpportunity, read_current_hackerone_opportunity,
    )
    from .scanner_hackerone_policy_source import (
        HackerOnePolicyFocusHold, read_current_hackerone_policy_focus,
    )
    from .scanner_job_intake import TrustedScannerGrant

    actor = {"id": owner_id, "role": "owner"}
    method_store = PrivateHackerOneMethodReviewStore(
        engine, roots["method_review"], trust_key=keys["method_review"])
    grant_authority = PrivateScannerGrantAuthority(
        engine, roots["scanner_grants"], trust_key=keys["scanner_grants"],
        method_review_store=method_store)

    def load_opportunity(owner, platform, program, target):
        if owner != owner_id or platform != "hackerone":
            return None
        try:
            result = read_current_hackerone_opportunity(engine, actor,
                program, target,
                load_trusted_method_review=method_store.load,
                authenticate_trusted_method_review=method_store.authenticate)
        except Exception:
            return None
        return result if type(result) is CurrentProgramOpportunity else None

    def authenticate_opportunity(value):
        try:
            return load_opportunity(value.owner_id, value.platform,
                value.program_id, value.target_url) == value
        except Exception:
            return False

    def load_grant(owner, platform, program, target):
        if owner != owner_id or platform != "hackerone":
            return None
        try:
            return grant_authority.load(owner, platform, program, target)
        except Exception:
            return None

    def authenticate_grant(value):
        return (type(value) is TrustedScannerGrant
                and grant_authority.authenticate(value) is True)

    origin_store = HackerOneJobOriginStore(
        roots["job_origins"], trust_key=keys["job_origins"],
        load_current_opportunity=load_opportunity,
        authenticate_opportunity=authenticate_opportunity,
        load_trusted_scanner_grant=load_grant,
        authenticate_grant=authenticate_grant)

    submission_credential = None
    if include_submission_credential:
        from .scanner_hackerone_submitter import ScannerSubmissionCredential
        from .hackerone_transport import credential_metadata
        credential = manifest.get("hackerone_submission_credential")
        credential_missing = []
        if type(credential) is not dict:
            credential_missing.append(
                "hackerone_submission_credential.protected_file_and_metadata")
        else:
            for field in ("path", "credential_sha256",
                          "credential_identifier_sha256", "expected_reporter"):
                if type(credential.get(field)) is not str or not credential[field]:
                    credential_missing.append(
                        f"hackerone_submission_credential.{field}")
        if credential_missing:
            raise ScannerRuntimeConfigurationError(
                "Protected submission credential metadata incomplete",
                missing_bindings=credential_missing)
        credential_path = _checked_private_root_file(
            credential["path"], "hackerone_submission_credential.path")
        if credential_path in {path.resolve(strict=True) for path in roots.values()}:
            raise ScannerRuntimeConfigurationError(
                "Protected credential must be separate from scanner stores",
                missing_bindings=("hackerone_submission_credential.separate_from_stores",))
        if credential_path == public_key_path:
            raise ScannerRuntimeConfigurationError(
                "Verifier public key must be separate from submission credentials",
                missing_bindings=(
                    "independent_verifier.public_key_separate_from_credential",))
        try:
            actual = credential_metadata(credential_path)
        except Exception:
            raise ScannerRuntimeConfigurationError(
                "Protected submission credential unavailable",
                missing_bindings=("hackerone_submission_credential.current_metadata",)) from None
        if (actual.get("credential_sha256") != credential["credential_sha256"]
                or actual.get("credential_identifier_sha256") !=
                   credential["credential_identifier_sha256"]):
            raise ScannerRuntimeConfigurationError(
                "Protected submission credential metadata changed",
                missing_bindings=("hackerone_submission_credential.current_metadata",))
        submission_credential = ScannerSubmissionCredential(
            owner_id, credential_path, credential["credential_sha256"],
            credential["credential_identifier_sha256"],
            credential["expected_reporter"])

    tool_report_store = PrivateToolReportStore(roots["tool_reports"])
    collector_archive = ScannerCollectorArchive(roots["collector_archive"])
    submission_queue = OfflineSubmissionQueue(roots["submission_queue"])
    disposition_store = OfflineDispositionStore(roots["dispositions"])
    native_store = NativeEvidenceStore(roots["native_evidence"])
    current_review_reader = CurrentHackerOneProgramReviewReader(
        engine, actor, method_review_store=method_store,
        grant_authority=grant_authority, origin_root=roots["job_origins"],
        origin_key=keys["job_origins"])
    return ScannerRuntimeCore(
        owner_actor=actor,
        method_review_store=method_store,
        grant_authority=grant_authority,
        origin_store=origin_store,
        job_run_store=PrivateHackerOneJobRunStore(
            roots["job_runs"], trust_key=keys["job_runs"]),
        tool_report_store=tool_report_store,
        collector_archive=collector_archive,
        submission_queue=submission_queue,
        disposition_store=disposition_store,
        native_evidence_handoff=NativeEvidenceHandoff(native_store),
        native_evidence_key=keys["native_evidence"],
        independent_proof_store=SourceProofStore(
            roots["independent_proofs"],
            pinned_verifier_id=verifier_id,
            pinned_public_key=verifier_public_key),
        independent_verifier_id=verifier_id,
        independent_verifier_public_key=verifier_public_key,
        submission_credential=submission_credential,
        load_current_opportunity=load_opportunity,
        authenticate_current_opportunity=authenticate_opportunity,
        load_current_grant=load_grant,
        authenticate_current_grant=authenticate_grant,
        load_current_policy_focus=lambda opportunity:
            read_current_hackerone_policy_focus(engine, actor, opportunity,
                load_trusted_method_review=method_store.load,
                authenticate_trusted_method_review=method_store.authenticate),
        load_current_program_review=current_review_reader.load,
        authenticate_current_policy=current_review_reader.authenticate)


def _checked_private_root_file(value: object, category: str) -> Path:
    if type(value) is not str or not value:
        raise ScannerRuntimeConfigurationError(
            "Protected credential file unavailable", missing_bindings=(category,))
    path = Path(value)
    try:
        if (not path.is_absolute() or path.is_symlink()
                or path.resolve(strict=True) != path):
            raise ValueError
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or not 1 <= info.st_size <= 16 * 1024):
            raise ValueError
        return path
    except (OSError, ValueError):
        raise ScannerRuntimeConfigurationError(
            "Protected credential file unavailable", missing_bindings=(category,)) from None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _manifest(environ: Mapping[str, str], *,
              env_name: str = MANIFEST_ENV) -> tuple[dict | None, list[str]]:
    raw_path = environ.get(env_name)
    if type(raw_path) is not str or not raw_path:
        return None, [f"manifest.{env_name}"]
    path = Path(raw_path)
    try:
        if (not path.is_absolute() or path.is_symlink()
                or path.resolve(strict=True) != path):
            raise ValueError
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode)
                    or before.st_uid != os.geteuid()
                    or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_nlink != 1
                    or not 1 <= before.st_size <= MAX_MANIFEST_BYTES):
                raise ValueError
            raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
            after = os.fstat(fd)
            identity = lambda i: (i.st_dev, i.st_ino, i.st_size,
                                  i.st_mtime_ns, i.st_ctime_ns)
            if (len(raw) != before.st_size or identity(before) != identity(after)):
                raise ValueError
        finally:
            os.close(fd)
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                           parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()))
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False).encode("utf-8")
        if (type(value) is not dict or value.get("profile") != MANIFEST_PROFILE
                or canonical != raw):
            raise ValueError
        return value, []
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        return None, ["manifest.owner_private_canonical_json_0600"]


def _reference_missing(value: object, category: str, *,
                       kind: str = "directory") -> list[str]:
    if type(value) is not str or not value:
        return [category]
    path = Path(value)
    try:
        if not path.is_absolute() or path.is_symlink() or path.resolve(strict=True) != path:
            return [category]
        info = path.lstat()
        if info.st_uid != os.geteuid():
            return [category]
        if kind == "key":
            if (not stat.S_ISREG(info.st_mode)
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or info.st_size != 32):
                return [category]
        elif kind in {"secret_file", "capture_file"}:
            from .owned_client_side_auth import MAX_HTML_BYTES
            size_limit = MAX_HTML_BYTES if kind == "capture_file" else 16 * 1024
            if (not stat.S_ISREG(info.st_mode)
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or not 1 <= info.st_size <= size_limit):
                return [category]
        elif (kind != "directory" or not stat.S_ISDIR(info.st_mode)
              or info.st_mode & 0o077):
            return [category]
    except OSError:
        return [category]
    return []


def inspect_scanner_runtime_bindings(environ: Mapping[str, str] | None = None) -> dict:
    """Return redacted exact bindings that still prevent runtime construction."""
    values = os.environ if environ is None else environ
    manifest, missing = _manifest(values)
    if manifest is not None:
        owner_id = manifest.get("owner_id")
        if type(owner_id) is not str or not owner_id:
            missing.append("owner_actor.id")
        roots = manifest.get("private_roots")
        keys = manifest.get("trust_key_files")
        for name in _STORE_ROOTS:
            reference = roots.get(name) if type(roots) is dict else None
            missing.extend(_reference_missing(reference,
                f"private_roots.{name}"))
        for name in _TRUST_KEYS:
            reference = keys.get(name) if type(keys) is dict else None
            missing.extend(_reference_missing(reference,
                f"trust_key_files.{name}", kind="key"))
        valid_roots = [Path(roots[name]).resolve(strict=True)
            for name in _STORE_ROOTS if type(roots) is dict
            and not _reference_missing(roots.get(name),
                                       f"private_roots.{name}")]
        valid_keys = [Path(keys[name]).resolve(strict=True)
            for name in _TRUST_KEYS if type(keys) is dict
            and not _reference_missing(keys.get(name),
                                       f"trust_key_files.{name}", kind="key")]
        if len(valid_roots) == len(_STORE_ROOTS) and len(set(valid_roots)) != len(valid_roots):
            missing.append("private_roots.distinct_store_directories")
        if len(valid_keys) == len(_TRUST_KEYS) and len(set(valid_keys)) != len(valid_keys):
            missing.append("trust_key_files.distinct_key_files")
        if set(valid_roots) & set(valid_keys):
            missing.append("trust_key_files.separate_from_store_roots")
        credential = manifest.get("hackerone_submission_credential")
        if credential is not None:
            if type(credential) is not dict:
                missing.append(
                    "hackerone_submission_credential.protected_file_and_metadata")
                credential = None
        if type(credential) is dict:
            missing.extend(_reference_missing(credential.get("path"),
                "hackerone_submission_credential.path", kind="secret_file"))
            for field in ("credential_sha256", "credential_identifier_sha256",
                          "expected_reporter"):
                if type(credential.get(field)) is not str or not credential[field]:
                    missing.append(f"hackerone_submission_credential.{field}")
            credential_path = credential.get("path")
            if not _reference_missing(credential_path,
                    "hackerone_submission_credential.path", kind="secret_file"):
                credential_real = Path(credential_path).resolve(strict=True)
                if credential_real in set(valid_roots) | set(valid_keys):
                    missing.append(
                        "hackerone_submission_credential.separate_from_stores_and_keys")
        verifier = manifest.get("independent_verifier")
        if type(verifier) is not dict:
            missing.extend(("independent_verifier.verifier_id",
                            "independent_verifier.public_key_file"))
        else:
            verifier_id = verifier.get("verifier_id")
            if type(verifier_id) is not str or not verifier_id:
                missing.append("independent_verifier.verifier_id")
            key_text = verifier.get("public_key_file")
            key_missing = _reference_missing(key_text,
                "independent_verifier.public_key_file", kind="key")
            missing.extend(key_missing)
            if not key_missing:
                verifier_key_path = Path(key_text).resolve(strict=True)
                if verifier_key_path in set(valid_roots) | set(valid_keys):
                    missing.append(
                        "independent_verifier.public_key_file_separate")
                credential_path = (credential.get("path")
                    if type(credential) is dict else None)
                credential_missing = _reference_missing(credential_path,
                    "hackerone_submission_credential.path", kind="secret_file")
                if (not credential_missing and verifier_key_path ==
                        Path(credential_path).resolve(strict=True)):
                    missing.append(
                        "independent_verifier.public_key_separate_from_credential")

    missing.extend(_runtime_execution_missing(manifest))
    deduplicated = tuple(dict.fromkeys(missing))
    return {
        "state": "not_configured" if deduplicated else "configured",
        "provider": "chosenbbh.scanner_runtime_components",
        "missing_bindings": list(deduplicated),
        "workers_started": False,
    }


def load_scanner_runtime_components(engine):
    """Load the built-in provider or fail with exact protected binding names.

    Construction of the stores is intentionally gated on the complete graph.
    Returning placeholder callbacks would let startup claim readiness while
    the verifier or same-platform report path can never authenticate a result.
    """
    manifest, missing = _manifest(os.environ)
    if engine is None:
        missing.append("database.current_migrated_engine")
    if missing:
        raise ScannerRuntimeConfigurationError(
            "Scanner runtime requires exact protected source bindings",
            missing_bindings=missing)
    missing = _runtime_execution_missing(manifest)
    if missing:
        raise ScannerRuntimeConfigurationError(
            "Protected execution and independent proof configuration required",
            missing_bindings=missing)
    core = build_scanner_runtime_core(engine, manifest,
        include_submission_credential=(
            type(manifest.get("hackerone_submission_credential")) is dict))
    return _assemble_runtime_components(engine, core, manifest)


def load_scanner_review_components(engine):
    """Load authenticated report readers without submission credentials or workers."""
    manifest, missing = _manifest(os.environ, env_name=REVIEW_MANIFEST_ENV)
    if engine is None:
        missing.append("database.current_migrated_engine")
    if missing:
        raise ScannerRuntimeConfigurationError(
            "Scanner review requires exact protected source bindings",
            missing_bindings=missing)
    missing = _runtime_execution_missing(manifest, review_only=True)
    if missing:
        raise ScannerRuntimeConfigurationError(
            "Protected current-source and independent proof configuration required",
            missing_bindings=missing)
    core = build_scanner_runtime_core(
        engine, manifest, include_submission_credential=False)
    return _assemble_runtime_components(engine, core, manifest, review_only=True)


def _runtime_execution_missing(manifest, *, review_only=False):
    """Check concrete protected references; never substitute callback names."""
    if type(manifest) is not dict:
        return ["independent_verifier.controlled_web.protected_configuration"]
    missing = []
    verifier = manifest.get("independent_verifier", {})
    web = verifier.get("controlled_web") if type(verifier) is dict else None
    if type(web) is not dict:
        missing.append("independent_verifier.controlled_web.protected_configuration")
    else:
        for name in ("proof_root", "capture_root", "nonce_root"):
            missing.extend(_reference_missing(web.get(name),
                "independent_verifier.controlled_web." + name))
        owner_reference = web.get("owner_public_key_file")
        missing.extend(_reference_missing(owner_reference,
            "independent_verifier.controlled_web.owner_public_key_file", kind="key"))
        private_roots = manifest.get("private_roots", {})
        combined_roots = ([value for value in private_roots.values() if type(value) is str]
            if type(private_roots) is dict else [])
        combined_roots.extend(web.get(name) for name in ("proof_root", "capture_root", "nonce_root")
                              if type(web.get(name)) is str)
        if len(set(combined_roots)) != len(combined_roots):
            missing.append("independent_verifier.controlled_web.distinct_roots")
        key_files = manifest.get("trust_key_files", {})
        other_keys = list(key_files.values()) if type(key_files) is dict else []
        other_keys.append(verifier.get("public_key_file"))
        if not review_only:
            credential = manifest.get("hackerone_submission_credential", {})
            if type(credential) is dict:
                other_keys.append(credential.get("path"))
        if type(owner_reference) is str and owner_reference in other_keys:
            missing.append("independent_verifier.controlled_web.separate_owner_key_file")
    captures = manifest.get("captured_pages", {})
    if (type(captures) is not dict or len(captures) > 100
            or any(type(target) is not str or not target.startswith("https://")
                   for target in captures)):
        missing.append("captured_pages.bounded_exact_target_map")
    else:
        for path in captures.values():
            missing.extend(_reference_missing(path,
                "captured_pages.protected_capture_file", kind="capture_file"))
        # The network web stage runs the same pinned JavaScript parser even
        # when no captured-page file is configured. Diagnose the missing
        # dependency before a reserved stage becomes an uncertain failure.
        if not review_only and (captures or manifest.get("network_enabled") is True):
            import importlib.util
            for module in ("tree_sitter", "tree_sitter_javascript"):
                if importlib.util.find_spec(module) is None:
                    missing.append("web_scanner.parser_dependency." + module)
    if type(manifest.get("network_enabled", False)) is not bool:
        missing.append("network_enabled.explicit_boolean")
    return missing


def _assemble_runtime_components(engine, core, manifest, *, review_only=False):
    from .scanner_runtime import ScannerRuntimeComponents, ScannerReviewComponents
    from .scanner_runtime_execution import RuntimeExecutionBindings
    from .scanner_runtime_verifier import RuntimeControlledWebVerifier
    from .scanner_runtime_routes import build_runtime_routes
    from .scanner_hackerone_job_seeker import completed_hackerone_job_authenticator

    roots = {name: _checked_private_root(value, "private_roots." + name)
             for name, value in manifest["private_roots"].items() if name in _STORE_ROOTS}
    keys = {name: _read_key(Path(manifest["trust_key_files"][name]),
             "trust_key_files." + name) for name in _TRUST_KEYS}
    web = manifest["independent_verifier"]["controlled_web"]
    web_roots = {name: _checked_private_root(web[name],
        "independent_verifier.controlled_web." + name)
        for name in ("proof_root", "capture_root", "nonce_root")}
    owner_public_key = _read_key(Path(web["owner_public_key_file"]),
        "independent_verifier.controlled_web.owner_public_key_file")
    all_roots = tuple(roots.values()) + tuple(web_roots.values())
    if len(set(all_roots)) != len(all_roots):
        raise ScannerRuntimeConfigurationError("Independent proof stores must be distinct",
            missing_bindings=("independent_verifier.controlled_web.distinct_roots",))
    if owner_public_key == core.independent_verifier_public_key or owner_public_key in keys.values():
        raise ScannerRuntimeConfigurationError("Owner and independent verifier keys must differ",
            missing_bindings=("independent_verifier.controlled_web.distinct_owner_key",))
    verifier = RuntimeControlledWebVerifier(**web_roots,
        owner_public_key=owner_public_key,
        verifier_public_key=core.independent_verifier_public_key,
        verifier_id=core.independent_verifier_id,
        require_consumed_nonce=review_only)
    execution = RuntimeExecutionBindings(engine, core,
        origin_root=roots["job_origins"], origin_key=keys["job_origins"],
        captured_pages={target: Path(path) for target, path in manifest.get("captured_pages", {}).items()},
        network_enabled=manifest.get("network_enabled", False))
    execution.verifier = verifier

    def dispatcher_for_binding(job, binding):
        dispatcher = verifier.dispatcher_factory(job)
        if dispatcher.binding != binding:
            raise ScannerRuntimeConfigurationError("Current verifier binding differs")
        return dispatcher

    routes = build_runtime_routes(core,
        load_current_job=execution.load_current_job,
        load_current_plan=execution.load_current_plan,
        dispatcher_factory=dispatcher_for_binding,
        grant_root=roots["submission_grants"], grant_key=keys["submission_grants"],
        queue_receipt_root=roots["queue_receipts"], queue_receipt_key=keys["queue_receipts"],
        route_root=roots["platform_routes"])
    authenticate_completed_job = completed_hackerone_job_authenticator(engine,
        core.owner_actor["id"], method_review_store=core.method_review_store,
        grant_authority=core.grant_authority, origin_root=roots["job_origins"],
        origin_key=keys["job_origins"], run_store=core.job_run_store)
    if review_only:
        return ScannerReviewComponents(
            owner_actor=core.owner_actor,
            route_store=routes.route_store,
            submission_queue=core.submission_queue,
            draft_root=roots["report_drafts"],
            authenticate_current_sources=routes.authenticate_current_sources,
            authenticate_completed_job=authenticate_completed_job,
            method_review_store=core.method_review_store,
            grant_authority=core.grant_authority,
            origin_root=roots["job_origins"],
            origin_key=keys["job_origins"],
            run_store=core.job_run_store)
    workflow = {
        "admit_stage": execution.admit_stage,
        "admit_network_stage": execution.admit_network_stage,
        "runners": {"captured_web_page": execution.run_capture},
        "report_store": core.tool_report_store,
        "checkpoint": execution.checkpoint,
        "discard_rejected": execution.require_disposition_store,
        "quarantine_unresolved": execution.require_disposition_store,
        "submission_queue": core.submission_queue,
        "prepare_submission": routes.prepare_submission,
        "disposition_store": core.disposition_store,
        "collector_archive": core.collector_archive,
        "queue_receipt_store": routes.queue_receipt_store,
        "prepare_source_verification": verifier.prepare_source_verification,
        "prepare_verification_bundle": verifier.prepare_verification_bundle,
        "native_evidence_handoff": core.native_evidence_handoff,
        "native_evidence_key": core.native_evidence_key,
        "native_evidence_lease_factory": verifier.native_evidence_lease_factory,
        "native_evidence_verifier_id": core.independent_verifier_id,
        "authorize_native_evidence_verifier": verifier.authorize_native_evidence_verifier,
        "verify_candidate_with_native_evidence": verifier.verify_candidate_with_native_evidence,
    }
    arguments = {
        "method_review_store": core.method_review_store,
        "grant_authority": core.grant_authority,
        "origin_root": roots["job_origins"], "origin_key": keys["job_origins"],
        "run_store": core.job_run_store,
        "artifacts": (), "workflow_arguments": workflow,
        "trusted_attestations": execution.trusted_attestations,
        "installed_tools": execution.installed_tools,
        "verification_dispatcher_factory": verifier.dispatcher_factory,
        "load_current_program_review": core.load_current_program_review,
        "authenticate_current_policy": core.authenticate_current_policy,
    }
    return ScannerRuntimeComponents(owner_actor=core.owner_actor,
        route_store=routes.route_store, submission_queue=core.submission_queue,
        draft_root=roots["report_drafts"],
        authenticate_current_sources=routes.authenticate_current_sources,
        authenticate_completed_job=authenticate_completed_job,
        approval_root=roots["submission_approvals"], approval_key=keys["submission_approvals"],
        submission_credentials=(
            {core.owner_actor["id"]: core.submission_credential}
            if core.submission_credential is not None else {}),
        job_worker_arguments=arguments)
