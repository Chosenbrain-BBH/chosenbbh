"""Durable, owner-approved jobs for bounded *local* scanner profiles.

This queue does not discover targets or collect program policies. An operator
must bind exact owned bytes, an existing tool executable and an expiry before
enqueuing. Scanner observations are saved as suspected leads only; neither
validation nor report submission follows from a completed job.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time
import uuid

from sqlalchemy import insert, or_, select, text, update

from .accounts import AccessDenied, audit
from .database import (scanner_approvals as approvals, scanner_jobs as jobs, records,
    users, operation_controls as controls, system_controls, run_quotas as quotas,
    research_jobs, validation_jobs, configuration_jobs, source_analysis_jobs,
    source_model_jobs)
from .jobs import JobStopped
from .migrations import require_current
from .persistence import conflict_insert
from .policy import PolicyDenied
from .research import RepositoryGrant, capture_repository
from .tool_adapters.code_binary import manifest_sha256
from .tool_adapters.local_static_runtime import LocalStaticRunGrant, run_local_static
from .tool_adapters.semgrep_runtime import run_semgrep
from .tool_adapters.contract_runtime import ContractRunGrant, run_slither
from .tool_adapters.local_contract_tests_runtime import (
    LocalContractTestGrant, run_local_contract_test)


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_VERSIONS = {"semgrep": "1.181.0", "checkov": "3.3.29",
             "gitleaks": "8.30.1", "trivy": "0.76.0", "slither": "0.11.6",
             "forge": "1.8.5", "echidna": "2.3.3", "zap": "2.17.0",
             "nmap": "7.992", "sql_lexical_review": "2",
             "multilang_source": "1",
             "source_suite": "2"}
_MULTILANG_PROFILE = "amcyberworld_offline_source_v1"
_GENERAL_SOURCE_PROFILE = "offline_source_suite_v2"
# Reviewed local macOS test installations. Linux image pins are a separate
# contract and must not inherit these host-specific launcher/runtime digests.
_GENERAL_SEMGREP_LAUNCHER_SHA256 = "35c611b5d29acdaceb61948dfc06673c50b3001395d4a63721a6446764d3ab45"
_GENERAL_SEMGREP_ENVIRONMENT_SHA256 = "e3dc8954581fa1be57b328447e3e85dad41246952f0a0c82bcf06e37107f8a6d"
_GENERAL_TRIVY_BINARY_SHA256 = "6b2f54b179c68f329370836a1e116aab7b7effa1bcfa3cd1e57fb28af550ecc2"
_GENERAL_CHECKOV_LAUNCHER_SHA256 = "bedfa253aa2e5789205bee3ea047f6abbb37ef9ff1f75456feb02910d52534cb"
_GENERAL_CHECKOV_ENVIRONMENT_SHA256 = "2c6662b384dbc81ee1eea6651e850bb2d98d00121223591cc197a115c66a51db"
_MULTILANG_KEYS = frozenset({
    "kind", "source_commit", "source_inventory_sha256",
    "trivy_executable_path", "trivy_executable_sha256", "db_cache_path",
    "db_metadata_sha256", "db_sha256",
})
_GENERAL_SOURCE_KEYS = frozenset({
    "kind", "fixed_rule_sha256", "semgrep_environment_sha256",
    "trivy_executable_path", "trivy_executable_sha256",
    "db_cache_path", "db_metadata_sha256", "db_sha256",
    "gitleaks_executable_path", "gitleaks_executable_sha256",
    "gitleaks_config_sha256", "checkov_executable_path",
    "checkov_executable_sha256", "checkov_environment_sha256",
})
_BOARD_SOURCE_EXTRA_KEYS = frozenset({"board_binding"})
_MAX_RESULT_BYTES = 512 * 1024
_MAX_BINARY_BYTES = 512 * 1024 * 1024
_MAX_SECONDS = 60
_MAX_MULTILANG_SECONDS = 180
_MAX_SOURCE_SUITE_SECONDS = 360
_RESTRICTED_POSTGRES_ROLE = "chosenbbh_scanner"
_SCANNER_FAILURE_CODES = {
    "advisory_database_expired": "scanner_advisory_database_expired",
    "advisory_database_unavailable": "scanner_advisory_database_unavailable",
}


def _scanner_failure_code(error: BaseException) -> str:
    """Expose stable dependency readiness failures without leaking details."""
    category = getattr(error, "failure_category", None)
    return (_SCANNER_FAILURE_CODES.get(category, "scanner_failed_or_unavailable")
            if type(category) is str else "scanner_failed_or_unavailable")


class _ExactClaimUnavailable(Exception):
    """Roll back every gate/quota write when an exact job cannot be claimed."""


def _database_claim_consumes_quota(conn) -> bool:
    """Only the exact restricted role has a claim trigger that charges quota."""
    return (conn.dialect.name == "postgresql" and
            conn.execute(text("SELECT current_user")).scalar_one() ==
            _RESTRICTED_POSTGRES_ROLE)


def _host_can_run(tool: str) -> bool:
    """Leave jobs for a worker with the tool's required host isolation."""
    return tool in _VERSIONS and (tool not in {"slither", "forge", "echidna", "zap", "nmap",
                                             "multilang_source", "source_suite"}
                                  or sys.platform == "darwin")


def _suite_board_binding_ok(*, program_id: str, policy_reference: str,
                            policy_sha256: str, source_path: Path,
                            source_sha256: str, profile: dict) -> bool:
    """Keep the simulated board's v2 grant distinct from a fixture grant."""
    from .bounty_lab_queue_bridge import (
        BOARD_SUITE_BINDING, MANIFEST_SHA256, POLICY_REFERENCE, PROGRAM_ID,
        SOURCE_MANIFEST_SHA256,
    )
    if type(profile) is not dict:
        return False
    if program_id != PROGRAM_ID:
        return set(profile) == _GENERAL_SOURCE_KEYS
    binding = profile.get("board_binding")
    return (set(profile) == _GENERAL_SOURCE_KEYS | _BOARD_SOURCE_EXTRA_KEYS
            and type(binding) is dict and set(binding) == set(BOARD_SUITE_BINDING)
            and binding == BOARD_SUITE_BINDING
            and type(binding["max_runtime_seconds"]) is int
            and type(binding["max_result_bytes"]) is int
            and type(binding["external_target_requests"]) is int
            and type(binding["max_new_spend_usd"]) is int
            and policy_reference == POLICY_REFERENCE
            and policy_sha256 == MANIFEST_SHA256
            and source_sha256 == SOURCE_MANIFEST_SHA256
            and isinstance(source_path, Path)
            and source_path.parts[-2:] == (".local", "amcyberworld-readonly-audit"))


def _utc(value: int) -> datetime:
    return datetime.fromtimestamp(value, timezone.utc)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def _binding(row) -> str:
    return _digest({key: row[key] for key in (
        "owner_id", "approved_by", "program_id", "policy_reference",
        "policy_sha256", "policy_collected_at", "policy_expires_at",
        "source_path", "source_sha256", "tool", "expected_version",
        "expected_executable_path", "expected_executable_sha256", "expires_at",
        "retained_until", "profile", "created_at")})


def _exact_queued_job_binding(job, approval) -> dict:
    """Identity checked both before claim and immediately before tool launch.

    The approval's binding digest includes its full fixed local profile. This
    projection intentionally excludes mutable lease and scheduling fields.
    """
    return {"job_id": job["id"], "owner_id": job["owner_id"],
        "approval_id": job["approval_id"],
        "program_id": approval["program_id"],
        "policy_reference": approval["policy_reference"],
        "policy_sha256": approval["policy_sha256"],
        "policy_collected_at": approval["policy_collected_at"],
        "policy_expires_at": approval["policy_expires_at"],
        "source_path": approval["source_path"],
        "source_sha256": approval["source_sha256"],
        "tool": approval["tool"],
        "expected_version": approval["expected_version"],
        "expected_executable_path": approval["expected_executable_path"],
        "expected_executable_sha256": approval["expected_executable_sha256"],
        "expires_at": approval["expires_at"],
        "retained_until": approval["retained_until"],
        "profile_sha256": _digest(approval["profile"]),
        "approval_binding_sha256": approval["binding_sha256"]}


def _binary_digest(path: Path) -> str:
    if (not isinstance(path, Path) or not path.is_absolute() or path.is_symlink()
            or any(part in {".", ".."} for part in path.parts)):
        raise PolicyDenied("Exact installed scanner path required")
    try:
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111
                or not 0 < before.st_size <= _MAX_BINARY_BYTES):
            raise PolicyDenied("Installed scanner is unavailable")
        marker = (before.st_dev, before.st_ino, before.st_mode, before.st_size,
                  before.st_mtime_ns, before.st_ctime_ns)
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if marker != (opened.st_dev, opened.st_ino, opened.st_mode,
                          opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns):
                raise PolicyDenied("Installed scanner changed")
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
        current = path.lstat()
        for info in (after, current):
            if marker != (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                          info.st_mtime_ns, info.st_ctime_ns):
                raise PolicyDenied("Installed scanner changed")
        return digest.hexdigest()
    except OSError as exc:
        raise PolicyDenied("Installed scanner is unavailable") from exc


def _trivy_cache_hashes(cache: Path) -> tuple[str, str]:
    """Bind offline DB bytes; reuse a recent digest only for unchanged inodes."""
    try:
        exact = cache.resolve(strict=True) == cache
    except OSError as exc:
        raise PolicyDenied("Offline Trivy database is unavailable") from exc
    if not cache.is_absolute() or cache.is_symlink() or not exact:
        raise PolicyDenied("Exact unaliased offline Trivy database required")
    markers = []
    for relative, limit in (("db/metadata.json", 65_536),
                            ("db/trivy.db", 3_000_000_000)):
        try:
            info = (cache / relative).lstat()
        except OSError as exc:
            raise PolicyDenied("Offline Trivy database is unavailable") from exc
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= limit):
            raise PolicyDenied("Offline Trivy database is incomplete")
        markers.append((info.st_dev, info.st_ino, info.st_size,
                        info.st_mtime_ns, info.st_ctime_ns))
    # A scan calls the lease checkpoint for every captured file and DB chunk.
    # Rehashing a multi-GB DB at each checkpoint makes bounded jobs unusable.
    # ctime/inode/size/mtime must remain identical, and the digest is refreshed
    # at least once per minute even if metadata does not change.
    hashes = _trivy_hashes_for_markers(str(cache), tuple(markers),
                                       int(time.monotonic() // 60))
    for relative, marker in zip(("db/metadata.json", "db/trivy.db"), markers):
        try:
            info = (cache / relative).lstat()
        except OSError as exc:
            raise PolicyDenied("Offline Trivy database is unavailable") from exc
        if marker != (info.st_dev, info.st_ino, info.st_size,
                      info.st_mtime_ns, info.st_ctime_ns):
            raise PolicyDenied("Offline Trivy database changed")
    return hashes


@lru_cache(maxsize=8)
def _trivy_hashes_for_markers(cache_name: str, markers: tuple, _minute: int) -> tuple[str, str]:
    cache = Path(cache_name)
    hashes = []
    for (relative, limit), marker in zip((("db/metadata.json", 65_536),
                                          ("db/trivy.db", 3_000_000_000)), markers):
        path = cache / relative
        try:
            before = path.lstat()
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or not 0 < before.st_size <= limit):
                raise PolicyDenied("Offline Trivy database is incomplete")
            if marker != (before.st_dev, before.st_ino, before.st_size,
                          before.st_mtime_ns, before.st_ctime_ns):
                raise PolicyDenied("Offline Trivy database changed")
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                if marker != (opened.st_dev, opened.st_ino, opened.st_size,
                              opened.st_mtime_ns, opened.st_ctime_ns):
                    raise PolicyDenied("Offline Trivy database changed")
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
            current = path.lstat()
            for info in (after, current):
                if marker != (info.st_dev, info.st_ino, info.st_size,
                              info.st_mtime_ns, info.st_ctime_ns):
                    raise PolicyDenied("Offline Trivy database changed")
            hashes.append(digest.hexdigest())
        except OSError as exc:
            raise PolicyDenied("Offline Trivy database is unavailable") from exc
    return tuple(hashes)


def _source_digest(row) -> str:
    path = Path(row["source_path"])
    tool = row["tool"]
    if tool == "multilang_source":
        from .multilang_source_runtime import MultilangSourceDenied, source_digest
        profile = row["profile"]
        if type(profile) is not dict or profile.get("kind") != _MULTILANG_PROFILE:
            raise PolicyDenied("Exact offline source profile required")
        try:
            return source_digest(path, _MULTILANG_PROFILE)
        except MultilangSourceDenied as exc:
            raise PolicyDenied("Pinned offline source checkout unavailable") from exc
    if tool == "source_suite":
        from .tool_adapters.general_semgrep_runtime import (
            GeneralSemgrepFailed, source_manifest_digest)
        try:
            return source_manifest_digest(path)
        except GeneralSemgrepFailed as exc:
            raise PolicyDenied("Bounded offline source tree unavailable") from exc
    if tool == "sql_lexical_review":
        from .tool_adapters.general_semgrep_runtime import (
            GeneralSemgrepFailed, source_manifest_digest)
        try:
            return source_manifest_digest(path)
        except GeneralSemgrepFailed as exc:
            raise PolicyDenied("Bounded offline SQL source tree unavailable") from exc
    if tool == "semgrep":
        grant = RepositoryGrant(row["owner_id"], row["program_id"], path,
            row["policy_reference"], _utc(row["expires_at"]), True)
        sources, _ = capture_repository(grant, row["owner_id"], row["program_id"])
        return manifest_sha256({name: hashlib.sha256(data).hexdigest()
                                for name, data in sources.items()})
    from .tool_adapters import config_cloud
    if path.name not in ({"Dockerfile"} if tool == "checkov" else
                         {"requirements.txt"} if tool == "trivy" else
                         {"owned-zap-fixture.html"} if tool == "zap" else
                         {"owned-nmap-fixture.txt"} if tool == "nmap" else
                         {path.name}):
        raise PolicyDenied("Scanner source name differs from its fixed profile")
    content, _ = config_cloud._read_exact(path, row["source_sha256"],
        250_000 if tool in {"slither", "forge", "echidna"} else 2_000_000)
    return hashlib.sha256(content).hexdigest()


@dataclass(frozen=True)
class ScannerApproval:
    owner_id: str
    program_id: str
    policy_reference: str
    policy_sha256: str
    policy_collected_at: datetime
    policy_expires_at: datetime
    source_path: Path
    source_sha256: str
    tool: str
    expected_version: str
    executable_path: Path
    executable_sha256: str
    expires_at: datetime
    retained_until: datetime
    profile: dict

    def validate(self):
        now = _utc_now()
        if (self.tool not in _VERSIONS or self.expected_version != _VERSIONS[self.tool]
                or type(self.profile) is not dict
                or not isinstance(self.source_path, Path) or not self.source_path.is_absolute()
                or not isinstance(self.executable_path, Path) or not self.executable_path.is_absolute()
                or type(self.policy_sha256) is not str or not _HEX.fullmatch(self.policy_sha256)
                or type(self.source_sha256) is not str or not _HEX.fullmatch(self.source_sha256)
                or type(self.executable_sha256) is not str or not _HEX.fullmatch(self.executable_sha256)):
            raise PolicyDenied("Exact supported local scanner approval required")
        for value, limit in ((self.owner_id, 36), (self.program_id, 200),
                             (self.policy_reference, 2000)):
            if type(value) is not str or not 1 <= len(value.strip()) <= limit or "\x00" in value:
                raise PolicyDenied("Bounded owner and policy provenance required")
        if self.tool == "semgrep" and not re.fullmatch(r"[A-Za-z0-9_.:/@+\-]{1,200}",
                                                       self.policy_reference):
            raise PolicyDenied("Semgrep policy reference must be a stable token")
        for date in (self.policy_collected_at, self.policy_expires_at,
                     self.expires_at, self.retained_until):
            if not isinstance(date, datetime) or date.tzinfo is None:
                raise PolicyDenied("Timezone-aware scanner policy required")
        if not (self.policy_collected_at <= now < self.retained_until
                <= self.expires_at <= self.policy_expires_at):
            raise PolicyDenied("Current scanner policy and finite retention required")
        profile = ({"framework": "dockerfile"} if self.tool == "checkov" else
                   {"kind": "owned_loopback_fixture", "max_requests": 12}
                   if self.tool == "zap" else
                   {"kind": "owned_loopback_fixture", "max_ports": 2}
                   if self.tool == "nmap" else
                   {key: self.profile.get(key) for key in
                    ("db_cache_path", "db_metadata_sha256", "db_sha256")}
                   if self.tool == "trivy" else self.profile
                   if self.tool in {"slither", "forge", "echidna", "multilang_source",
                                    "source_suite", "sql_lexical_review"}
                   else {})
        if self.profile != profile:
            raise PolicyDenied("Scanner arguments differ from the fixed local profile")
        if self.tool == "multilang_source":
            details = self.profile
            if (self.program_id != "amcyberworld-source-demo"
                    or self.policy_reference != "lab://amcyberworld/source-demo-v1"
                    or set(details) != _MULTILANG_KEYS
                    or details["kind"] != _MULTILANG_PROFILE
                    or type(details["source_commit"]) is not str
                    or not re.fullmatch(r"[0-9a-f]{40}", details["source_commit"])
                    or any(type(details[key]) is not str or not _HEX.fullmatch(details[key])
                           for key in ("source_inventory_sha256",
                                       "trivy_executable_sha256",
                                       "db_metadata_sha256", "db_sha256"))
                    or type(details["trivy_executable_path"]) is not str
                    or not Path(details["trivy_executable_path"]).is_absolute()
                    or type(details["db_cache_path"]) is not str
                    or not Path(details["db_cache_path"]).is_absolute()
                    or _binary_digest(Path(details["trivy_executable_path"])) !=
                       details["trivy_executable_sha256"]
                    or _trivy_cache_hashes(Path(details["db_cache_path"])) !=
                       (details["db_metadata_sha256"], details["db_sha256"])):
                raise PolicyDenied("Pinned offline multi-language source inputs required")
        if self.tool == "source_suite":
            from .tool_adapters.general_semgrep_runtime import RULE_SHA256
            from .tool_adapters.python_tool_environment import attest_semgrep_environment
            from .tool_adapters.local_static_runtime import GITLEAKS_CONFIG_SHA256
            from .tool_adapters.secret_source_demo import PINNED_BINARY_SHA256
            from .tool_adapters.general_iac_runtime import checkov_environment_sha256
            details = self.profile
            if (sys.platform != "darwin"
                    or self.executable_sha256 != _GENERAL_SEMGREP_LAUNCHER_SHA256
                    or not _suite_board_binding_ok(
                        program_id=self.program_id,
                        policy_reference=self.policy_reference,
                        policy_sha256=self.policy_sha256,
                        source_path=self.source_path,
                        source_sha256=self.source_sha256, profile=details)
                    or details.get("kind") != _GENERAL_SOURCE_PROFILE
                    or details.get("fixed_rule_sha256") != RULE_SHA256
                    or details.get("semgrep_environment_sha256") !=
                       _GENERAL_SEMGREP_ENVIRONMENT_SHA256
                    or details.get("gitleaks_config_sha256") != GITLEAKS_CONFIG_SHA256
                    or details.get("gitleaks_executable_sha256") != PINNED_BINARY_SHA256
                    or details.get("trivy_executable_sha256") != _GENERAL_TRIVY_BINARY_SHA256
                    or details.get("checkov_executable_sha256") !=
                       _GENERAL_CHECKOV_LAUNCHER_SHA256
                    or details.get("checkov_environment_sha256") !=
                       _GENERAL_CHECKOV_ENVIRONMENT_SHA256
                    or type(details.get("trivy_executable_path")) is not str
                    or not Path(details["trivy_executable_path"]).is_absolute()
                    or type(details.get("db_cache_path")) is not str
                    or not Path(details["db_cache_path"]).is_absolute()
                    or type(details.get("gitleaks_executable_path")) is not str
                    or not Path(details["gitleaks_executable_path"]).is_absolute()
                    or type(details.get("checkov_executable_path")) is not str
                    or not Path(details["checkov_executable_path"]).is_absolute()
                    or any(type(details.get(key)) is not str
                           or not _HEX.fullmatch(details[key])
                           for key in ("trivy_executable_sha256",
                                       "db_metadata_sha256", "db_sha256",
                                       "checkov_executable_sha256",
                                       "checkov_environment_sha256"))
                    or _binary_digest(Path(details["trivy_executable_path"])) !=
                       details["trivy_executable_sha256"]
                    or _binary_digest(Path(details["gitleaks_executable_path"])) !=
                       details["gitleaks_executable_sha256"]
                    or _binary_digest(Path(details["checkov_executable_path"])) !=
                       details["checkov_executable_sha256"]
                    or attest_semgrep_environment(self.executable_path,
                        expected_sha256=details["semgrep_environment_sha256"])
                       ["launcher_sha256"] != self.executable_sha256
                    or checkov_environment_sha256(
                        Path(details["checkov_executable_path"])) !=
                       details["checkov_environment_sha256"]
                    or _trivy_cache_hashes(Path(details["db_cache_path"])) !=
                       (details["db_metadata_sha256"], details["db_sha256"])):
                raise PolicyDenied("Pinned offline source suite inputs required")
        if self.tool == "sql_lexical_review":
            from .scanner_campaign_execution import sql_stage_attestation_sha256
            if (set(self.profile) != {"runtime_attestation_sha256"}
                    or self.profile["runtime_attestation_sha256"] !=
                       sql_stage_attestation_sha256()):
                raise PolicyDenied("Pinned offline SQL reviewer required")
        if self.tool == "zap":
            from scripts.install_zap_local import (DEST, VERSION, ZapLocalError,
                load_manifest, _verify_install)
            if (sys.platform != "darwin"
                    or self.executable_path != DEST / f"ZAP_{VERSION}" / "zap.sh"
                    or self.source_path.name != "owned-zap-fixture.html"):
                raise PolicyDenied("Pinned owned-loopback ZAP installation required")
            try:
                _verify_install(load_manifest(), DEST)
            except (OSError, ValueError, ZapLocalError) as exc:
                raise PolicyDenied("Pinned ZAP installation is unavailable") from exc
        if self.tool == "nmap":
            from scripts.install_discovery_tools import (DEST, NMAP_VERSION,
                InstallError, load_manifest, verify_nmap)
            if (sys.platform != "darwin"
                    or self.executable_path != DEST / f"nmap-v{NMAP_VERSION}" / "bin/nmap"
                    or self.source_path.name != "owned-nmap-fixture.txt"):
                raise PolicyDenied("Pinned owned-loopback Nmap installation required")
            try:
                installed = verify_nmap(load_manifest()["tools"]["nmap"])
            except (OSError, ValueError, InstallError) as exc:
                raise PolicyDenied("Pinned Nmap installation is unavailable") from exc
            if installed["binary_sha256"] != self.executable_sha256:
                raise PolicyDenied("Nmap executable differs from approved build")
        if self.tool == "trivy":
            db = self.profile["db_cache_path"]
            metadata_sha = self.profile["db_metadata_sha256"]
            database_sha = self.profile["db_sha256"]
            if (type(db) is not str or not Path(db).is_absolute()
                    or any(type(value) is not str or not _HEX.fullmatch(value)
                           for value in (metadata_sha, database_sha))
                    or _trivy_cache_hashes(Path(db)) != (metadata_sha, database_sha)):
                raise PolicyDenied("Exact offline dependency database required")
        if self.tool == "slither":
            compiler = self.profile.get("compiler_path")
            compiler_hash = self.profile.get("compiler_sha256")
            if (sys.platform != "darwin" or set(self.profile) != {"compiler_path", "compiler_sha256"}
                    or type(compiler) is not str or not Path(compiler).is_absolute()
                    or type(compiler_hash) is not str or not _HEX.fullmatch(compiler_hash)
                    or _binary_digest(Path(compiler)) != compiler_hash):
                raise PolicyDenied("Pinned offline Solidity compiler and macOS sandbox required")
        if self.tool in {"forge", "echidna"}:
            required = {"contract_name", "compiler_path", "compiler_sha256",
                        "compiler_version"}
            if self.tool == "echidna":
                required |= {"crytic_path", "crytic_sha256", "crytic_version"}
            if (sys.platform != "darwin" or set(self.profile) != required
                    or type(self.profile["contract_name"]) is not str
                    or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}",
                                        self.profile["contract_name"])):
                raise PolicyDenied("Exact offline contract profile required")
            dependencies = [("compiler", "0.8.20")]
            if self.tool == "echidna":
                dependencies.append(("crytic", "0.4.2"))
            for prefix, expected in dependencies:
                path = self.profile[prefix + "_path"]
                digest = self.profile[prefix + "_sha256"]
                if (type(path) is not str or not Path(path).is_absolute()
                        or type(digest) is not str or not _HEX.fullmatch(digest)
                        or self.profile[prefix + "_version"] != expected
                        or _binary_digest(Path(path)) != digest):
                    raise PolicyDenied("Pinned offline contract dependency required")
        if _binary_digest(self.executable_path) != self.executable_sha256:
            raise PolicyDenied("Scanner executable differs from approval")
        row = dict(owner_id=self.owner_id, program_id=self.program_id,
            policy_reference=self.policy_reference, source_path=str(self.source_path),
            source_sha256=self.source_sha256, tool=self.tool,
            expires_at=int(self.expires_at.timestamp()), profile=self.profile)
        if _source_digest(row) != self.source_sha256:
            raise PolicyDenied("Scanner source differs from approval")


def _observation_rows(result, approval) -> list[dict]:
    tool = approval["tool"]
    rows = result.get("findings") if tool in {"semgrep", "trivy"} else result.get("observations")
    limit = 200 if tool == "echidna" else 500
    if type(rows) is not list or len(rows) > limit:
        raise ValueError("Scanner result exceeds observation limit")
    accepted = []
    for row in rows:
        if (type(row) is not dict or row.get("tool") != tool
                or row.get("owner_id") != approval["owner_id"]
                or row.get("program_id") != approval["program_id"]
                or row.get("policy_reference") != approval["policy_reference"]
                or row.get("policy_sha256") != approval["policy_sha256"]
                or row.get("status") != "suspected"
                or row.get("validation_performed") is not False
                or row.get("report_eligible") is not False
                or row.get("submission_authorized") is not False):
            raise ValueError("Scanner result cannot claim a validated finding")
        identifier = row.get("observation_id")
        if type(identifier) is not str or not _HEX.fullmatch(identifier):
            raise ValueError("Scanner result lacks a bounded observation identity")
        rule = row.get("rule_id")
        if type(rule) is not str or not 1 <= len(rule) <= 200 or not re.fullmatch(r"[A-Za-z0-9_.:\-]+", rule):
            raise ValueError("Scanner rule identity is invalid")
        if tool == "echidna" and rule != "echidna.property_failure":
            raise ValueError("Echidna result differs from its fixed property profile")
        item = {"observation_id": identifier, "rule_id": rule, "status": "suspected"}
        for field in ("source_sha256", "evidence_sha256"):
            value = row.get(field)
            if type(value) is not str or not _HEX.fullmatch(value):
                raise ValueError("Scanner observation has unbound evidence")
            item[field] = value
        expected_source = (result.get("source_manifest", {}).get(row.get("component"))
                           if tool in {"semgrep", "sql_lexical_review"}
                           else approval["source_sha256"])
        if row["source_sha256"] != expected_source:
            raise ValueError("Scanner observation differs from approved source")
        if tool in {"semgrep", "trivy", "sql_lexical_review"}:
            component = row.get("component")
            if type(component) is not str or not 1 <= len(component) <= 240:
                raise ValueError("Scanner observation has an unbound component")
            if (tool == "semgrep" and component not in result.get("source_manifest", {})
                    or tool == "sql_lexical_review" and component not in
                       result.get("source_manifest", {})
                    or tool == "trivy" and not re.fullmatch(
                        r"requirements\.txt:package-sha256:[0-9a-f]{64}", component)):
                raise ValueError("Scanner observation has an unbound component")
        else:
            component = Path(approval["source_path"]).name
        item["component"] = component
        if tool in {"checkov", "gitleaks"}:
            scanner_rule_sha = row.get("scanner_rule_sha256")
            if type(scanner_rule_sha) is not str or not _HEX.fullmatch(scanner_rule_sha):
                raise ValueError("Scanner rule metadata is not bound")
            item["scanner_rule_sha256"] = scanner_rule_sha
            for field in ("source_file_key_sha256", "resource_key_sha256"):
                if field in row:
                    value = row[field]
                    if type(value) is not str or not _HEX.fullmatch(value):
                        raise ValueError("Scanner location metadata is invalid")
                    item[field] = value
        severity = row.get("severity_hypothesis")
        if tool in {"semgrep", "trivy"} and severity is not None:
            if type(severity) is not str or not re.fullmatch(r"[a-z_]{1,32}", severity):
                raise ValueError("Scanner severity hypothesis is invalid")
            item["severity_hypothesis"] = severity
        if type(row.get("line")) is int and 1 <= row["line"] <= 10_000_000:
            item["line"] = row["line"]
        accepted.append(item)
    return accepted


def _multilang_receipt(result: dict, approval) -> dict:
    """Persist only identities from the fixed source suite, never scanner text."""
    from .multilang_source_runtime import (AGGREGATE_PROFILE, EXPECTED_COMMIT,
        MultilangSourceDenied, source_digest)
    from .tool_adapters import expanded_source_demo, web_source_demo

    profile = approval["profile"]
    if type(result) is not dict or type(profile) is not dict:
        raise ValueError("Offline source suite result is malformed")
    manifest = result.get("source_manifest")
    if (type(manifest) is not dict or not 1 <= len(manifest) <= 100
            or any(type(name) is not str or not 1 <= len(name) <= 240
                   or name.startswith("/") or "\\" in name
                   or any(part in {"", ".", ".."} for part in name.split("/"))
                   or type(digest) is not str or not _HEX.fullmatch(digest)
                   for name, digest in manifest.items())
            or manifest_sha256(manifest) != approval["source_sha256"]
            or result.get("tool") != "multilang_source"
            or result.get("tool_version") != _VERSIONS["multilang_source"]
            or result.get("profile") != AGGREGATE_PROFILE
            or result.get("source_commit") != EXPECTED_COMMIT
            or result.get("source_commit") != profile["source_commit"]
            or result.get("source_sha256") != approval["source_sha256"]
            or result.get("scanner_execution_performed") is not True
            or result.get("validation_performed") is not False
            or result.get("report_eligible") is not False
            or result.get("submission_authorized") is not False
            or result.get("live_target_scanned") is not False
            or result.get("isolation_external_check_required") is not True):
        raise ValueError("Offline source suite differs from approved source")
    runs = result.get("runs")
    expected = (
        ("semgrep_ts_php", "semgrep", "1.181.0",
         approval["expected_executable_sha256"], web_source_demo.RULE_SHA256),
        ("semgrep_js", "semgrep", "1.181.0",
         approval["expected_executable_sha256"], expanded_source_demo.RULE_SHA256),
        ("trivy_npm", "trivy", "0.76.0",
         profile["trivy_executable_sha256"], None),
    )
    if type(runs) is not list or len(runs) != len(expected):
        raise ValueError("Offline source suite did not complete every fixed tool")
    safe_runs = []
    for run, (kind, tool, version, executable_sha, rule_sha) in zip(runs, expected):
        if (type(run) is not dict or run.get("profile") != kind
                or run.get("tool") != tool or run.get("tool_version") != version
                or run.get("binary_sha256") != executable_sha
                or type(run.get("source_sha256")) is not str
                or not _HEX.fullmatch(run["source_sha256"])
                or type(run.get("report_sha256")) is not str
                or not _HEX.fullmatch(run["report_sha256"])
                or type(run.get("covered_files")) is not int
                or not 1 <= run["covered_files"] <= 100
                or type(run.get("suspected_count")) is not int
                or not 0 <= run["suspected_count"] <= 200):
            raise ValueError("Offline source tool identity or coverage is invalid")
        try:
            if run["source_sha256"] != source_digest(Path(approval["source_path"]), kind):
                raise ValueError("Offline source subprofile differs from checkout")
        except MultilangSourceDenied as exc:
            raise ValueError("Offline source checkout unavailable at publication") from exc
        if kind == "trivy_npm":
            if (run.get("db_metadata_sha256") != profile["db_metadata_sha256"]
                    or run.get("db_sha256") != profile["db_sha256"]
                    or run["covered_files"] != 2):
                raise ValueError("Offline npm database or coverage differs")
        elif run.get("fixed_rule_sha256") != rule_sha:
            raise ValueError("Fixed language rules differ")
        safe_runs.append({key: run[key] for key in (
            "profile", "tool", "tool_version", "binary_sha256", "source_sha256",
            "report_sha256", "covered_files", "suspected_count")})
        if kind == "trivy_npm":
            safe_runs[-1].update(db_metadata_sha256=run["db_metadata_sha256"],
                                 db_sha256=run["db_sha256"])
        else:
            safe_runs[-1]["fixed_rule_sha256"] = rule_sha
    report_sha = hashlib.sha256(json.dumps([item["report_sha256"] for item in safe_runs],
        separators=(",", ":")).encode("ascii")).hexdigest()
    observations = result.get("observations")
    if (result.get("report_sha256") != report_sha
            or type(observations) is not list or len(observations) > 200
            or result.get("suspected_count") != len(observations)
            or sum(item["suspected_count"] for item in safe_runs) != len(observations)
            or result.get("covered_files") != sum(item["covered_files"] for item in safe_runs)):
        raise ValueError("Offline source reports or result counts differ")
    safe_observations = []
    seen = set()
    for row in observations:
        if type(row) is not dict:
            raise ValueError("Offline source observation is malformed")
        kind = row.get("profile")
        tool = {"semgrep_ts_php": "semgrep", "semgrep_js": "semgrep",
                "trivy_npm": "trivy"}.get(kind)
        component = row.get("component")
        if (tool is None or row.get("tool") != tool
                or type(component) is not str or component not in manifest
                or row.get("source_sha256") != manifest[component]
                or type(row.get("observation_id")) is not str
                or not _HEX.fullmatch(row["observation_id"])
                or row["observation_id"] in seen
                or type(row.get("evidence_sha256")) is not str
                or not _HEX.fullmatch(row["evidence_sha256"])
                or type(row.get("rule_id")) is not str
                or not re.fullmatch(r"[A-Za-z0-9_.:\-]{1,200}", row["rule_id"])
                or row.get("status") != "suspected"
                or row.get("validation_performed") is not False
                or row.get("report_eligible") is not False
                or row.get("submission_authorized") is not False):
            raise ValueError("Offline source observation lacks bounded provenance")
        if kind == "trivy_npm":
            if (component != "package-lock.json"
                    or type(row.get("package_version_sha256")) is not str
                    or not _HEX.fullmatch(row["package_version_sha256"])):
                raise ValueError("Offline npm observation differs from lockfile")
        elif (type(row.get("line")) is not int or not 1 <= row["line"] <= 10_000_000):
            raise ValueError("Offline source line is invalid")
        seen.add(row["observation_id"])
        safe = {key: row[key] for key in ("observation_id", "tool", "profile",
            "rule_id", "component", "source_sha256", "evidence_sha256", "status")}
        safe["line" if kind != "trivy_npm" else "package_version_sha256"] = (
            row["line"] if kind != "trivy_npm" else row["package_version_sha256"])
        safe_observations.append(safe)
    receipt = {"profile": AGGREGATE_PROFILE, "tool": "multilang_source",
        "tool_version": _VERSIONS["multilang_source"],
        "policy_sha256": approval["policy_sha256"],
        "source_sha256": approval["source_sha256"],
        "source_commit": profile["source_commit"],
        "source_inventory_sha256": profile["source_inventory_sha256"],
        "executable_sha256": approval["expected_executable_sha256"],
        "report_sha256": report_sha, "runs": safe_runs,
        "suspected_count": len(safe_observations),
        "observations": safe_observations,
        "scanner_execution_performed": True, "validation_performed": False,
        "report_eligible": False, "submission_authorized": False,
        "live_target_scanned": False, "expires_at": approval["retained_until"]}
    if len(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()) > _MAX_RESULT_BYTES:
        raise ValueError("Offline source receipt exceeds storage bound")
    return receipt


def _receipt(result, approval) -> dict:
    tool = approval["tool"]
    if tool == "multilang_source":
        return _multilang_receipt(result, approval)
    if tool == "source_suite":
        return _source_suite_receipt(result, approval)
    source_identity = (manifest_sha256({"requirements.txt": approval["source_sha256"]})
                       if tool == "trivy" else approval["source_sha256"])
    if tool == "semgrep":
        manifest = result.get("source_manifest")
        if type(manifest) is not dict or manifest_sha256(manifest) != approval["source_sha256"]:
            raise ValueError("Scanner source manifest differs from approval")
    expected_asset_id = hashlib.sha256(approval["source_path"].encode()).hexdigest()
    if (type(result) is not dict or result.get("tool") != tool
            or result.get("owner_id") != approval["owner_id"]
            or result.get("program_id") != approval["program_id"]
            or result.get("policy_sha256") != approval["policy_sha256"]
            or result.get("policy_reference") != approval["policy_reference"]
            or result.get("asset_id") != expected_asset_id
            or result.get("tool_version") != approval["expected_version"]
            or result.get("source_sha256", result.get("asset_sha256")) != source_identity
            or result.get("report_eligible") is not False
            or result.get("submission_authorized") is not False
            or result.get("validation_performed") is not False):
        raise ValueError("Scanner result differs from approved job")
    if (tool in {"semgrep", "trivy", "forge", "echidna", "zap", "nmap",
                 "sql_lexical_review"}
            and result.get("scanner_execution_performed") is not True
            or tool in {"checkov", "gitleaks", "slither", "forge", "echidna",
                        "sql_lexical_review"}
            and result.get("native_execution") is not True):
        raise ValueError("Scanner did not execute")
    if tool in {"forge", "echidna"}:
        profile = approval["profile"]
        if (result.get("execution_mode") != "bounded_offline_" + tool
                or result.get("network_access_allowed") is not False
                or result.get("chain_execution") is not False
                or result.get("engine_sha256") != approval["expected_executable_sha256"]
                or result.get("compiler_sha256") != profile["compiler_sha256"]
                or tool == "echidna" and result.get("crytic_sha256") != profile["crytic_sha256"]
                or tool == "forge" and (result.get("suspected_count") != 0
                    or result.get("artifact_sha256") != result.get("report_sha256"))):
            raise ValueError("Offline contract execution differs from approval")
    if tool == "trivy" and any(
            result.get(key) != approval["profile"][key]
            for key in ("db_metadata_sha256", "db_sha256")):
        raise ValueError("Trivy result differs from the approved offline database")
    if tool in {"zap", "nmap"}:
        if (result.get("loopback_only") is not True
                or result.get("real_target_scanned") is not False
                or result.get("observations") != []):
            raise ValueError("Network scanner result is not an owned empty fixture")
        if tool == "zap":
            from scripts.install_zap_local import TREE_SHA256
            units = result.get("request_count")
            if (result.get("active_scan_performed") is not True
                    or result.get("installed_tree_sha256") != TREE_SHA256
                    or type(units) is not int
                    or not 1 <= units <= approval["profile"]["max_requests"]):
                raise ValueError("ZAP result exceeds the fixed loopback profile")
        else:
            units = result.get("ports_checked")
            if type(units) is not int or units != approval["profile"]["max_ports"]:
                raise ValueError("Nmap result differs from the two-port fixture")
    if tool == "sql_lexical_review":
        if (result.get("coverage_kind") not in {
                    "no_sql_files", "bounded_ast_and_lexical_review",
                    "bounded_partial_ast_and_lexical_review"}
                or result.get("parse_status") not in {
                    "not_applicable", "parsed", "partial"}
                or result.get("dialect_status") != "undetermined"
                or type(result.get("opaque_regions")) is not int
                or not 0 <= result["opaque_regions"] <= 1_000_000
                or result.get("live_target_scanned") is not False):
            raise ValueError("SQL lexical coverage is incomplete or overclaimed")
    observations = _observation_rows(result, approval)
    report_sha = result.get("report_sha256")
    if type(report_sha) is not str or not _HEX.fullmatch(report_sha):
        raise ValueError("Scanner report is unbound")
    value = {"profile": "bounded-local-scanner-job-v1", "tool": tool,
        "tool_version": approval["expected_version"], "policy_sha256": approval["policy_sha256"],
        "source_sha256": approval["source_sha256"],
        "executable_sha256": approval["expected_executable_sha256"],
        "report_sha256": report_sha, "suspected_count": len(observations),
        "observations": observations, "scanner_execution_performed": True,
        "validation_performed": False, "report_eligible": False,
        "submission_authorized": False, "expires_at": approval["retained_until"]}
    if tool == "trivy":
        value["db_metadata_sha256"] = approval["profile"]["db_metadata_sha256"]
        value["db_sha256"] = approval["profile"]["db_sha256"]
    if tool in {"zap", "nmap"}:
        value["fixture_execution"] = ("zap_active_scan_loopback_v1" if tool == "zap"
                                       else "nmap_tcp_inventory_loopback_v1")
        value["fixture_units"] = units
    if tool == "sql_lexical_review":
        value["coverage_kind"] = result["coverage_kind"]
        value["parse_status"] = result["parse_status"]
        value["dialect_status"] = result["dialect_status"]
        value["opaque_regions"] = result["opaque_regions"]
    if len(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()) > _MAX_RESULT_BYTES:
        raise ValueError("Scanner result storage limit exceeded")
    return value


def _source_suite_receipt(result: dict, approval) -> dict:
    """Store only exact offline coverage identities and unverified lead hashes."""
    from .scanner_language_registry import reconcile_pinned_manifest
    from .tool_adapters.general_semgrep_runtime import (
        PROFILE as SEMGREP_PROFILE, RULE_SHA256, VERSION as SEMGREP_VERSION,
        _RULE_IDS, _SUFFIX_LANGUAGE)
    from .tool_adapters.general_dependency_runtime import (
        TOOL_VERSION as TRIVY_VERSION,
        select_dependency_manifests)
    from .tool_adapters.general_secret_runtime import (
        PROFILE as GITLEAKS_PROFILE, VERSION as GITLEAKS_VERSION,
        expected_rule_pack_sha256)
    from .tool_adapters.general_iac_runtime import (
        TOOL_VERSION as CHECKOV_VERSION, select_iac_sources)
    from .tool_adapters.local_static_runtime import GITLEAKS_CONFIG_SHA256

    profile = approval["profile"]
    if (type(result) is not dict or type(profile) is not dict
            or result.get("profile") != _GENERAL_SOURCE_PROFILE
            or result.get("tool") != "source_suite"
            or result.get("tool_version") != _VERSIONS["source_suite"]
            or result.get("source_sha256") != approval["source_sha256"]
            or result.get("semgrep_environment_sha256") !=
               profile.get("semgrep_environment_sha256")
            or profile.get("fixed_rule_sha256") != RULE_SHA256
            or result.get("scanner_execution_performed") is not True
            or result.get("live_target_scanned") is not False
            or any(result.get(key) is not False for key in
                   ("validation_performed", "report_eligible",
                    "submission_authorized"))):
        raise ValueError("Offline source suite result differs from approval")
    semgrep = result.get("semgrep")
    secrets = result.get("secrets")
    dependencies = result.get("dependencies")
    iac = result.get("iac")
    manifest = result.get("source_manifest")
    if (type(manifest) is not dict or not 1 <= len(manifest) <= 100
            or manifest_sha256(manifest) != approval["source_sha256"]):
        raise ValueError("Offline suite did not cover the pinned source")
    code_eligible = any(_SUFFIX_LANGUAGE.get(Path(path).suffix.lower()) in _RULE_IDS
                        for path in manifest)
    if semgrep is None:
        if code_eligible:
            raise ValueError("Eligible source silently skipped its code scan")
    elif (type(semgrep) is not dict or not code_eligible
            or semgrep.get("profile") != SEMGREP_PROFILE
            or semgrep.get("tool") != "semgrep"
            or semgrep.get("tool_version") != SEMGREP_VERSION
            or semgrep.get("binary_sha256") != approval["expected_executable_sha256"]
            or semgrep.get("fixed_rule_sha256") != RULE_SHA256
            or profile.get("fixed_rule_sha256") != RULE_SHA256
            or semgrep.get("source_manifest") != manifest
            or semgrep.get("source_manifest_sha256") != approval["source_sha256"]
            or semgrep.get("scanner_execution_performed") is not True
            or semgrep.get("live_target_scanned") is not False
            or any(semgrep.get(key) is not False for key in
                   ("validation_performed", "report_eligible",
                    "submission_authorized"))):
        raise ValueError("Offline code scan is not bound to its approval")
    if (type(secrets) is not dict or secrets.get("profile") != GITLEAKS_PROFILE
            or secrets.get("tool") != "gitleaks"
            or secrets.get("tool_version") != GITLEAKS_VERSION
            or secrets.get("binary_sha256") != profile["gitleaks_executable_sha256"]
            or secrets.get("fixed_config_sha256") != GITLEAKS_CONFIG_SHA256
            or profile.get("gitleaks_config_sha256") != GITLEAKS_CONFIG_SHA256
            or secrets.get("rule_pack_sha256") != expected_rule_pack_sha256(
                profile["gitleaks_executable_sha256"])
            or secrets.get("source_manifest") != manifest
            or secrets.get("source_manifest_sha256") != approval["source_sha256"]
            or secrets.get("scanner_execution_performed") is not True
            or secrets.get("live_target_scanned") is not False
            or any(secrets.get(key) is not False for key in
                   ("validation_performed", "report_eligible",
                    "submission_authorized"))):
        raise ValueError("Offline secret scan is not bound to its approval")
    secret_files = secrets.get("files")
    secret_scanned = secrets.get("scanned_paths")
    secret_reports = secrets.get("report_manifest")
    if (type(secret_files) is not list or len(secret_files) != len(manifest)
            or type(secret_scanned) is not list
            or type(secret_reports) is not dict
            or set(secret_reports) != set(secret_scanned)
            or len(secret_scanned) != len(set(secret_scanned))
            or secrets.get("report_sha256") != manifest_sha256(secret_reports)):
        raise ValueError("Secret file coverage is incomplete")
    secret_status = {}
    for item in secret_files:
        path = item.get("path") if type(item) is dict else None
        if (path not in manifest or path in secret_status
                or item.get("sha256") != manifest[path]
                or item.get("status") not in {"analyzed", "excluded"}):
            raise ValueError("Secret file identity is invalid")
        secret_status[path] = item["status"]
    if (set(secret_status) != set(manifest)
            or set(secret_scanned) != {path for path, status in secret_status.items()
                                     if status == "analyzed"}
            or secrets.get("analyzed_files") != len(secret_scanned)):
        raise ValueError("Secret scanner skipped a text file")
    raw_secrets = secrets.get("observations")
    if (type(raw_secrets) is not list or len(raw_secrets) > 100
            or secrets.get("suspected_count") != len(raw_secrets)):
        raise ValueError("Secret observations are unbounded")
    selected_iac = select_iac_sources(manifest)
    iac_files = []
    iac_leads = []
    if iac is None:
        if selected_iac:
            raise ValueError("IaC files were silently skipped")
    else:
        if (type(iac) is not dict or not selected_iac
                or iac.get("source_manifest") != selected_iac
                or iac.get("source_manifest_sha256") != manifest_sha256(selected_iac)
                or iac.get("tool_version") != CHECKOV_VERSION
                or iac.get("tool_sha256") != profile["checkov_executable_sha256"]
                or iac.get("tool_environment_sha256") !=
                   profile["checkov_environment_sha256"]
                or iac.get("scanner_execution_performed") is not True
                or iac.get("failed_files") != []
                or iac.get("verification") != "suspected_configuration_leads"
                or iac.get("report_eligible") is not False
                or iac.get("submission_authorized") is not False):
            raise ValueError("Offline IaC scan is not bound to its approval")
        iac_files = iac.get("analyzed_files")
        iac_leads = iac.get("suspected_leads")
        if (type(iac_files) is not list or len(iac_files) != len(selected_iac)
                or type(iac_leads) is not list or len(iac_leads) > 200
                or iac.get("suspected_count") != len(iac_leads)):
            raise ValueError("IaC coverage or suspected count is incomplete")
        seen_iac = set()
        for item in iac_files:
            path = item.get("path") if type(item) is dict else None
            if (path not in selected_iac or path in seen_iac
                    or item.get("sha256") != selected_iac[path]
                    or type(item.get("resource_count")) is not int
                    or item["resource_count"] < 1
                    or type(item.get("checked_count")) is not int
                    or item["checked_count"] < 1
                    or type(item.get("suspected_count")) is not int
                    or not 0 <= item["suspected_count"] <= 200
                    or type(item.get("report_sha256")) is not str
                    or not _HEX.fullmatch(item["report_sha256"])):
                raise ValueError("IaC file identity is invalid")
            seen_iac.add(path)
        if seen_iac != set(selected_iac):
            raise ValueError("IaC scanner did not analyze every selected file")
    selected = select_dependency_manifests(manifest)
    receipts = ([{**semgrep, "source_identity_sha256": approval["source_sha256"],
                  "status": "complete"}] if semgrep is not None else [])
    advisory_leads = []
    if dependencies is None:
        if selected:
            raise ValueError("Dependency manifests were silently skipped")
    else:
        if (type(dependencies) is not dict or not selected
                or dependencies.get("source_manifest") != selected
                or dependencies.get("source_manifest_sha256") !=
                   manifest_sha256(selected)
                or dependencies.get("tool_version") != TRIVY_VERSION
                or dependencies.get("tool_sha256") !=
                   profile["trivy_executable_sha256"]
                or dependencies.get("db_metadata_sha256") !=
                   profile["db_metadata_sha256"]
                or dependencies.get("db_sha256") != profile["db_sha256"]
                or dependencies.get("failed_manifests") != []
                or dependencies.get("report_eligible") is not False
                or dependencies.get("submission_authorized") is not False
                or dependencies.get("verification") != "unverified_advisory_leads"):
            raise ValueError("Offline dependency scan is not bound to its approval")
        analyzed = dependencies.get("analyzed_manifests")
        unsupported = dependencies.get("unsupported_manifests")
        if (type(analyzed) is not list or type(unsupported) is not list
                or len(analyzed) + len(unsupported) != len(selected)):
            raise ValueError("Dependency coverage is incomplete")
        for item in analyzed + unsupported:
            if (type(item) is not dict or item.get("path") not in selected
                    or item.get("sha256") != selected[item["path"]]):
                raise ValueError("Dependency manifest identity is invalid")
        did_scan = bool(analyzed)
        if (dependencies.get("scanner_execution_performed") is not did_scan
                or did_scan and not _HEX.fullmatch(str(dependencies.get("report_sha256")))
                or not did_scan and dependencies.get("report_sha256") is not None):
            raise ValueError("Dependency execution status is inconsistent")
        advisory_leads = dependencies.get("advisory_leads")
        if (type(advisory_leads) is not list or len(advisory_leads) > 200
                or dependencies.get("advisory_count") != len(advisory_leads)):
            raise ValueError("Dependency advisory count is invalid")
        receipts.append({**dependencies,
            "profile": "fixed_trivy_offline_multi_ecosystem_v1",
            "tool": "trivy", "source_identity_sha256": approval["source_sha256"],
            "status": "complete", "live_target_scanned": False,
            "validation_performed": False})

    coverage = reconcile_pinned_manifest(manifest, receipts,
        queue_verified=True, enabled_profiles=[SEMGREP_PROFILE,
            "fixed_trivy_offline_multi_ecosystem_v1"])
    if coverage["counts"]["not_run"]:
        raise ValueError("Offline source suite left an eligible profile unrun")
    observations = []
    raw_semgrep = semgrep.get("observations") if semgrep is not None else []
    if (type(raw_semgrep) is not list or len(raw_semgrep) > 100
            or semgrep is not None and semgrep.get("suspected_count") != len(raw_semgrep)):
        raise ValueError("Offline code observations are unbounded")
    for item in raw_semgrep:
        if (type(item) is not dict or item.get("status") != "suspected"
                or item.get("validated") is not False
                or item.get("rule_id") not in {rule for rules in _RULE_IDS.values()
                                                  for rule in rules}
                or item.get("component") not in manifest
                or item.get("source_sha256") != manifest[item["component"]]
                or type(item.get("line")) is not int
                or not 1 <= item["line"] <= 100_000
                or any(type(item.get(key)) is not str or
                       not _HEX.fullmatch(item[key]) for key in
                       ("observation_id", "evidence_sha256"))):
            raise ValueError("Offline code lead is unbound")
        observations.append({"kind": "code_review_prompt",
            "observation_id": item["observation_id"], "rule_id": item["rule_id"],
            "path_sha256": hashlib.sha256(item["component"].encode()).hexdigest(),
            "source_sha256": item["source_sha256"], "line": item["line"],
            "evidence_sha256": item["evidence_sha256"], "status": "suspected"})
    for item in raw_secrets:
        path = item.get("component") if type(item) is dict else None
        if (path not in manifest or secret_status[path] != "analyzed"
                or item.get("source_sha256") != manifest[path]
                or item.get("rule_id") != "GITLEAKS-SECRET-CANDIDATE"
                or item.get("status") != "suspected"
                or item.get("validated") is not False
                or type(item.get("line")) is not int
                or not 1 <= item["line"] <= 100_000
                or any(type(item.get(key)) is not str or
                       not _HEX.fullmatch(item[key]) for key in
                       ("observation_id", "evidence_sha256", "scanner_rule_sha256"))):
            raise ValueError("Offline secret lead is unbound")
        observations.append({"kind": "suspected_secret_candidate",
            "observation_id": item["observation_id"],
            "rule_sha256": item["scanner_rule_sha256"],
            "path_sha256": hashlib.sha256(path.encode()).hexdigest(),
            "source_sha256": manifest[path], "line": item["line"],
            "evidence_sha256": item["evidence_sha256"], "status": "suspected"})
    for item in advisory_leads:
        path = item.get("manifest_path") if type(item) is dict else None
        if (type(item) is not dict or path not in selected
                or item.get("manifest_sha256") != selected[path]
                or item.get("status") != "unverified"
                or type(item.get("advisory_id")) is not str
                or not re.fullmatch(r"[A-Za-z0-9_.:+\-]{1,160}", item["advisory_id"])
                or type(item.get("package_identity_sha256")) is not str
                or not _HEX.fullmatch(item["package_identity_sha256"])):
            raise ValueError("Dependency advisory lead is unbound")
        observations.append({"kind": "unverified_dependency_advisory",
            "observation_id": _digest(item), "rule_id": item["advisory_id"],
            "path_sha256": hashlib.sha256(path.encode()).hexdigest(),
            "source_sha256": selected[path],
            "package_identity_sha256": item["package_identity_sha256"],
            "status": "suspected"})
    iac_counts = {item["path"]: 0 for item in iac_files}
    for item in iac_leads:
        path = item.get("source_path") if type(item) is dict else None
        if (path not in selected_iac or item.get("source_sha256") != selected_iac[path]
                or type(item.get("check_id")) is not str
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,119}",
                                    item["check_id"])
                or item.get("status") != "suspected"
                or any(item.get(key) is not False for key in
                       ("validation_performed", "report_eligible",
                        "submission_authorized"))
                or any(type(item.get(key)) is not str or
                       not _HEX.fullmatch(item[key]) for key in
                       ("observation_id", "resource_key_sha256"))):
            raise ValueError("Offline IaC lead is unbound")
        iac_counts[path] += 1
        observations.append({"kind": "suspected_iac_configuration",
            "observation_id": item["observation_id"],
            "rule_id": item["check_id"],
            "path_sha256": hashlib.sha256(path.encode()).hexdigest(),
            "source_sha256": selected_iac[path],
            "resource_key_sha256": item["resource_key_sha256"],
            "status": "suspected"})
    if any(item["suspected_count"] != iac_counts[item["path"]]
           for item in iac_files):
        raise ValueError("IaC file lead count is inconsistent")
    files = [{"path_sha256": hashlib.sha256(item["path"].encode()).hexdigest(),
              "content_sha256": item["content_sha256"],
              "language": item["language"], "status": item["status"]}
             for item in coverage["files"]]
    report_sha = _digest({"semgrep": semgrep["report_sha256"]
                          if semgrep is not None else None,
                          "gitleaks": secrets["report_sha256"],
                          "trivy": dependencies["report_sha256"]
                          if dependencies is not None else None,
                          "checkov": {item["path"]: item["report_sha256"]
                                      for item in iac_files}})
    # Preserve a distinct, integrity-bound redacted report for each tool. The
    # aggregate observation list remains for older readers, but no downstream
    # consumer should mistake a completed suite for one verified finding.
    kinds = {
        "semgrep": "code_review_prompt",
        "gitleaks": "suspected_secret_candidate",
        "trivy": "unverified_dependency_advisory",
        "checkov": "suspected_iac_configuration",
    }
    tool_specs = (
        ("semgrep", semgrep is not None,
         semgrep["report_sha256"] if semgrep is not None else None,
         approval["source_sha256"]),
        ("gitleaks", True, secrets["report_sha256"],
         approval["source_sha256"]),
        ("trivy", dependencies is not None and bool(dependencies["analyzed_manifests"]),
         dependencies["report_sha256"] if dependencies is not None else None,
         manifest_sha256(selected) if selected else None),
        ("checkov", iac is not None,
         _digest({item["path"]: item["report_sha256"] for item in iac_files})
         if iac is not None else None,
         manifest_sha256(selected_iac) if selected_iac else None),
    )
    tool_reports = []
    for tool, executed, native_report_sha256, input_sha256 in tool_specs:
        matching = [item["observation_id"] for item in observations
                    if item["kind"] == kinds[tool]]
        if not executed and matching:
            raise ValueError("Skipped scanner cannot have suspected observations")
        report = {
            "tool": tool,
            "status": "complete" if executed else "not_applicable",
            "input_sha256": input_sha256,
            "native_report_sha256": native_report_sha256 if executed else None,
            "suspected_count": len(matching),
            "observation_ids": matching,
            "validation_performed": False,
            "report_eligible": False,
            "submission_authorized": False,
        }
        report["report_id"] = _digest({"owner_id": approval["owner_id"],
            "program_id": approval["program_id"],
            "policy_sha256": approval["policy_sha256"],
            "source_sha256": approval["source_sha256"], **report})
        tool_reports.append(report)
    receipt = {"profile": _GENERAL_SOURCE_PROFILE, "tool": "source_suite",
        "tool_version": _VERSIONS["source_suite"],
        "policy_sha256": approval["policy_sha256"],
        "source_sha256": approval["source_sha256"],
        "semgrep_executable_sha256": approval["expected_executable_sha256"],
        "semgrep_environment_sha256": profile["semgrep_environment_sha256"],
        "gitleaks_executable_sha256": profile["gitleaks_executable_sha256"],
        "gitleaks_config_sha256": GITLEAKS_CONFIG_SHA256,
        "trivy_executable_sha256": profile["trivy_executable_sha256"],
        "checkov_executable_sha256": profile["checkov_executable_sha256"],
        "checkov_environment_sha256": profile["checkov_environment_sha256"],
        "fixed_rule_sha256": RULE_SHA256,
        "db_metadata_sha256": profile["db_metadata_sha256"],
        "db_sha256": profile["db_sha256"], "report_sha256": report_sha,
        "source_files": files, "coverage_counts": coverage["counts"],
        "language_counts": coverage["languages"],
        "secret_coverage": {"analyzed": len(secret_scanned),
                            "excluded": len(manifest) - len(secret_scanned)},
        "iac_coverage": {"analyzed": len(iac_files),
                         "suspected": len(iac_leads)},
        "tool_reports": tool_reports,
        "suspected_count": len(observations), "observations": observations,
        "scanner_execution_performed": True, "live_target_scanned": False,
        "validation_performed": False, "report_eligible": False,
        "submission_authorized": False,
        "expires_at": approval["retained_until"]}
    result_limit = (_MAX_RESULT_BYTES if "board_binding" not in profile else
                    profile["board_binding"]["max_result_bytes"])
    if len(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()) > result_limit:
        raise ValueError("Offline source suite receipt exceeds storage bound")
    return receipt


class ScannerQueue:
    """Serial, leased execution of exact owned local inputs."""

    def __init__(self, engine):
        self.engine = engine

    def _actor(self, conn, identifier: str, *, owner: bool = False):
        row = conn.execute(select(users.c.id, users.c.role, users.c.active).where(users.c.id == identifier,
            users.c.active.is_(True))).mappings().first()
        if not row or (owner and row["role"] != "owner") or row["role"] not in {"owner", "researcher"}:
            raise AccessDenied("Active scanner owner or researcher required")
        return row

    def approve(self, approver_id: str, grant: ScannerApproval) -> str:
        require_current(self.engine)
        if not isinstance(grant, ScannerApproval):
            raise AccessDenied("Exact scanner approval required")
        grant.validate()
        now = int(time.time())
        identifier = str(uuid.uuid4())
        row = dict(id=identifier, owner_id=grant.owner_id, approved_by=approver_id,
            program_id=grant.program_id, policy_reference=grant.policy_reference,
            policy_sha256=grant.policy_sha256,
            policy_collected_at=int(grant.policy_collected_at.timestamp()),
            policy_expires_at=int(grant.policy_expires_at.timestamp()),
            source_path=str(grant.source_path), source_sha256=grant.source_sha256,
            tool=grant.tool, expected_version=grant.expected_version,
            expected_executable_path=str(grant.executable_path),
            expected_executable_sha256=grant.executable_sha256,
            expires_at=int(grant.expires_at.timestamp()),
            retained_until=int(grant.retained_until.timestamp()),
            profile=grant.profile, active=True, created_at=now)
        row["binding_sha256"] = _binding(row)
        with self.engine.begin() as conn:
            self._actor(conn, approver_id, owner=True)
            self._actor(conn, grant.owner_id)
            conn.execute(insert(approvals).values(**row))
            conn.execute(conflict_insert(conn, controls).values(owner_id=grant.owner_id,
                paused=False, daily_run_limit=10).on_conflict_do_nothing(
                index_elements=[controls.c.owner_id]))
            audit(conn, approver_id, "scanner_approval_created", identifier)
        return identifier

    def _allowed(self, conn, identifier: str, *, filesystem: bool = True):
        row = conn.execute(select(approvals).where(approvals.c.id == identifier,
            approvals.c.active.is_(True))).mappings().first()
        now = int(time.time())
        if (not row or row["binding_sha256"] != _binding(row)
                or not row["policy_collected_at"] <= now < row["retained_until"]
                or not row["retained_until"] <= row["expires_at"] <= row["policy_expires_at"]
                or row["tool"] not in _VERSIONS
                or row["expected_version"] != _VERSIONS[row["tool"]]):
            raise JobStopped("scanner_approval_unavailable")
        self._actor(conn, row["approved_by"], owner=True)
        self._actor(conn, row["owner_id"])
        if filesystem:
            if (_binary_digest(Path(row["expected_executable_path"])) != row["expected_executable_sha256"]
                    or _source_digest(row) != row["source_sha256"]):
                raise JobStopped("scanner_inputs_changed")
            if row["tool"] == "slither":
                profile = row["profile"]
                if (sys.platform != "darwin" or type(profile) is not dict
                        or set(profile) != {"compiler_path", "compiler_sha256"}
                        or _binary_digest(Path(profile["compiler_path"])) != profile["compiler_sha256"]):
                    raise JobStopped("scanner_inputs_changed")
            if row["tool"] in {"multilang_source", "source_suite"}:
                profile = row["profile"]
                required_keys = (_MULTILANG_KEYS if row["tool"] == "multilang_source"
                                 else _GENERAL_SOURCE_KEYS)
                required_kind = (_MULTILANG_PROFILE if row["tool"] == "multilang_source"
                                 else _GENERAL_SOURCE_PROFILE)
                keys_ok = (type(profile) is dict and
                           (set(profile) == required_keys
                            if row["tool"] == "multilang_source" else
                            _suite_board_binding_ok(
                                program_id=row["program_id"],
                                policy_reference=row["policy_reference"],
                                policy_sha256=row["policy_sha256"],
                                source_path=Path(row["source_path"]),
                                source_sha256=row["source_sha256"],
                                profile=profile)))
                if (not keys_ok
                        or profile["kind"] != required_kind
                        or _binary_digest(Path(profile["trivy_executable_path"])) !=
                           profile["trivy_executable_sha256"]
                        or _trivy_cache_hashes(Path(profile["db_cache_path"])) !=
                           (profile["db_metadata_sha256"], profile["db_sha256"])):
                    raise JobStopped("scanner_inputs_changed")
                if row["tool"] == "source_suite":
                    from .tool_adapters.general_semgrep_runtime import RULE_SHA256
                    from .tool_adapters.python_tool_environment import attest_semgrep_environment
                    from .tool_adapters.local_static_runtime import GITLEAKS_CONFIG_SHA256
                    from .tool_adapters.secret_source_demo import PINNED_BINARY_SHA256
                    from .tool_adapters.general_iac_runtime import checkov_environment_sha256
                    if (row["expected_executable_sha256"] !=
                            _GENERAL_SEMGREP_LAUNCHER_SHA256
                            or profile["semgrep_environment_sha256"] !=
                               _GENERAL_SEMGREP_ENVIRONMENT_SHA256
                            or profile["trivy_executable_sha256"] !=
                               _GENERAL_TRIVY_BINARY_SHA256
                            or profile["checkov_executable_sha256"] !=
                               _GENERAL_CHECKOV_LAUNCHER_SHA256
                            or profile["checkov_environment_sha256"] !=
                               _GENERAL_CHECKOV_ENVIRONMENT_SHA256
                            or profile["fixed_rule_sha256"] != RULE_SHA256
                            or profile["gitleaks_config_sha256"] != GITLEAKS_CONFIG_SHA256
                            or profile["gitleaks_executable_sha256"] != PINNED_BINARY_SHA256
                            or _binary_digest(Path(profile["gitleaks_executable_path"])) !=
                               profile["gitleaks_executable_sha256"]
                            or _binary_digest(Path(profile["checkov_executable_path"])) !=
                               profile["checkov_executable_sha256"]
                            or attest_semgrep_environment(
                                Path(row["expected_executable_path"]),
                                expected_sha256=profile["semgrep_environment_sha256"])
                               ["launcher_sha256"] != row["expected_executable_sha256"]
                            or checkov_environment_sha256(
                                Path(profile["checkov_executable_path"])) !=
                               profile["checkov_environment_sha256"]):
                        raise JobStopped("scanner_inputs_changed")
            if row["tool"] == "sql_lexical_review":
                from .scanner_campaign_execution import sql_stage_attestation_sha256
                profile = row["profile"]
                if (type(profile) is not dict
                        or set(profile) != {"runtime_attestation_sha256"}
                        or profile["runtime_attestation_sha256"] !=
                           sql_stage_attestation_sha256()):
                    raise JobStopped("scanner_inputs_changed")
            if row["tool"] in {"forge", "echidna"}:
                profile = row["profile"]
                for prefix in (("compiler", "crytic") if row["tool"] == "echidna"
                               else ("compiler",)):
                    if (_binary_digest(Path(profile[prefix + "_path"])) !=
                            profile[prefix + "_sha256"]):
                        raise JobStopped("scanner_inputs_changed")
        return row

    def enqueue(self, actor: dict, approval_id: str, dedupe_key: str) -> str:
        return self._enqueue(actor, approval_id, dedupe_key, pinned_request=None)

    def enqueue_pinned_source_job(self, *, actor: dict, approval_id: str,
                                  request, dedupe_key: str) -> str:
        """Admit a reviewed source-only listing to its exact offline profile."""
        from .bounty_lab_queue_bridge import (BountyLabQueueDenied,
            MANIFEST_SHA256, PinnedSourceRequest, validate_suite_request)
        from .bounty_lab_feed import fetch_hosted_manifest
        if type(request) is not PinnedSourceRequest:
            raise AccessDenied("Exact reviewed offline source request required")
        hosted = fetch_hosted_manifest()
        if (request.policy_sha256 != MANIFEST_SHA256
                or hashlib.sha256(hosted).hexdigest() != MANIFEST_SHA256):
            raise AccessDenied("Current reviewed source listing unavailable")
        if request.profile == _GENERAL_SOURCE_PROFILE:
            try:
                validate_suite_request(request, hosted)
            except BountyLabQueueDenied as exc:
                raise AccessDenied("Reviewed source request is unavailable") from exc
        elif request.profile != _MULTILANG_PROFILE:
            raise AccessDenied("Unknown reviewed source profile")
        return self._enqueue(actor, approval_id, dedupe_key,
                             pinned_request=request)

    def _enqueue(self, actor: dict, approval_id: str, dedupe_key: str,
                 *, pinned_request) -> str:
        require_current(self.engine)
        if type(dedupe_key) is not str or not 1 <= len(dedupe_key) <= 200:
            raise ValueError("Bounded scanner job key required")
        now = int(time.time())
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            self._actor(conn, actor["id"])
            if conn.execute(update(system_controls).where(system_controls.c.id == "global",
                    system_controls.c.emergency_stopped.is_(False))
                    .values(emergency_stopped=False)).rowcount != 1:
                raise JobStopped("emergency_stop")
            approval = self._allowed(conn, approval_id)
            if approval["owner_id"] != actor["id"]:
                raise AccessDenied("Scanner approval belongs to another owner")
            if approval["tool"] == "multilang_source" and pinned_request is None:
                raise AccessDenied("Reviewed source listing admission required")
            from .bounty_lab_queue_bridge import PROGRAM_ID
            if (approval["tool"] == "source_suite"
                    and approval["program_id"] == PROGRAM_ID
                    and pinned_request is None):
                raise AccessDenied("Reviewed source listing admission required")
            if pinned_request is not None:
                request = pinned_request
                profile = approval["profile"]
                common_matches = (
                        type(profile) is dict
                        and request.program_id == approval["program_id"]
                        and request.policy_reference == approval["policy_reference"]
                        and request.policy_sha256 == approval["policy_sha256"]
                        and str(request.source_path) == approval["source_path"]
                        and request.retained_until.timestamp() == approval["retained_until"]
                        and request.expires_at.timestamp() == approval["expires_at"]
                        and request.external_target_requests == 0
                        and request.max_new_spend_usd == 0)
                if not common_matches:
                    raise AccessDenied("Reviewed source request differs from approval")
                if approval["tool"] == "multilang_source":
                    matches = (
                        profile.get("kind") == _MULTILANG_PROFILE
                        and request.profile == _MULTILANG_PROFILE
                        and request.source_commit == profile.get("source_commit")
                        and request.source_inventory_sha256 ==
                            profile.get("source_inventory_sha256"))
                elif approval["tool"] == "source_suite" and approval["program_id"] == PROGRAM_ID:
                    binding = profile.get("board_binding")
                    matches = (
                        profile.get("kind") == _GENERAL_SOURCE_PROFILE
                        and request.profile == _GENERAL_SOURCE_PROFILE
                        and type(binding) is dict
                        and request.source_commit == binding.get("source_commit")
                        and request.source_inventory_sha256 ==
                            binding.get("source_inventory_sha256")
                        and request.source_manifest_sha256 ==
                            binding.get("source_manifest_sha256")
                        and request.source_manifest_sha256 == approval["source_sha256"]
                        and request.max_runtime_seconds_per_check ==
                            binding.get("max_runtime_seconds")
                        and request.max_result_bytes == binding.get("max_result_bytes"))
                else:
                    matches = False
                if not matches:
                    raise AccessDenied("Reviewed source request differs from approval")
            if not conn.execute(select(controls.c.owner_id).where(controls.c.owner_id == actor["id"],
                    controls.c.paused.is_(False))).first():
                raise JobStopped("operations_paused")
            conn.execute(conflict_insert(conn, jobs).values(id=identifier, owner_id=actor["id"],
                approval_id=approval_id, dedupe_key=dedupe_key, state="queued",
                attempts=0, available_at=now, created_at=now)
                .on_conflict_do_nothing(index_elements=[jobs.c.owner_id, jobs.c.dedupe_key]))
            job = conn.execute(select(jobs).where(jobs.c.owner_id == actor["id"],
                jobs.c.dedupe_key == dedupe_key)).mappings().one()
            if job["approval_id"] != approval_id:
                raise AccessDenied("Scanner job key refers to another approval")
            if job["id"] == identifier:
                audit(conn, actor["id"], "scanner_job_queued", identifier)
            return job["id"]

    def revoke(self, approver_id: str, approval_id: str):
        require_current(self.engine)
        with self.engine.begin() as conn:
            self._actor(conn, approver_id, owner=True)
            if conn.execute(update(approvals).where(approvals.c.id == approval_id,
                    approvals.c.approved_by == approver_id).values(active=False)).rowcount != 1:
                raise AccessDenied("Scanner approval unavailable")
            conn.execute(update(jobs).where(jobs.c.approval_id == approval_id,
                jobs.c.state.in_(["queued", "running"])).values(state="blocked",
                lease_token=None, lease_until=None, error_code="approval_revoked"))
            audit(conn, approver_id, "scanner_approval_revoked", approval_id)

    def _gate(self, conn, job, *, filesystem=True):
        if conn.execute(update(system_controls).where(system_controls.c.id == "global",
                system_controls.c.emergency_stopped.is_(False))
                .values(emergency_stopped=False)).rowcount != 1:
            raise JobStopped("emergency_stop")
        approval = self._allowed(conn, job["approval_id"], filesystem=filesystem)
        if approval["owner_id"] != job["owner_id"]:
            raise JobStopped("scanner_approval_unavailable")
        if conn.execute(update(controls).where(controls.c.owner_id == job["owner_id"],
                controls.c.paused.is_(False)).values(paused=False)).rowcount != 1:
            raise JobStopped("operations_paused")
        return approval

    def claim(self, *, job_id: str | None = None):
        """Claim one due job, or only the named job without a fallback.

        An exact claim does not reap unrelated leases or prune retained data.
        If the named job is unavailable, gate and quota changes roll back.
        Generic workers retain the existing lease reaper and queue ordering.
        """
        exact = job_id is not None
        if exact:
            try:
                if (type(job_id) is not str or len(job_id) != 36
                        or str(uuid.UUID(job_id)) != job_id):
                    raise ValueError
            except ValueError as exc:
                raise ValueError("Canonical scanner job ID required") from exc
        require_current(self.engine)
        now = int(time.time())
        try:
            with self.engine.begin() as conn:
                if not exact:
                    conn.execute(update(jobs).where(jobs.c.state == "running", jobs.c.lease_until <= now,
                        jobs.c.attempts < 3).values(state="queued", available_at=now,
                        lease_token=None, lease_until=None, error_code="lease_expired"))
                    conn.execute(update(jobs).where(jobs.c.state == "running", jobs.c.lease_until <= now,
                        jobs.c.attempts >= 3).values(state="failed", lease_token=None,
                        lease_until=None, error_code="attempt_limit"))
                unsupported = tuple(tool for tool in _VERSIONS if not _host_can_run(tool))
                due_query = select(jobs).outerjoin(approvals,
                    jobs.c.approval_id == approvals.c.id).where(
                    jobs.c.state.in_(["queued", "paused"]),
                    jobs.c.available_at <= now, jobs.c.attempts < 3,
                    or_(approvals.c.tool.is_(None), approvals.c.tool.not_in(unsupported)))
                if exact:
                    due_query = due_query.where(jobs.c.id == job_id).limit(1)
                else:
                    due_query = due_query.order_by(jobs.c.created_at, jobs.c.id).limit(100)
                due = conn.execute(due_query).mappings().all()
                for job in due:
                    try:
                        approval = self._gate(conn, job)
                    except JobStopped as exc:
                        if exact:
                            raise _ExactClaimUnavailable from exc
                        paused = str(exc) in {"operations_paused", "emergency_stop"}
                        conn.execute(update(jobs).where(jobs.c.id == job["id"])
                            .values(state="paused" if paused else "blocked",
                                    error_code=str(exc) if paused else "scanner_approval_unavailable"))
                        continue
                    except (AccessDenied, PolicyDenied, ValueError) as exc:
                        if exact:
                            raise _ExactClaimUnavailable from exc
                        conn.execute(update(jobs).where(jobs.c.id == job["id"])
                            .values(state="blocked", error_code="scanner_approval_unavailable"))
                        continue
                    if any(conn.execute(select(table.c.id).where(table.c.owner_id == job["owner_id"],
                            table.c.state.in_(["running", "committing"]))).first()
                            for table in (research_jobs, validation_jobs, configuration_jobs,
                                          source_analysis_jobs, source_model_jobs, jobs)):
                        if exact:
                            raise _ExactClaimUnavailable
                        continue
                    day = now // 86400
                    conn.execute(conflict_insert(conn, quotas).values(owner_id=job["owner_id"],
                        utc_day=day, used=0).on_conflict_do_nothing(
                        index_elements=[quotas.c.owner_id, quotas.c.utc_day]))
                    if not _database_claim_consumes_quota(conn):
                        control = conn.execute(select(controls).where(
                            controls.c.owner_id == job["owner_id"])).mappings().one()
                        if conn.execute(update(quotas).where(quotas.c.owner_id == job["owner_id"],
                                quotas.c.utc_day == day, quotas.c.used < control["daily_run_limit"])
                                .values(used=quotas.c.used + 1)).rowcount != 1:
                            if exact:
                                raise _ExactClaimUnavailable
                            continue
                    # The restricted PostgreSQL role's trigger owns its increment.
                    # Other PostgreSQL roles and SQLite must consume quota here.
                    token = secrets.token_hex(32)
                    until = min(now + 120, approval["expires_at"], approval["retained_until"])
                    if conn.execute(update(jobs).where(jobs.c.id == job["id"],
                            jobs.c.state.in_(["queued", "paused"])).values(state="running",
                            attempts=job["attempts"] + 1, lease_token=token,
                            lease_until=until, error_code=None)).rowcount != 1:
                        raise JobStopped("scanner_claim_race")
                    audit(conn, job["owner_id"], "scanner_job_claimed", job["id"])
                    return dict(job, state="running", attempts=job["attempts"] + 1,
                        lease_token=token, lease_until=until)
        except _ExactClaimUnavailable:
            return None
        return None

    def check(self, job_id: str, token: str, *, include_job: bool = False):
        with self.engine.begin() as conn:
            now = int(time.time())
            job = conn.execute(select(jobs).where(jobs.c.id == job_id,
                jobs.c.state == "running", jobs.c.lease_token == token,
                jobs.c.lease_until > now)).mappings().first()
            if job is None:
                raise JobStopped("scanner_lease_unavailable")
            # This heartbeat runs for every captured source file and database
            # chunk. Recheck live authorization/lease here; the scanner itself
            # checks input hashes before/after execution, and claim/finish do
            # the full filesystem check. Re-reading multi-GB inputs on every
            # heartbeat would defeat the finite job deadline.
            approval = self._gate(conn, job, filesystem=False)
            if job["lease_until"] <= now + 65:
                until = min(now + 120, approval["expires_at"], approval["retained_until"])
                if conn.execute(update(jobs).where(jobs.c.id == job_id,
                        jobs.c.lease_token == token, jobs.c.lease_until > now)
                        .values(lease_until=until)).rowcount != 1:
                    raise JobStopped("scanner_lease_unavailable")
            return (dict(job), approval) if include_job else approval

    def finish(self, job_id: str, token: str, result: dict):
        now = int(time.time())
        with self.engine.begin() as conn:
            job = conn.execute(select(jobs).where(jobs.c.id == job_id,
                jobs.c.state == "running", jobs.c.lease_token == token,
                jobs.c.lease_until > now)).mappings().first()
            if job is None:
                raise JobStopped("scanner_lease_unavailable")
            approval = self._gate(conn, job)
            receipt = _receipt(result, approval)
            result_sha = _digest(receipt)
            if conn.execute(update(jobs).where(jobs.c.id == job_id,
                    jobs.c.state == "running", jobs.c.lease_token == token,
                    jobs.c.lease_until > int(time.time())).values(
                    state="committing")).rowcount != 1:
                raise JobStopped("scanner_publication_fence_failed")
            conn.execute(insert(records).values(id=job_id, owner_id=job["owner_id"],
                program_id=approval["program_id"], kind="scanner_run",
                payload=receipt, created_at=now))
            self._gate(conn, job)
            if conn.execute(update(jobs).where(jobs.c.id == job_id,
                    jobs.c.state == "committing", jobs.c.lease_token == token,
                    jobs.c.lease_until > int(time.time())).values(
                    state="succeeded", result_record_id=job_id,
                    result_sha256=result_sha, finished_at=now,
                    lease_token=None, lease_until=None, error_code=None)).rowcount != 1:
                raise JobStopped("scanner_publication_fence_failed")
            audit(conn, job["owner_id"], "scanner_job_succeeded", job_id)

    def fail(self, job_id: str, token: str, *, code="scanner_failed_or_unavailable"):
        with self.engine.begin() as conn:
            job = conn.execute(select(jobs).where(jobs.c.id == job_id,
                jobs.c.state == "running", jobs.c.lease_token == token)
                .with_for_update()).mappings().first()
            if not job:
                return
            now = (conn.execute(text("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint"))
                   .scalar_one() if conn.dialect.name == "postgresql" else int(time.time()))
            if job["lease_until"] is None:
                return
            if job["lease_until"] <= now:
                # The restricted PostgreSQL role permits only this exact
                # retirement after expiry. A stale worker must not publish a
                # generic failure or overwrite a newer worker's claim.
                state = "queued" if job["attempts"] < 3 else "failed"
                error_code = "lease_expired" if state == "queued" else "attempt_limit"
            else:
                # The database trigger samples its own clock after this read.
                # Let the claim reaper handle a lease about to expire instead
                # of racing that boundary with a live-lease failure code.
                if job["lease_until"] <= now + 2:
                    return
                allowed = {"worker_shutdown", "operations_paused", "emergency_stop",
                           "scanner_approval_unavailable", "scanner_inputs_changed",
                           "scanner_advisory_database_expired",
                           "scanner_advisory_database_unavailable",
                           "scanner_failed_or_unavailable"}
                error_code = code if code in allowed else "scanner_failed_or_unavailable"
                retry = error_code == "worker_shutdown" and job["attempts"] < 3
                paused = error_code in {"operations_paused", "emergency_stop"}
                blocked = error_code in {"scanner_approval_unavailable", "scanner_inputs_changed"}
                state = "queued" if retry else "paused" if paused else "blocked" if blocked else "failed"
            changed = conn.execute(update(jobs).where(jobs.c.id == job_id,
                jobs.c.state == "running", jobs.c.lease_token == token).values(
                state=state, error_code=error_code,
                available_at=now if error_code == "lease_expired" else now + 30,
                lease_token=None, lease_until=None)).rowcount
            if changed == 1:
                audit(conn, job["owner_id"], "scanner_job_failed", job_id)

    def reap_named_expired(self, actor: dict, job_id: str, *,
                           expected_job_binding_sha256: str) -> bool:
        """Retire only an exact approved source-suite lease after expiry."""
        try:
            if (type(job_id) is not str or len(job_id) != 36
                    or str(uuid.UUID(job_id)) != job_id):
                raise ValueError
        except ValueError as exc:
            raise ValueError("Canonical scanner job ID required") from exc
        if (type(expected_job_binding_sha256) is not str
                or _HEX.fullmatch(expected_job_binding_sha256) is None):
            raise ValueError("Exact source job admission digest required")
        require_current(self.engine)
        now = int(time.time())
        with self.engine.begin() as conn:
            self._actor(conn, actor["id"])
            job = conn.execute(select(jobs).where(
                jobs.c.id == job_id, jobs.c.owner_id == actor["id"],
                jobs.c.state == "running", jobs.c.lease_until <= now)
                .with_for_update()).mappings().first()
            if job is None:
                return False
            approval = self._allowed(conn, job["approval_id"])
            if (approval["tool"] != "source_suite"
                    or _digest(_exact_queued_job_binding(job, approval)) !=
                       expected_job_binding_sha256):
                raise AccessDenied("Expired source job admission changed")
            retried = conn.execute(update(jobs).where(
                jobs.c.id == job_id, jobs.c.owner_id == actor["id"],
                jobs.c.state == "running", jobs.c.lease_until <= now,
                jobs.c.attempts < 3).values(state="queued", available_at=now,
                lease_token=None, lease_until=None,
                error_code="lease_expired")).rowcount
            exhausted = conn.execute(update(jobs).where(
                jobs.c.id == job_id, jobs.c.owner_id == actor["id"],
                jobs.c.state == "running", jobs.c.lease_until <= now,
                jobs.c.attempts >= 3).values(state="failed", lease_token=None,
                lease_until=None, error_code="attempt_limit")).rowcount
            return bool(retried or exhausted)

    def list_jobs(self, actor: dict) -> list[dict]:
        with self.engine.connect() as conn:
            self._actor(conn, actor["id"])
            return [dict(row) for row in conn.execute(select(jobs.c.id, jobs.c.approval_id,
                jobs.c.state, jobs.c.attempts, jobs.c.error_code,
                jobs.c.result_sha256, jobs.c.created_at, jobs.c.finished_at)
                .where(jobs.c.owner_id == actor["id"])
                .order_by(jobs.c.created_at.desc(), jobs.c.id).limit(100)).mappings()]

    def pending_job_binding(self, actor: dict, job_id: str) -> dict | None:
        """Read the current exact queued local job without claiming or running it.

        The caller must compare this with a separately trusted campaign grant;
        ``run_once`` repeats the match with its pre-run hook after claim.
        """
        try:
            if (type(job_id) is not str or len(job_id) != 36
                    or str(uuid.UUID(job_id)) != job_id):
                raise ValueError
        except ValueError as exc:
            raise ValueError("Canonical scanner job ID required") from exc
        require_current(self.engine)
        with self.engine.connect() as conn:
            self._actor(conn, actor["id"])
            job = conn.execute(select(jobs).where(jobs.c.id == job_id,
                jobs.c.owner_id == actor["id"],
                jobs.c.state.in_(("queued", "paused")),
                jobs.c.available_at <= int(time.time()),
                jobs.c.attempts < 3)).mappings().first()
            if job is None:
                return None
            try:
                approval = self._allowed(conn, job["approval_id"])
            except (JobStopped, PolicyDenied, ValueError) as exc:
                raise AccessDenied("Current scanner approval unavailable") from exc
            if (approval["owner_id"] != actor["id"]
                    or not _host_can_run(approval["tool"])):
                raise AccessDenied("Exact local scanner job unavailable")
            return _exact_queued_job_binding(job, approval)

    def result(self, actor: dict, job_id: str) -> dict | None:
        with self.engine.connect() as conn:
            self._actor(conn, actor["id"])
            row = conn.execute(select(jobs, approvals.c.retained_until,
                records.c.payload, records.c.kind).join(approvals,
                jobs.c.approval_id == approvals.c.id).outerjoin(records,
                jobs.c.result_record_id == records.c.id).where(jobs.c.id == job_id,
                jobs.c.owner_id == actor["id"])).mappings().first()
            if (not row or row["state"] != "succeeded" or row["kind"] != "scanner_run"
                    or row["retained_until"] <= int(time.time())):
                return None
            if _digest(row["payload"]) != row["result_sha256"]:
                raise AccessDenied("Saved scanner result integrity differs")
            return row["payload"]

    def result_binding(self, actor: dict, job_id: str) -> dict | None:
        """Return current approval and hash provenance for one finished report.

        This read grants no verification or submission authority. The source
        bytes, executable, owner and approval must still match their current
        policy, and the saved record must match its recorded digest.
        """
        require_current(self.engine)
        with self.engine.begin() as conn:
            self._actor(conn, actor["id"])
            row = conn.execute(select(jobs, records.c.payload, records.c.kind)
                .outerjoin(records, jobs.c.result_record_id == records.c.id)
                .where(jobs.c.id == job_id, jobs.c.owner_id == actor["id"])
                ).mappings().first()
            if (not row or row["state"] != "succeeded"
                    or row["result_record_id"] != job_id
                    or row["kind"] != "scanner_run"):
                return None
            try:
                approval = self._allowed(conn, row["approval_id"])
            except (JobStopped, PolicyDenied, ValueError) as exc:
                raise AccessDenied("Current scanner approval unavailable") from exc
            if (approval["owner_id"] != actor["id"]
                    or approval["retained_until"] <= int(time.time())
                    or _digest(row["payload"]) != row["result_sha256"]):
                raise AccessDenied("Saved scanner result binding differs")
            return {"job_id": job_id, "owner_id": actor["id"],
                "program_id": approval["program_id"],
                "approval_id": row["approval_id"],
                "policy_sha256": approval["policy_sha256"],
                "source_sha256": approval["source_sha256"],
                "tool": approval["tool"],
                "retained_until": approval["retained_until"],
                "saved_receipt_sha256": row["result_sha256"]}

    def completed_job_exact_binding(self, actor: dict,
                                    job_id: str) -> dict | None:
        """Reauthenticate the full approval for one saved source-suite job."""
        require_current(self.engine)
        with self.engine.connect() as conn:
            self._actor(conn, actor["id"])
            row = conn.execute(select(jobs, records.c.kind,
                records.c.payload).outerjoin(records,
                jobs.c.result_record_id == records.c.id).where(
                jobs.c.id == job_id, jobs.c.owner_id == actor["id"])
                ).mappings().first()
            if (not row or row["state"] != "succeeded"
                    or row["result_record_id"] != job_id
                    or row["kind"] != "scanner_run"
                    or type(row["payload"]) is not dict
                    or _digest(row["payload"]) != row["result_sha256"]):
                return None
            try:
                approval = self._allowed(conn, row["approval_id"])
            except (JobStopped, PolicyDenied, ValueError) as exc:
                raise AccessDenied("Current scanner approval unavailable") from exc
            if (approval["tool"] != "source_suite"
                    or approval["owner_id"] != actor["id"]
                    or approval["retained_until"] <= int(time.time())):
                raise AccessDenied("Current source-suite approval unavailable")
            return _exact_queued_job_binding(row, approval)

    def source_suite_candidates(self, actor: dict, job_id: str):
        """Read four suspected batches from one current, integrity-bound suite.

        The returned binding is tied to the persisted owner, program, policy,
        and source snapshot. It authorizes neither a model request nor a report.
        """
        from .scanner_candidate_projection import (
            ScannerCandidateBinding, ScannerCandidateDenied,
            project_source_suite_candidates,
        )

        with self.engine.connect() as conn:
            self._actor(conn, actor["id"])
            row = conn.execute(select(
                jobs.c.state, jobs.c.result_sha256,
                approvals.c.owner_id.label("approval_owner_id"),
                approvals.c.program_id, approvals.c.policy_sha256,
                approvals.c.policy_expires_at, approvals.c.source_sha256,
                approvals.c.retained_until, approvals.c.active,
                approvals.c.tool.label("approved_tool"),
                records.c.kind, records.c.payload).join(approvals,
                jobs.c.approval_id == approvals.c.id).outerjoin(records,
                jobs.c.result_record_id == records.c.id).where(
                jobs.c.id == job_id, jobs.c.owner_id == actor["id"])
                ).mappings().first()
            now = int(time.time())
            if (not row or row["state"] != "succeeded"
                    or row["kind"] != "scanner_run"
                    or row["approved_tool"] != "source_suite"
                    or row["approval_owner_id"] != actor["id"]
                    or row["active"] is not True
                    or min(row["retained_until"], row["policy_expires_at"]) <= now
                    or type(row["payload"]) is not dict
                    or _digest(row["payload"]) != row["result_sha256"]):
                raise AccessDenied("Current source-suite evidence unavailable")
            binding = ScannerCandidateBinding(
                owner_id=row["approval_owner_id"],
                program_id=row["program_id"],
                policy_sha256=row["policy_sha256"],
                source_sha256=row["source_sha256"],
                asset_sha256=row["source_sha256"],
                expires_at=datetime.fromtimestamp(min(row["retained_until"],
                    row["policy_expires_at"]), timezone.utc),
            )
            try:
                batches = project_source_suite_candidates(row["payload"], binding)
            except ScannerCandidateDenied as exc:
                raise AccessDenied("Source-suite candidate binding differs") from exc
            return binding, batches

    def prune_expired(self) -> int:
        """Discard retained observations after expiry; keep hash/count receipts."""
        now = int(time.time())
        removed = 0
        with self.engine.begin() as conn:
            offset = 0
            while True:
                expired = conn.execute(select(jobs.c.id, jobs.c.result_sha256, records.c.payload)
                    .join(approvals, jobs.c.approval_id == approvals.c.id)
                    .join(records, jobs.c.result_record_id == records.c.id)
                    .where(approvals.c.retained_until <= now, jobs.c.state == "succeeded",
                           records.c.kind == "scanner_run")
                    .order_by(jobs.c.id).offset(offset).limit(100)).mappings().all()
                if not expired:
                    break
                offset += len(expired)
                for row in expired:
                    payload = row["payload"]
                    if not isinstance(payload, dict) or payload.get("redacted") is True:
                        continue
                    receipt = {"profile": "bounded-local-scanner-job-v1", "redacted": True,
                        "original_result_sha256": row["result_sha256"],
                        "suspected_count": payload.get("suspected_count", 0)}
                    conn.execute(update(records).where(records.c.id == row["id"])
                        .values(payload=receipt))
                    removed += 1
        return removed


def _verify_current_suite_board(approval) -> None:
    """Recheck the exact source-only board at the start/end of a bound run."""
    from .bounty_lab_queue_bridge import (
        BountyLabQueueDenied, MANIFEST_SHA256, POLICY_REFERENCE, PROGRAM_ID,
        SOURCE_MANIFEST_SHA256, validate_suite_checkout,
    )
    from .bounty_lab_feed import DemoFeedDenied, fetch_hosted_manifest
    if approval["program_id"] != PROGRAM_ID:
        return
    source = Path(approval["source_path"])
    if (approval["tool"] != "source_suite" or len(source.parts) < 3
            or source.parts[-2:] != (".local", "amcyberworld-readonly-audit")
            or approval["policy_reference"] != POLICY_REFERENCE
            or approval["policy_sha256"] != MANIFEST_SHA256
            or approval["source_sha256"] != SOURCE_MANIFEST_SHA256):
        raise PolicyDenied("Exact simulated source-board approval required")
    try:
        program, _files, _bytes = validate_suite_checkout(
            fetch_hosted_manifest(), workspace=source.parents[1])
    except (BountyLabQueueDenied, DemoFeedDenied) as exc:
        raise PolicyDenied("Current simulated source board unavailable") from exc
    if program.checkout != source:
        raise PolicyDenied("Pinned simulated source checkout changed")


def run_once(engine, *, shutdown=None, job_id: str | None = None,
             pre_run_admit=None, result_handoff=None):
    """Start one installed scanner for an already approved local job."""
    if pre_run_admit is not None and not callable(pre_run_admit):
        raise ValueError("Scanner pre-run admission must be callable")
    if result_handoff is not None and not callable(result_handoff):
        raise ValueError("Scanner result handoff must be callable")
    if result_handoff is not None and pre_run_admit is None:
        raise ValueError("Native result handoff requires exact job admission")
    queue = ScannerQueue(engine)
    if job_id is None:
        queue.prune_expired()
    job = queue.claim(job_id=job_id)
    if job is None:
        return False
    identifier, token = job["id"], job["lease_token"]
    native_reports = []

    def capture_native_report(raw: bytes) -> None:
        if (type(raw) is not bytes or not raw or len(raw) > 8 * 1024 * 1024
                or native_reports):
            raise PolicyDenied("One bounded native report required")
        native_reports.append(raw)

    def check(*, include_job: bool = False):
        if shutdown is not None and shutdown.requested:
            raise JobStopped("worker_shutdown")
        return queue.check(identifier, token, include_job=include_job)

    try:
        if pre_run_admit is None:
            approval = check()
        else:
            current_job, approval = check(include_job=True)
            if pre_run_admit(current_job, approval) is not True:
                raise PolicyDenied("Exact campaign stage differs from scanner job")
        tool = approval["tool"]
        binary = Path(approval["expected_executable_path"])
        if tool == "multilang_source":
            from .multilang_source_runtime import run_source_profile
            profile = approval["profile"]

            def offline_isolation_check():
                check()
                if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").is_file():
                    raise PolicyDenied("Verified local no-network scanner isolation required")
                return True

            result = run_source_profile(Path(approval["source_path"]),
                profile=_MULTILANG_PROFILE, binary=binary,
                expected_executable_sha256=approval["expected_executable_sha256"],
                expected_source_sha256=approval["source_sha256"],
                trivy_binary=Path(profile["trivy_executable_path"]),
                trivy_sha256=profile["trivy_executable_sha256"],
                db_cache=Path(profile["db_cache_path"]),
                expected_db_metadata_sha256=profile["db_metadata_sha256"],
                expected_db_sha256=profile["db_sha256"],
                isolation_check=offline_isolation_check,
                cancellation_check=check,
                timeout_seconds=_MAX_MULTILANG_SECONDS)
        elif tool == "source_suite":
            from .general_source_suite import run_offline_source_suite

            _verify_current_suite_board(approval)

            def offline_suite_isolation_check():
                check()
                if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").is_file():
                    raise PolicyDenied("Verified local no-network scanner isolation required")
                return True

            result = run_offline_source_suite(dict(approval),
                isolation_check=offline_suite_isolation_check,
                cancellation_check=check,
                timeout_seconds=(approval["profile"]["board_binding"]["max_runtime_seconds"]
                                 if "board_binding" in approval["profile"] else
                                 _MAX_SOURCE_SUITE_SECONDS),
                native_report_sink=(capture_native_report
                                    if result_handoff is not None else None))
        elif tool == "sql_lexical_review":
            from .tool_adapters.sql_source_runtime import run_sql_source_review
            from .scanner_campaign_execution import _validate_sql_receipt

            raw = run_sql_source_review(Path(approval["source_path"]),
                expected_source_sha256=approval["source_sha256"],
                cancellation_check=check)
            opaque_regions = _validate_sql_receipt(
                raw, approval["source_sha256"])
            observations = [{**item, "tool": tool,
                "owner_id": approval["owner_id"],
                "program_id": approval["program_id"],
                "policy_reference": approval["policy_reference"],
                "policy_sha256": approval["policy_sha256"],
                "validation_performed": False,
                "report_eligible": False,
                "submission_authorized": False}
                for item in raw["observations"]]
            result = {**raw,
                "owner_id": approval["owner_id"],
                "program_id": approval["program_id"],
                "policy_reference": approval["policy_reference"],
                "policy_sha256": approval["policy_sha256"],
                "asset_id": hashlib.sha256(
                    approval["source_path"].encode("utf-8")).hexdigest(),
                "native_execution": True,
                "live_target_scanned": False,
                "coverage_kind": raw["coverage_kind"],
                "parse_status": raw["parse_status"],
                "dialect_status": raw["dialect_status"],
                "opaque_regions": opaque_regions,
                "observations": observations}
            result.pop("report_sha256", None)
            native_report = json.dumps(result, sort_keys=True,
                separators=(",", ":"), ensure_ascii=True,
                allow_nan=False).encode("utf-8")
            result["report_sha256"] = hashlib.sha256(native_report).hexdigest()
            if result_handoff is not None:
                capture_native_report(native_report)
        elif tool == "semgrep":
            grant = RepositoryGrant(approval["owner_id"], approval["program_id"],
                Path(approval["source_path"]), approval["policy_reference"],
                _utc(approval["expires_at"]), True)
            result = run_semgrep(grant, approval["owner_id"], approval["program_id"],
                binary=binary, expected_version=approval["expected_version"],
                policy_sha256=approval["policy_sha256"], cancellation_check=check,
                timeout_seconds=_MAX_SECONDS,
                native_report_sink=(capture_native_report
                    if result_handoff is not None else None))
        elif tool == "zap":
            from .zap_runner import run_owned_zap_fixture
            result = run_owned_zap_fixture(approval, job_id=identifier,
                                           lease_check=check)
        elif tool == "nmap":
            from .nmap_runner import run_owned_nmap_fixture
            result = run_owned_nmap_fixture(approval, job_id=identifier,
                                            lease_check=check)
        elif tool == "slither":
            grant = ContractRunGrant(owner_id=approval["owner_id"],
                program_id=approval["program_id"], asset_id=hashlib.sha256(
                    approval["source_path"].encode()).hexdigest(),
                policy_reference=approval["policy_reference"],
                policy_sha256=approval["policy_sha256"],
                policy_collected_at=_utc(approval["policy_collected_at"]),
                policy_expires_at=_utc(approval["policy_expires_at"]),
                source_path=Path(approval["source_path"]),
                source_sha256=approval["source_sha256"],
                expires_at=_utc(approval["expires_at"]),
                retained_until=_utc(approval["retained_until"]),
                max_source_bytes=250_000, max_report_bytes=2_000_000,
                max_findings=200, approved=True)
            profile = approval["profile"]
            result = run_slither(grant, approval["owner_id"], approval["program_id"],
                slither_binary=binary,
                slither_sha256=approval["expected_executable_sha256"],
                compiler_binary=Path(profile["compiler_path"]),
                compiler_sha256=profile["compiler_sha256"],
                expected_version=approval["expected_version"],
                cancellation_check=check, timeout_seconds=_MAX_SECONDS,
                native_report_sink=(capture_native_report
                    if result_handoff is not None else None))
        elif tool in {"forge", "echidna"}:
            profile = approval["profile"]
            grant = LocalContractTestGrant(owner_id=approval["owner_id"],
                program_id=approval["program_id"], asset_id=hashlib.sha256(
                    approval["source_path"].encode()).hexdigest(),
                policy_reference=approval["policy_reference"],
                policy_sha256=approval["policy_sha256"],
                policy_collected_at=_utc(approval["policy_collected_at"]),
                policy_expires_at=_utc(approval["policy_expires_at"]),
                source_path=Path(approval["source_path"]),
                source_sha256=approval["source_sha256"],
                tool=tool, contract_name=profile["contract_name"],
                expires_at=_utc(approval["expires_at"]),
                retained_until=_utc(approval["retained_until"]),
                max_source_bytes=250_000, max_report_bytes=256_000,
                max_findings=200, approved=True)
            result = run_local_contract_test(grant, approval["owner_id"],
                approval["program_id"], engine_binary=binary,
                engine_sha256=approval["expected_executable_sha256"],
                compiler_binary=Path(profile["compiler_path"]),
                compiler_sha256=profile["compiler_sha256"],
                expected_version=approval["expected_version"],
                compiler_version=profile["compiler_version"],
                crytic_binary=Path(profile["crytic_path"]) if tool == "echidna" else None,
                crytic_sha256=profile["crytic_sha256"] if tool == "echidna" else None,
                crytic_version=profile["crytic_version"] if tool == "echidna" else "0.4.2",
                cancellation_check=check, timeout_seconds=_MAX_SECONDS,
                native_report_sink=(capture_native_report
                    if result_handoff is not None else None))
        else:
            grant = LocalStaticRunGrant(owner_id=approval["owner_id"],
                program_id=approval["program_id"], asset_id=hashlib.sha256(
                    approval["source_path"].encode()).hexdigest(),
                policy_reference=approval["policy_reference"],
                policy_sha256=approval["policy_sha256"],
                policy_collected_at=_utc(approval["policy_collected_at"]),
                policy_expires_at=_utc(approval["policy_expires_at"]),
                source_path=Path(approval["source_path"]),
                source_sha256=approval["source_sha256"], tool=tool,
                expected_version=approval["expected_version"],
                expires_at=_utc(approval["expires_at"]),
                retained_until=_utc(approval["retained_until"]), approved=True,
                framework="dockerfile" if tool == "checkov" else "",
                expected_db_metadata_sha256=(approval["profile"]["db_metadata_sha256"]
                    if tool == "trivy" else None),
                expected_db_sha256=(approval["profile"]["db_sha256"]
                    if tool == "trivy" else None))
            db = (Path(approval["profile"]["db_cache_path"])
                  if tool == "trivy" else None)
            result = run_local_static(grant, approval["owner_id"],
                approval["program_id"], binary=binary, trivy_db_cache=db,
                cancellation_check=check, timeout_seconds=_MAX_SECONDS,
                native_report_sink=(capture_native_report
                    if result_handoff is not None else None))
        check()
        if tool == "multilang_source":
            from .bounty_lab_feed import DemoFeedDenied, fetch_hosted_manifest
            try:
                if hashlib.sha256(fetch_hosted_manifest()).hexdigest() != approval["policy_sha256"]:
                    raise PolicyDenied("Reviewed source listing changed before publication")
            except DemoFeedDenied as exc:
                raise PolicyDenied("Reviewed source listing unavailable before publication") from exc
            check()
        if tool == "source_suite":
            _verify_current_suite_board(approval)
            check()
        if result_handoff is not None:
            # Recheck the exact claimed job and grant after scanning, while the
            # native report still exists only in this process. The handoff
            # adapter is responsible for encrypting candidate evidence; the
            # durable queue receipt below remains redacted.
            current_job, current_approval = check(include_job=True)
            if pre_run_admit(current_job, current_approval) is not True:
                raise PolicyDenied("Exact campaign stage changed before result handoff")
            if len(native_reports) != 1:
                raise PolicyDenied("Native scanner report was not captured")
            result_handoff(current_job, current_approval, result, native_reports[0])
            check()
            native_reports.clear()
        queue.finish(identifier, token, result)
    except JobStopped as exc:
        queue.fail(identifier, token, code=str(exc))
        return True
    except (PolicyDenied, AccessDenied):
        queue.fail(identifier, token, code="scanner_approval_unavailable")
        return True
    except Exception as exc:
        queue.fail(identifier, token, code=_scanner_failure_code(exc))
        return True
    return True
