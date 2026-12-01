"""Run bounded offline code, dependency, secret, and IaC adapters as one job.

The queue owns policy, expiry, executable pins, lease and persistence. This
component accepts only that already checked approval and never fetches a
repository, URL, rule pack or advisory database.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import time
from typing import Callable, Mapping

from .policy import PolicyDenied
from .tool_adapters.code_binary import manifest_sha256
from .tool_adapters.general_semgrep_runtime import (
    _capture, _files, _manifest, run_general_semgrep_source,
)
from .tool_adapters.general_secret_runtime import run_general_secret_source
from .tool_adapters.general_dependency_runtime import (
    GeneralDependencyGrant, run_general_dependency, select_dependency_manifests,
)
from .tool_adapters.general_iac_runtime import (
    GeneralIacGrant, run_general_iac, select_iac_sources,
)
from .tool_adapters.python_tool_environment import (
    attest_semgrep_environment, verify_semgrep_environment_unchanged,
)
from .tool_adapters.local_static_runtime import _db_cache
from .scanner_native_report_bundle import (
    encode_source_suite_native_report_bundle,
    expected_source_suite_report_hashes,
    validate_source_suite_native_report_bundle,
)


PROFILE = "offline_source_suite_v2"
MAX_SECONDS = 360


def _utc(value: int) -> datetime:
    return datetime.fromtimestamp(value, timezone.utc)


def run_offline_source_suite(
    approval: Mapping[str, object], *,
    isolation_check: Callable[[], bool], cancellation_check=None,
    timeout_seconds: int = MAX_SECONDS, native_report_sink=None,
) -> dict:
    """Return redacted sub-reports and optionally hand off a private raw bundle.

    Raw output is captured only when a trusted result-handoff callback is
    configured. The callback must encrypt it before retaining or transferring
    it; scanner receipts continue to contain hashes and redacted observations.
    """
    if (type(approval) is not dict or type(approval.get("profile")) is not dict
            or approval["profile"].get("kind") != PROFILE
            or type(timeout_seconds) is not int
            or not 1 <= timeout_seconds <= MAX_SECONDS
            or not callable(isolation_check)
            or native_report_sink is not None and not callable(native_report_sink)
            or cancellation_check is not None and not callable(cancellation_check)):
        raise PolicyDenied("Exact approved offline source suite required")
    details = approval["profile"]
    deadline = time.monotonic() + timeout_seconds
    native_reports: list[tuple[str, str, bytes]] = []

    def capture_native_report(tool: str, input_key: str, raw: bytes) -> None:
        if native_report_sink is None:
            raise PolicyDenied("Raw report capture was not admitted")
        if type(raw) is not bytes:
            raise PolicyDenied("Exact native report bytes required")
        native_reports.append((tool, input_key, raw))

    def remaining(stage_cap: int) -> int:
        if cancellation_check is not None:
            cancellation_check()
        seconds = int(deadline - time.monotonic())
        if seconds < 1:
            raise PolicyDenied("Offline source suite deadline elapsed")
        return min(stage_cap, seconds)

    if isolation_check() is not True:
        raise PolicyDenied("Verified no-network isolation required")
    if cancellation_check is not None:
        cancellation_check()
    source = Path(approval["source_path"])
    semgrep_environment = attest_semgrep_environment(
        Path(approval["expected_executable_path"]),
        expected_sha256=details["semgrep_environment_sha256"],
    )
    if semgrep_environment["launcher_sha256"] != approval["expected_executable_sha256"]:
        raise PolicyDenied("Semgrep launcher differs from approved environment")
    captured = _capture(source, cancellation_check)
    source_manifest = _manifest(captured)
    if manifest_sha256(source_manifest) != approval["source_sha256"]:
        raise PolicyDenied("Local source differs from approved manifest")
    inventory = _files(source_manifest, captured)
    if any(row["status"] == "failed" for row in inventory):
        raise PolicyDenied("Supported source cannot be analyzed as text")
    candidates = select_dependency_manifests(source_manifest)
    if candidates:
        # Refuse an expired advisory database before spending time on the
        # preceding tools. The dependency adapter still rechecks it at use.
        _db_cache(Path(details["db_cache_path"]))
    semgrep = None
    if any(row["status"] == "analyzed" for row in inventory):
        semgrep = run_general_semgrep_source(
            source, binary=Path(approval["expected_executable_path"]),
            expected_binary_sha256=approval["expected_executable_sha256"],
            expected_source_sha256=approval["source_sha256"],
            isolation_check=isolation_check, cancellation_check=cancellation_check,
            timeout_seconds=remaining(60),
            native_report_sink=(capture_native_report
                                if native_report_sink is not None else None),
        )
        if semgrep.get("source_manifest") != source_manifest:
            raise PolicyDenied("Offline code scanner omitted its exact source manifest")
    secrets = run_general_secret_source(
        source, binary=Path(details["gitleaks_executable_path"]),
        expected_binary_sha256=details["gitleaks_executable_sha256"],
        expected_source_sha256=approval["source_sha256"],
        isolation_check=isolation_check, cancellation_check=cancellation_check,
        timeout_seconds=remaining(120),
        native_report_sink=(capture_native_report
                            if native_report_sink is not None else None),
    )
    if secrets.get("source_manifest") != source_manifest:
        raise PolicyDenied("Secret and code source inventories differ")
    dependencies = None
    if candidates:
        grant = GeneralDependencyGrant(
            owner_id=approval["owner_id"], program_id=approval["program_id"],
            policy_reference=approval["policy_reference"],
            policy_sha256=approval["policy_sha256"],
            policy_collected_at=_utc(approval["policy_collected_at"]),
            policy_expires_at=_utc(approval["policy_expires_at"]),
            source_root=source, source_manifest=candidates,
            trivy_binary=Path(details["trivy_executable_path"]),
            trivy_sha256=details["trivy_executable_sha256"],
            db_cache=Path(details["db_cache_path"]),
            db_metadata_sha256=details["db_metadata_sha256"],
            db_sha256=details["db_sha256"],
            expires_at=_utc(approval["expires_at"]),
            retained_until=_utc(approval["retained_until"]), approved=True,
        )
        if cancellation_check is not None:
            cancellation_check()
        dependencies = run_general_dependency(
            grant, approval["owner_id"], approval["program_id"],
            cancellation_check=cancellation_check,
            timeout_seconds=remaining(60),
            native_report_sink=(capture_native_report
                                if native_report_sink is not None else None),
        )
    iac = None
    selected_iac = select_iac_sources(source_manifest)
    if selected_iac:
        grant = GeneralIacGrant(
            owner_id=approval["owner_id"], program_id=approval["program_id"],
            policy_reference=approval["policy_reference"],
            policy_sha256=approval["policy_sha256"],
            policy_collected_at=_utc(approval["policy_collected_at"]),
            policy_expires_at=_utc(approval["policy_expires_at"]),
            source_root=source, source_manifest=selected_iac,
            checkov_binary=Path(details["checkov_executable_path"]),
            checkov_sha256=details["checkov_executable_sha256"],
            checkov_environment_sha256=details["checkov_environment_sha256"],
            expires_at=_utc(approval["expires_at"]),
            retained_until=_utc(approval["retained_until"]), approved=True,
        )
        if cancellation_check is not None:
            cancellation_check()
        iac = run_general_iac(
            grant, approval["owner_id"], approval["program_id"],
            cancellation_check=cancellation_check,
            timeout_seconds=remaining(120),
            native_report_sink=(capture_native_report
                                if native_report_sink is not None else None),
        )
    if cancellation_check is not None:
        cancellation_check()
    remaining(MAX_SECONDS)
    verify_semgrep_environment_unchanged(semgrep_environment,
        launcher=Path(approval["expected_executable_path"]))
    remaining(MAX_SECONDS)
    if isolation_check() is not True:
        raise PolicyDenied("Verified no-network isolation required")
    result = {"profile": PROFILE, "tool": "source_suite", "tool_version": "2",
        "source_sha256": approval["source_sha256"],
        "source_manifest": source_manifest,
        "semgrep_environment_sha256": semgrep_environment["closure_sha256"],
        "semgrep": semgrep, "secrets": secrets,
        "dependencies": dependencies, "iac": iac,
        "scanner_execution_performed": True,
        "live_target_scanned": False,
        "validation_performed": False,
        "report_eligible": False,
        "submission_authorized": False}
    if native_report_sink is not None:
        expected = expected_source_suite_report_hashes(result)
        bundle = encode_source_suite_native_report_bundle(
            approval["source_sha256"], native_reports)
        # The bundle is checked against the independent redacted receipt map
        # before it crosses the trusted encryption handoff.
        validate_source_suite_native_report_bundle(
            bundle, source_sha256=approval["source_sha256"],
            expected_report_hashes=expected)
        native_report_sink(bundle)
    elif native_reports:
        raise PolicyDenied("Native report bytes cannot be retained without a verifier handoff")
    return result
