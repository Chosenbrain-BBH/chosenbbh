"""Offline admission of one reviewed simulated source listing to a durable queue.

The listing is data, not scan authority. This bridge never fetches a URL,
approves a scanner, runs a tool, or creates a website/domain job. A separate
active owner capability and a queue-side transactional profile gate are both
required before a job can be enqueued.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import uuid

from .bounty_lab_feed import (
    CHECKOUT, MAX_MANIFEST_BYTES, DemoFeedDenied, DemoProgram, load_program,
    verify_checkout,
)
from .source_language_inventory import SourceInventoryDenied, inventory_git_source
from .policy import PolicyDenied
from .tool_adapters.general_iac_runtime import select_iac_sources
from .tool_adapters.general_semgrep_runtime import (
    GeneralSemgrepFailed, source_manifest_digest,
)


PROGRAM_ID = "amcyberworld-source-demo"
POLICY_REFERENCE = "lab://amcyberworld/source-demo-v1"
PROFILE = "amcyberworld_offline_source_v1"
SUITE_PROFILE = "offline_source_suite_v2"
MANIFEST_SHA256 = "759735b268b2b8410fb12951f77dfe9ec6c08f4339765f8d05ee7322812b0c5f"
SOURCE_COMMIT = "2322b53e76074d4c6feb593518ee85bae4b2e4fd"
SOURCE_INVENTORY_SHA256 = "52e5cad8e284d260c976b988c92564db1c58f09207be75ef951f0d3c00f1c1bb"
SOURCE_MANIFEST_SHA256 = "e75697e8838e641975dd55d63654cf4b5e7070bda88bdf807c31a07aa7dbaf7d"
POLICY_DEADLINE = datetime(2026, 10, 20, 20, tzinfo=timezone.utc)
BOARD_SUITE_BINDING = {
    "board_manifest_sha256": MANIFEST_SHA256,
    "source_commit": SOURCE_COMMIT,
    "source_inventory_sha256": SOURCE_INVENTORY_SHA256,
    "source_manifest_sha256": SOURCE_MANIFEST_SHA256,
    "max_runtime_seconds": 120,
    "max_result_bytes": 65_536,
    "external_target_requests": 0,
    "max_new_spend_usd": 0,
}


class BountyLabQueueDenied(ValueError):
    """Current exact source, separate approval, or queue profile is absent."""


@dataclass(frozen=True)
class OfflineSourceApproval:
    """Caller-supplied capability; the queue must verify its stored counterpart."""

    approval_id: str
    owner_id: str
    approved_by: str
    profile: str
    manifest_sha256: str
    source_commit: str
    source_inventory_sha256: str
    source_only_approved: bool
    active: bool
    policy_collected_at: datetime
    expires_at: datetime
    retained_until: datetime
    external_target_requests: int = 0
    max_new_spend_usd: int = 0
    source_manifest_sha256: str | None = None


@dataclass(frozen=True)
class PinnedSourceRequest:
    """Bounded, source-only plan passed to the durable queue profile gate."""

    profile: str
    program_id: str
    policy_reference: str
    policy_sha256: str
    source_path: Path
    source_commit: str
    source_inventory_sha256: str
    source_files: int
    source_bytes: int
    expires_at: datetime
    retained_until: datetime
    max_runtime_seconds_per_check: int
    external_target_requests: int = 0
    max_new_spend_usd: int = 0
    source_manifest_sha256: str | None = None
    max_result_bytes: int | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid(value: object) -> bool:
    if type(value) is not str:
        return False
    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def _current_approval(approval: OfflineSourceApproval, actor: dict,
                      program, current: datetime, *,
                      expected_profile: str = PROFILE) -> None:
    if (not isinstance(approval, OfflineSourceApproval)
            or type(actor) is not dict or not _uuid(actor.get("id"))
            or not _uuid(approval.approval_id) or not _uuid(approval.owner_id)
            or not _uuid(approval.approved_by)
            or actor["id"] != approval.owner_id
            or approval.profile != expected_profile
            or approval.manifest_sha256 != MANIFEST_SHA256
            or approval.source_commit != SOURCE_COMMIT
            or approval.source_inventory_sha256 != SOURCE_INVENTORY_SHA256
            or approval.source_only_approved is not True
            or approval.active is not True
            or type(approval.external_target_requests) is not int
            or approval.external_target_requests != 0
            or type(approval.max_new_spend_usd) is not int
            or approval.max_new_spend_usd != 0
            or (approval.source_manifest_sha256 != SOURCE_MANIFEST_SHA256
                if expected_profile == SUITE_PROFILE else
                approval.source_manifest_sha256 is not None)):
        raise BountyLabQueueDenied("Separate exact source-only approval required")
    dates = (approval.policy_collected_at, approval.expires_at,
             approval.retained_until)
    if (any(not isinstance(value, datetime) or value.tzinfo is None
            or value.utcoffset() is None for value in dates)
            or not approval.policy_collected_at <= current < approval.retained_until
            or not approval.retained_until <= approval.expires_at
            or approval.expires_at > program.expires_at
            or approval.retained_until > program.retained_until):
        raise BountyLabQueueDenied("Separate source-only approval expired or broadened")


def _source_identity(program, *, forbid_iac: bool = False) -> tuple[int, int]:
    try:
        files, source_bytes = verify_checkout(program)
        inventory = inventory_git_source(program.checkout,
            max_files=program.max_source_files, max_bytes=program.max_source_bytes)
    except (DemoFeedDenied, SourceInventoryDenied) as exc:
        raise BountyLabQueueDenied("Pinned checkout unavailable") from exc
    if type(inventory) is not dict:
        raise BountyLabQueueDenied("Pinned source inventory unavailable")
    if (program.commit_sha != SOURCE_COMMIT
            or inventory.get("git_head") != SOURCE_COMMIT
            or inventory.get("manifest_sha256") != SOURCE_INVENTORY_SHA256
            or type(files) is not int or not 1 <= files <= program.max_source_files
            or type(source_bytes) is not int
            or not 0 < source_bytes <= program.max_source_bytes
            or inventory.get("tracked_count") != files
            or type(inventory.get("read_bytes")) is not int
            or not 0 < inventory["read_bytes"] <= source_bytes):
        raise BountyLabQueueDenied("Pinned checkout or inventory hash changed")
    counts = inventory.get("language_counts")
    rows = inventory.get("files")
    if (type(counts) is not dict
            or type(rows) is not list
            or len(rows) != files
            or any(type(row) is not dict for row in rows)
            or any(type(counts.get(name)) is not int or counts[name] < 1
                   for name in ("typescript", "php", "javascript"))
            or not all(any(row.get("path") == name
                            and row.get("status") == "readable_unscanned"
                            for row in rows)
                       for name in ("package.json", "package-lock.json"))):
        raise BountyLabQueueDenied("Expected source languages or npm manifests are unavailable")
    if forbid_iac:
        # This board's three allowed test types omit IaC. The v2 suite may be
        # admitted only while its Checkov stage has no eligible tracked file.
        try:
            named = {row["path"]: SOURCE_INVENTORY_SHA256 for row in rows}
            if select_iac_sources(named):
                raise BountyLabQueueDenied("Board does not authorize an IaC check")
        except (KeyError, TypeError, PolicyDenied) as exc:
            raise BountyLabQueueDenied("Pinned IaC source identity unavailable") from exc
    return files, source_bytes


def _dedupe(request: PinnedSourceRequest) -> str:
    identity = {"profile": request.profile, "program_id": request.program_id,
                "policy_sha256": request.policy_sha256,
                "source_commit": request.source_commit,
                "source_inventory_sha256": request.source_inventory_sha256}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return "bounty-lab-source-v1:" + digest


def _dedupe_suite(request: PinnedSourceRequest) -> str:
    identity = {"profile": request.profile, "program_id": request.program_id,
                "policy_sha256": request.policy_sha256,
                "source_commit": request.source_commit,
                "source_inventory_sha256": request.source_inventory_sha256,
                "source_manifest_sha256": request.source_manifest_sha256}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return "bounty-lab-source-v2:" + digest


def validate_suite_checkout(manifest_bytes: bytes, *, workspace: Path
                            ) -> tuple[DemoProgram, int, int]:
    """Recheck the exact simulated board and unmodified local source; never fetch."""
    if (type(manifest_bytes) is not bytes
            or not 0 < len(manifest_bytes) <= MAX_MANIFEST_BYTES
            or hashlib.sha256(manifest_bytes).hexdigest() != MANIFEST_SHA256
            or not isinstance(workspace, Path) or not workspace.is_absolute()
            or _now() >= POLICY_DEADLINE):
        raise BountyLabQueueDenied("Current reviewed source-only board required")
    try:
        program = load_program(manifest_bytes, expected_sha256=MANIFEST_SHA256,
                               workspace=workspace, now=_now())
    except DemoFeedDenied as exc:
        raise BountyLabQueueDenied("Reviewed source listing is unavailable") from exc
    if (program.program_id != PROGRAM_ID or program.policy_sha256 != MANIFEST_SHA256
            or program.commit_sha != SOURCE_COMMIT
            or program.checkout != workspace.resolve(strict=True) / CHECKOUT
            or program.retained_until != POLICY_DEADLINE
            or program.expires_at != POLICY_DEADLINE
            or program.max_runtime_seconds != BOARD_SUITE_BINDING["max_runtime_seconds"]
            or program.max_result_bytes != BOARD_SUITE_BINDING["max_result_bytes"]):
        raise BountyLabQueueDenied("Only the exact bounded source-only listing is admitted")
    files, source_bytes = _source_identity(program, forbid_iac=True)
    try:
        digest = source_manifest_digest(program.checkout)
    except GeneralSemgrepFailed as exc:
        raise BountyLabQueueDenied("Pinned source manifest unavailable") from exc
    if digest != SOURCE_MANIFEST_SHA256:
        raise BountyLabQueueDenied("Pinned source manifest changed")
    return program, files, source_bytes


def validate_suite_request(request: PinnedSourceRequest,
                           manifest_bytes: bytes) -> None:
    """Queue-side v2 board gate; all source and policy evidence is re-read locally."""
    if (type(request) is not PinnedSourceRequest
            or not isinstance(request.source_path, Path)
            or not request.source_path.is_absolute()
            or request.source_path.is_symlink()
            or len(Path(CHECKOUT).parts) != 2
            or request.profile != SUITE_PROFILE
            or request.program_id != PROGRAM_ID
            or request.policy_reference != POLICY_REFERENCE
            or request.policy_sha256 != MANIFEST_SHA256
            or request.source_commit != SOURCE_COMMIT
            or request.source_inventory_sha256 != SOURCE_INVENTORY_SHA256
            or request.source_manifest_sha256 != SOURCE_MANIFEST_SHA256
            or type(request.max_runtime_seconds_per_check) is not int
            or request.max_runtime_seconds_per_check != BOARD_SUITE_BINDING["max_runtime_seconds"]
            or type(request.max_result_bytes) is not int
            or request.max_result_bytes != BOARD_SUITE_BINDING["max_result_bytes"]
            or type(request.external_target_requests) is not int
            or request.external_target_requests != 0
            or type(request.max_new_spend_usd) is not int
            or request.max_new_spend_usd != 0):
        raise BountyLabQueueDenied("Exact offline v2 board request required")
    dates = (request.expires_at, request.retained_until)
    if (any(not isinstance(value, datetime) or value.tzinfo is None
            or value.utcoffset() is None for value in dates)
            or not _now() < request.retained_until <= request.expires_at
            or request.expires_at > POLICY_DEADLINE):
        raise BountyLabQueueDenied("V2 board request expired or broadened")
    workspace = request.source_path.parent.parent
    program, files, source_bytes = validate_suite_checkout(
        manifest_bytes, workspace=workspace)
    if (request.source_path != program.checkout
            or type(request.source_files) is not int
            or request.source_files != files
            or type(request.source_bytes) is not int
            or request.source_bytes != source_bytes):
        raise BountyLabQueueDenied("V2 board source differs from pinned checkout")


def enqueue_reviewed_source(manifest_bytes: bytes, reviewed_bytes: bytes, *,
                            workspace: Path, actor: dict,
                            approval: OfflineSourceApproval, queue) -> str:
    """Admit one offline job only through the queue's explicit source-profile hook.

    ``manifest_bytes`` must come from a separate current-policy reader; this
    offline bridge cannot prove when they were fetched. The queue hook
    transactionally rechecks the persisted approval, hosted manifest hash,
    input binding, and fixed source profile before enqueueing.
    """
    if (type(manifest_bytes) is not bytes or type(reviewed_bytes) is not bytes
            or not 0 < len(manifest_bytes) <= MAX_MANIFEST_BYTES
            or manifest_bytes != reviewed_bytes
            or hashlib.sha256(reviewed_bytes).hexdigest() != MANIFEST_SHA256):
        raise BountyLabQueueDenied("Current board differs from exact reviewed bytes")
    current = _now()
    if (current.tzinfo != timezone.utc or current >= POLICY_DEADLINE
            or not isinstance(workspace, Path) or not workspace.is_absolute()):
        raise BountyLabQueueDenied("Current bounded source listing required")
    try:
        program = load_program(manifest_bytes, expected_sha256=MANIFEST_SHA256,
                               workspace=workspace, now=current)
    except DemoFeedDenied as exc:
        raise BountyLabQueueDenied("Reviewed source listing is unavailable") from exc
    if (program.program_id != PROGRAM_ID or program.policy_sha256 != MANIFEST_SHA256
            or program.commit_sha != SOURCE_COMMIT
            or program.checkout != workspace.resolve(strict=True) / CHECKOUT
            or program.retained_until != POLICY_DEADLINE
            or program.expires_at != POLICY_DEADLINE):
        raise BountyLabQueueDenied("Only the exact source-only listing is admitted")
    _current_approval(approval, actor, program, current)
    files, source_bytes = _source_identity(program)
    method = getattr(queue, "enqueue_pinned_source_job", None)
    if not callable(method):
        raise BountyLabQueueDenied("Durable offline source queue profile is unavailable")
    # No network address or website permission is present in this request.
    request = PinnedSourceRequest(PROFILE, PROGRAM_ID, POLICY_REFERENCE,
        MANIFEST_SHA256, program.checkout, SOURCE_COMMIT,
        SOURCE_INVENTORY_SHA256, files, source_bytes, approval.expires_at,
        approval.retained_until, program.max_runtime_seconds, 0, 0)
    # A local checkout can change after inventory; refuse to hand off drift.
    if _source_identity(program) != (files, source_bytes) or _now() >= approval.retained_until:
        raise BountyLabQueueDenied("Source or approval changed before durable enqueue")
    identifier = method(actor=actor, approval_id=approval.approval_id,
                        request=request, dedupe_key=_dedupe(request))
    if not _uuid(identifier):
        raise BountyLabQueueDenied("Durable source queue returned no job identity")
    return identifier


def enqueue_reviewed_source_suite(manifest_bytes: bytes, reviewed_bytes: bytes, *,
                                  workspace: Path, actor: dict,
                                  approval: OfflineSourceApproval, queue) -> str:
    """Admit only the pinned simulated checkout to a distinct v2 queue profile.

    The hosted bytes are supplied by a separate reader; this function never
    fetches them and cannot grant permission to test a website or domain.
    The queue must compare its stored owner approval and fixed v2 binding before
    accepting the request, then recheck the checkout at claim and completion.
    """
    if (type(manifest_bytes) is not bytes or type(reviewed_bytes) is not bytes
            or manifest_bytes != reviewed_bytes
            or hashlib.sha256(reviewed_bytes).hexdigest() != MANIFEST_SHA256):
        raise BountyLabQueueDenied("Current board differs from exact reviewed bytes")
    program, files, source_bytes = validate_suite_checkout(
        manifest_bytes, workspace=workspace)
    _current_approval(approval, actor, program, _now(),
                      expected_profile=SUITE_PROFILE)
    method = getattr(queue, "enqueue_pinned_source_job", None)
    if not callable(method):
        raise BountyLabQueueDenied("Durable offline source queue profile is unavailable")
    request = PinnedSourceRequest(
        SUITE_PROFILE, PROGRAM_ID, POLICY_REFERENCE, MANIFEST_SHA256,
        program.checkout, SOURCE_COMMIT, SOURCE_INVENTORY_SHA256, files,
        source_bytes, approval.expires_at, approval.retained_until,
        BOARD_SUITE_BINDING["max_runtime_seconds"], 0, 0,
        SOURCE_MANIFEST_SHA256, BOARD_SUITE_BINDING["max_result_bytes"])
    validate_suite_request(request, manifest_bytes)
    if _now() >= approval.retained_until:
        raise BountyLabQueueDenied("Source-only approval expired before durable enqueue")
    identifier = method(actor=actor, approval_id=approval.approval_id,
                        request=request, dedupe_key=_dedupe_suite(request))
    if not _uuid(identifier):
        raise BountyLabQueueDenied("Durable source queue returned no job identity")
    return identifier
