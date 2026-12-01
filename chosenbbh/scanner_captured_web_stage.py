"""Offline campaign adapter for one already captured, exactly reviewed web page.

This runner never fetches a page, executes its scripts, tests credentials, or
validates a vulnerability. Its native report contains only hashes and counts.
The campaign executor must independently revalidate and admit the stage first.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
from time import time as _wall_time
from typing import Callable
from urllib.parse import urlsplit

from . import owned_client_side_auth
from .owned_client_side_auth import ClientSideAuthHeld, MAX_HTML_BYTES
from .scanner_campaign_execution import (
    CampaignExecutionDenied, MAX_CANDIDATES_PER_STAGE, PlannedStage,
    StageResult, _stage_shape,
)
from .scanner_campaign_plan import (
    ReviewedScope, _scope_binding, _scope_resources, _valid_target,
)


TOOL_ID = "captured_web_page"
OPERATION = "INSPECT_CAPTURED_PAGE"
PROFILE = "captured-web-page-offline-v2"
_SOURCE_LIMIT = 200_000
_REPORT_LIMIT = 16_384


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns)


def _read_regular(path: Path, *, limit: int) -> bytes:
    """Read a bounded regular file without following its final symlink."""
    if (not isinstance(path, Path) or not path.is_absolute()
            or path.is_symlink()):
        raise CampaignExecutionDenied("Absolute non-symlink file required")
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise CampaignExecutionDenied("Bounded regular file required")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_NONBLOCK", 0))
        try:
            opened = os.fstat(descriptor)
            if (not stat.S_ISREG(opened.st_mode)
                    or _identity(opened) != _identity(before)):
                raise CampaignExecutionDenied("File changed before capture")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                content = stream.read(limit + 1)
            after_open = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        after_path = path.lstat()
        if (not 0 < len(content) <= limit
                or len(content) != before.st_size
                or _identity(after_open) != _identity(before)
                or _identity(after_path) != _identity(before)):
            raise CampaignExecutionDenied("File changed during capture")
        return content
    except OSError as exc:
        raise CampaignExecutionDenied("Bounded regular file unavailable") from exc


def captured_web_stage_attestation_sha256() -> str:
    """Bind this runner to its offline recognizer's current source bytes."""
    sources = {
        __name__: _sha(_read_regular(Path(__file__), limit=_SOURCE_LIMIT)),
        owned_client_side_auth.__name__: _sha(_read_regular(
            Path(owned_client_side_auth.__file__), limit=_SOURCE_LIMIT)),
    }
    return _sha(_canonical({"profile": PROFILE, "source_closure_sha256": sources,
                            "recognizer_profile": owned_client_side_auth.PROFILE}))


def _private_directory(path: Path) -> int:
    if (not isinstance(path, Path) or not path.is_absolute()
            or path.is_symlink()):
        raise CampaignExecutionDenied("Absolute private report root required")
    try:
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or path.resolve(strict=True) != path):
            raise CampaignExecutionDenied("Owner-only report root required")
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY |
                             getattr(os, "O_NOFOLLOW", 0))
        opened = os.fstat(descriptor)
        if _identity(opened) != _identity(info):
            os.close(descriptor)
            raise CampaignExecutionDenied("Report root changed")
        return descriptor
    except OSError as exc:
        raise CampaignExecutionDenied("Private report root unavailable") from exc


def _child_directory(parent: int, name: str) -> int:
    try:
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
        descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY |
                             getattr(os, "O_NOFOLLOW", 0), dir_fd=parent)
        info = os.fstat(descriptor)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            os.close(descriptor)
            raise CampaignExecutionDenied("Private report directory changed")
        return descriptor
    except OSError as exc:
        raise CampaignExecutionDenied("Private report directory unavailable") from exc


def _save_native_report(root: Path, stage: PlannedStage, report: dict) -> str:
    """Write once to native-reports/captured_web_page/<report_id>.json."""
    content = _canonical(report)
    if not 1 <= len(content) <= _REPORT_LIMIT:
        raise CampaignExecutionDenied("Redacted report exceeds bound")
    root_fd = _private_directory(root)
    try:
        parent_fd = _child_directory(root_fd, "native-reports")
        try:
            report_fd = _child_directory(parent_fd, TOOL_ID)
            try:
                pending = f".{stage.report_id}.{secrets.token_hex(8)}.pending"
                destination = f"{stage.report_id}.json"
                try:
                    descriptor = os.open(pending, os.O_WRONLY | os.O_CREAT |
                                         os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                                         0o600, dir_fd=report_fd)
                    try:
                        with os.fdopen(descriptor, "wb", closefd=False) as stream:
                            stream.write(content)
                            stream.flush()
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)
                    os.link(pending, destination, src_dir_fd=report_fd,
                            dst_dir_fd=report_fd, follow_symlinks=False)
                    os.fsync(report_fd)
                except OSError as exc:
                    raise CampaignExecutionDenied("Private native report unavailable") from exc
                finally:
                    try:
                        os.unlink(pending, dir_fd=report_fd)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(report_fd)
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)
    return _sha(content)


def _check_stage(stage: PlannedStage, reviewed_scope: ReviewedScope) -> tuple[str, str]:
    if (not _stage_shape(stage) or not stage.runnable
            or stage.tool_id != TOOL_ID or stage.kind != "web"
            or stage.operations != (OPERATION,)
            or stage.estimated_requests != 0
            or type(reviewed_scope) is not ReviewedScope
            or reviewed_scope.kind != "web"
            or not _valid_target(reviewed_scope)
            or not _scope_resources(reviewed_scope)
            or reviewed_scope.target != stage.target
            or TOOL_ID not in reviewed_scope.allowed_tools
            or OPERATION not in reviewed_scope.allowed_operations
            or reviewed_scope.expected_artifact_sha256 is None
            or reviewed_scope.expected_artifact_sha256 !=
               stage.expected_artifact_sha256
            or _scope_binding(reviewed_scope) != stage.scope_binding_sha256
            or stage.expires_at <= int(_wall_time())
            or stage.tool_attestation_sha256 !=
               captured_web_stage_attestation_sha256()):
        raise CampaignExecutionDenied("Exact admitted offline captured page required")
    parsed = urlsplit(stage.target)
    origin = f"https://{parsed.hostname}"
    return origin, parsed.path or "/"


def run_captured_web_page_stage(
    stage: PlannedStage, *, reviewed_scope: ReviewedScope, capture_path: Path,
    report_root: Path, checkpoint: Callable[[], None],
) -> StageResult:
    """Inspect one pinned captured HTML file and persist only redacted evidence.

    A current reviewed authorization, independent stage admission, and
    campaign-owned report root are prerequisites supplied by the caller.
    """
    if not callable(checkpoint):
        raise CampaignExecutionDenied("Campaign checkpoint required")
    origin, document_path = _check_stage(stage, reviewed_scope)
    checkpoint()
    captured = _read_regular(capture_path, limit=MAX_HTML_BYTES)
    capture_sha256 = _sha(captured)
    if capture_sha256 != stage.expected_artifact_sha256:
        raise CampaignExecutionDenied("Captured page differs from reviewed bytes")
    try:
        observed = owned_client_side_auth.detect_client_side_auth_html(
            captured, document_path=document_path, origin=origin)
    except ClientSideAuthHeld as exc:
        raise CampaignExecutionDenied("Captured page could not be reviewed") from exc
    checkpoint()
    if (observed.get("html_sha256") != capture_sha256
            or observed.get("verification") != "unverified_static_pattern"
            or observed.get("verified_bug") is not False
            or observed.get("report_eligible") is not False
            or observed.get("submission_authorized") is not False
            or observed.get("live_target_scanned") is not False
            or observed.get("status") not in {"suspected_client_side_auth",
                                            "inconclusive_redirect", "no_pattern"}
            or type(observed.get("candidate_count")) is not int
            or not 0 <= observed["candidate_count"] <= MAX_CANDIDATES_PER_STAGE
            or type(observed.get("inline_script_count")) is not int
            or not 0 <= observed["inline_script_count"] <= 16
            or type(observed.get("credential_record_count")) is not int
            or not 0 <= observed["credential_record_count"] <= 64):
        raise CampaignExecutionDenied("Offline recognizer returned invalid evidence")
    final_bytes = _read_regular(capture_path, limit=MAX_HTML_BYTES)
    if _sha(final_bytes) != capture_sha256:
        raise CampaignExecutionDenied("Captured page changed during review")
    _check_stage(stage, reviewed_scope)
    candidate_count = (1 if observed["status"] == "suspected_client_side_auth"
                       else 0)
    candidate_ids = tuple(_sha(_canonical({
        "stage_report_id": stage.report_id,
        "capture_sha256": capture_sha256,
        "candidate_index": index,
    })) for index in range(candidate_count))
    report = {
        "profile": PROFILE,
        "stage_report_id": stage.report_id,
        "scope_binding_sha256": stage.scope_binding_sha256,
        "security_focus_sha256": stage.security_focus_sha256,
        "requested_security_topics": list(stage.requested_security_topics),
        "excluded_security_topics": list(stage.excluded_security_topics),
        "unknown_security_topics": list(stage.unknown_security_topics),
        "capture_sha256": capture_sha256,
        "detector_report_sha256": _sha(_canonical(observed)),
        "status": observed["status"],
        "inline_script_count": observed["inline_script_count"],
        "pattern_count": observed["candidate_count"],
        "candidate_count": candidate_count,
        "candidate_ids": candidate_ids,
        "credential_record_count": observed["credential_record_count"],
        "requests_used": 0,
        "verification": "unverified_static_pattern",
        "verified_bug": False,
        "report_eligible": False,
        "submission_authorized": False,
    }
    checkpoint()
    if stage.expires_at <= int(_wall_time()):
        raise CampaignExecutionDenied("Reviewed stage expired during review")
    native_hash = _save_native_report(report_root, stage, report)
    return StageResult(native_hash, candidate_ids, 0, True,
                       redacted_native_report=_canonical(report))
