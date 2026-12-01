"""Sequential, bounded execution of an independently rechecked campaign plan.

This is an offline integration boundary, not a network authorization source.
The caller supplies trusted revalidation and per-stage admission functions, and
each runner must enforce its own tool-specific sandbox, scope, lease and budget.
No live runner is registered here. Reports contain only hashes and counts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
from time import time as _wall_time
from typing import Callable, Mapping

from .scanner_campaign_plan import CampaignPlan, PlannedStage
from .scanner_security_taxonomy import CATEGORIES, classify_policy_topic


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_TOOL_ID = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_ARTIFACT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_OPERATION = re.compile(r"[A-Z][A-Z0-9_]{0,31}\Z")
_PHASES = ("web", "domain", "reverse", "source")
_CAPTURED_WEB_TOOL = "captured_web_page"
_CAPTURED_WEB_OPERATIONS = ("INSPECT_CAPTURED_PAGE",)
_PLANNED_REASONS = frozenset({
    "within_reviewed_scope", "scope_not_granted", "tool_not_authorized_for_scope",
    "operation_not_authorized_for_scope", "authorization_inactive",
    "review_or_policy_expired", "tool_capability_unverified",
    "required_artifact_unavailable", "scoped_artifact_unavailable_or_changed",
    "request_budget_unavailable", "no_supported_security_focus",
})
_RUNTIME_REASONS = frozenset({
    "runtime_admission_unavailable", "network_admission_unavailable",
    "verified_runner_unavailable", "execution_failed_or_uncertain",
    "bounded_tool_report_saved",
})
MAX_STAGES = 64
MAX_CANDIDATES_PER_STAGE = 200
MAX_REPORT_BYTES = 65_536
MAX_NO_RUN_HISTORY_PER_STAGE = 32
MAX_SQL_OPAQUE_REGIONS = 1_000_000


class CampaignExecutionDenied(ValueError):
    """A plan, runtime permission, result, or report store did not bind."""


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class StageResult:
    """Redacted result returned by one already-authorized scanner runner.

    ``redacted_native_report`` carries the complete safe-to-share tool output
    when the verifier needs it. Sensitive raw evidence uses the separately
    encrypted evidence handoff instead.
    """

    native_report_sha256: str
    candidate_ids: tuple[str, ...]
    requests_used: int
    execution_complete: bool
    validation_performed: bool = False
    report_eligible: bool = False
    submission_authorized: bool = False
    coverage_kind: str | None = None
    parse_status: str | None = None
    dialect_status: str | None = None
    opaque_regions: int | None = None
    redacted_native_report: bytes | None = field(default=None, repr=False)


def _stage_shape(stage: PlannedStage) -> bool:
    if (type(stage) is not PlannedStage or type(stage.order) is not int
            or not 1 <= stage.order <= MAX_STAGES
            or type(stage.tool_id) is not str
            or _TOOL_ID.fullmatch(stage.tool_id) is None
            or type(stage.kind) is not str or stage.kind not in _PHASES
            or type(stage.target) not in {str, type(None)}
            or stage.target is not None and
               _ARTIFACT_ID.fullmatch(stage.target) is None and
               stage.kind in {"reverse", "source"}
            or type(stage.authorization_id) is not str
            or _ARTIFACT_ID.fullmatch(stage.authorization_id) is None
            or type(stage.owner_id) is not str
            or _ARTIFACT_ID.fullmatch(stage.owner_id) is None
            or type(stage.expires_at) is not int
            or stage.expires_at <= 0
            or type(stage.campaign_max_total_requests) is not int
            or not 0 <= stage.campaign_max_total_requests <= 100
            or type(stage.report_id) is not str
            or _HEX.fullmatch(stage.report_id) is None
            or stage.report_path !=
               f"planned-reports/{stage.tool_id}/{stage.report_id}.json"
            or type(stage.policy_sha256) is not str
            or _HEX.fullmatch(stage.policy_sha256) is None
            or type(stage.tool_attestation_sha256) is not str
            or _HEX.fullmatch(stage.tool_attestation_sha256) is None
            or stage.security_focus_sha256 is not None and
               (type(stage.security_focus_sha256) is not str or
                _HEX.fullmatch(stage.security_focus_sha256) is None)
            or any(type(topics) is not tuple or len(topics) > 128
                   or any(type(topic) is not str or
                          not 1 <= len(topic) <= 512 or
                          topic != topic.strip() or
                          any(ord(char) < 32 for char in topic)
                          for topic in topics)
                   or len({topic.casefold() for topic in topics}) != len(topics)
                   for topics in (stage.requested_security_topics,
                                  stage.excluded_security_topics,
                                  stage.unknown_security_topics))
            or stage.security_focus_sha256 is None and any((
                   stage.requested_security_topics,
                   stage.excluded_security_topics,
                   stage.unknown_security_topics))
            or type(stage.security_categories) is not tuple
            or tuple(sorted(set(stage.security_categories))) !=
               stage.security_categories
            or any(type(category) is not str or category not in CATEGORIES
                   for category in stage.security_categories)
            or type(stage.matched_security_topics) is not tuple
            or any(topic not in stage.requested_security_topics
                   for topic in stage.matched_security_topics)
            or len({topic.casefold() for topic in stage.matched_security_topics}) !=
               len(stage.matched_security_topics)
            or stage.matched_security_topics != tuple(
                   topic for topic in stage.requested_security_topics
                   if classify_policy_topic(topic) &
                      frozenset(stage.security_categories))
            or (not stage.security_categories and stage.matched_security_topics)
            or stage.scope_binding_sha256 is not None and
               (type(stage.scope_binding_sha256) is not str or
                _HEX.fullmatch(stage.scope_binding_sha256) is None)
            or stage.expected_artifact_sha256 is not None and
               (type(stage.expected_artifact_sha256) is not str or
                _HEX.fullmatch(stage.expected_artifact_sha256) is None)
            or type(stage.status) is not str
            or stage.status not in {"eligible", "skipped", "held"}
            or type(stage.reason) is not str
            or stage.reason not in _PLANNED_REASONS
            or (stage.status == "eligible") !=
               (stage.reason == "within_reviewed_scope")
            or stage.status == "eligible" and
               (stage.target is None or stage.scope_binding_sha256 is None)
            or type(stage.operations) is not tuple
            or not 1 <= len(stage.operations) <= 8
            or any(type(operation) is not str or
                   _OPERATION.fullmatch(operation) is None
                   for operation in stage.operations)
            or len(set(stage.operations)) != len(stage.operations)
            or type(stage.estimated_requests) is not int
            or stage.estimated_requests < 0
            or stage.status == "eligible"
               and (stage.kind in {"web", "domain"}) !=
                   (stage.estimated_requests > 0)
               and not _offline_captured_web_stage(stage)
            or stage.status == "eligible"
               and stage.tool_id == _CAPTURED_WEB_TOOL
               and not _offline_captured_web_stage(stage)):
        return False
    blocked_categories = frozenset().union(*(
        classify_policy_topic(topic)
        for topic in (*stage.excluded_security_topics,
                      *stage.unknown_security_topics)))
    has_uncovered_request = (bool(stage.requested_security_topics)
                             and not stage.matched_security_topics)
    conflicts_with_exclusion = bool(
        blocked_categories.intersection(stage.security_categories))
    if (stage.status == "eligible"
            and (has_uncovered_request or conflicts_with_exclusion)):
        return False
    if (stage.reason == "no_supported_security_focus"
            and not (has_uncovered_request or conflicts_with_exclusion)):
        return False
    identity = {"authorization_id": stage.authorization_id,
        "owner_id": stage.owner_id, "expires_at": stage.expires_at,
        "max_total_requests": stage.campaign_max_total_requests,
        "policy_sha256": stage.policy_sha256,
        "tool_id": stage.tool_id, "kind": stage.kind,
        "tool_attestation_sha256": stage.tool_attestation_sha256,
        "security_focus_sha256": stage.security_focus_sha256,
        "security_categories": stage.security_categories,
        "matched_security_topics": stage.matched_security_topics,
        "scope_binding_sha256": stage.scope_binding_sha256,
        "operations": stage.operations,
        "estimated_requests": stage.estimated_requests}
    return stage.report_id == _digest(identity)


def _offline_captured_web_stage(stage: PlannedStage) -> bool:
    return (stage.kind == "web" and stage.tool_id == _CAPTURED_WEB_TOOL
            and stage.operations == _CAPTURED_WEB_OPERATIONS
            and stage.estimated_requests == 0
            and type(stage.expected_artifact_sha256) is str
            and _HEX.fullmatch(stage.expected_artifact_sha256) is not None)


def _network_stage(stage: PlannedStage) -> bool:
    return stage.kind in {"web", "domain"} and not _offline_captured_web_stage(stage)


def _private_directory(path: Path) -> int:
    try:
        path.mkdir(mode=0o700, exist_ok=True)
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY |
            getattr(os, "O_NOFOLLOW", 0))
        info = os.fstat(descriptor)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            os.close(descriptor)
            raise CampaignExecutionDenied("Private report path changed")
        return descriptor
    except OSError as exc:
        raise CampaignExecutionDenied("Private report path unavailable") from exc


class PrivateToolReportStore:
    """Store each stage in its own owner-only file; reject changed replays."""

    def __init__(self, root: Path):
        if not isinstance(root, Path) or not root.is_absolute() or root.is_symlink():
            raise CampaignExecutionDenied("Absolute private report directory required")
        try:
            info = root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or root.resolve(strict=True) != root):
                raise CampaignExecutionDenied("Owner-only report directory required")
        except OSError as exc:
            raise CampaignExecutionDenied("Private report directory unavailable") from exc
        self.root = root

    def _tool_directory(self, stage: PlannedStage) -> int:
        if not _stage_shape(stage):
            raise CampaignExecutionDenied("Exact planned report slot required")
        root_fd = _private_directory(self.root)
        try:
            parent_fd = self._child_directory(root_fd, "planned-reports")
            try:
                return self._child_directory(parent_fd, stage.tool_id)
            finally:
                os.close(parent_fd)
        finally:
            os.close(root_fd)

    @staticmethod
    def _child_directory(parent_fd: int, name: str) -> int:
        try:
            try:
                os.mkdir(name, mode=0o700, dir_fd=parent_fd)
            except FileExistsError:
                pass
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY |
                getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                os.close(fd)
                raise CampaignExecutionDenied("Private report path changed")
            return fd
        except OSError as exc:
            raise CampaignExecutionDenied("Private report path unavailable") from exc

    @contextmanager
    def stage_lock(self, stage: PlannedStage):
        """Serialize one report slot across processes; a crash releases the lock."""
        directory_fd = self._tool_directory(stage)
        descriptor = None
        try:
            descriptor = os.open(f"{stage.report_id}.lock",
                os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                0o600, dir_fd=directory_fd)
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise CampaignExecutionDenied("Stage lock is not owner-private")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CampaignExecutionDenied("Tool stage is already active") from exc
            yield
        except OSError as exc:
            raise CampaignExecutionDenied("Private stage lock unavailable") from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            os.close(directory_fd)

    def inspect(self, stage: PlannedStage) -> dict | None:
        """Read the current report and reservation together under stage_lock.

        A pending reservation without a final report may have run before a
        process died, so it must never be retried automatically.
        """
        directory_fd = self._tool_directory(stage)
        try:
            try:
                pending_fd = os.open(f"{stage.report_id}.pending",
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=directory_fd)
            except FileNotFoundError:
                pending = False
            else:
                try:
                    info = os.fstat(pending_fd)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or info.st_uid != os.geteuid()
                            or info.st_mode & 0o077 or info.st_size != 65
                            or os.read(pending_fd, 66) !=
                               (stage.report_id + "\n").encode("ascii")):
                        raise CampaignExecutionDenied("Tool reservation changed")
                    pending = True
                finally:
                    os.close(pending_fd)
            try:
                os.stat(f"{stage.report_id}.json", dir_fd=directory_fd,
                        follow_symlinks=False)
            except FileNotFoundError:
                report_present = False
            else:
                report_present = True
        except OSError as exc:
            raise CampaignExecutionDenied("Private tool stage unavailable") from exc
        finally:
            os.close(directory_fd)
        if not report_present:
            if pending:
                raise CampaignExecutionDenied("Tool stage already attempted or uncertain")
            return None
        receipt = self.load(stage)
        if pending != (receipt["status"] in {"complete", "failed"}):
            raise CampaignExecutionDenied("Tool report and reservation disagree")
        return receipt

    def archive_no_run(self, stage: PlannedStage, receipt: dict) -> None:
        """Keep a previously held/skipped receipt before changing its slot.

        Called only while stage_lock is held. Archive creation is durable
        before canonical removal. An interrupted archive may leave a duplicate
        history entry, but cannot authorize a runner replay.
        """
        if (receipt.get("status") not in {"held", "skipped"}
                or self.inspect(stage) != receipt):
            raise CampaignExecutionDenied("Only an exact unrun report can be archived")
        directory_fd = self._tool_directory(stage)
        try:
            prefix = f"{stage.report_id}.no-run-"
            if (sum(name.startswith(prefix) for name in os.listdir(directory_fd))
                    >= MAX_NO_RUN_HISTORY_PER_STAGE):
                raise CampaignExecutionDenied("Unrun report history bound reached")
            payload = json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False).encode("utf-8")
            name = (f"{stage.report_id}.no-run-{receipt['receipt_sha256']}-"
                    f"{secrets.token_hex(8)}.json")
            descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
            with os.fdopen(descriptor, "wb") as output:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory_fd)
            if self.load(stage) != receipt:
                raise CampaignExecutionDenied("Unrun report changed during archive")
            os.unlink(f"{stage.report_id}.json", dir_fd=directory_fd)
            os.fsync(directory_fd)
        except OSError as exc:
            raise CampaignExecutionDenied("Unrun report archive failed") from exc
        finally:
            os.close(directory_fd)

    def reserve(self, stage: PlannedStage) -> None:
        """Durably mark an attempt before calling a runner; never auto-replay it."""
        directory_fd = self._tool_directory(stage)
        try:
            try:
                os.stat(f"{stage.report_id}.json", dir_fd=directory_fd,
                        follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise CampaignExecutionDenied("Tool stage already has a report")
            try:
                descriptor = os.open(f"{stage.report_id}.pending",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
            except FileExistsError as exc:
                raise CampaignExecutionDenied("Tool stage already attempted or uncertain") from exc
            with os.fdopen(descriptor, "wb") as output:
                output.write((stage.report_id + "\n").encode("ascii"))
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory_fd)
        except OSError as exc:
            raise CampaignExecutionDenied("Tool reservation failed") from exc
        finally:
            os.close(directory_fd)

    def save(self, stage: PlannedStage, receipt: dict) -> str:
        _validate_saved_receipt(stage, receipt)
        directory_fd = self._tool_directory(stage)
        try:
            payload = json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=True, allow_nan=False).encode("utf-8")
            if len(payload) > MAX_REPORT_BYTES:
                raise CampaignExecutionDenied("Tool report exceeds storage bound")
            if receipt["status"] in {"complete", "failed"}:
                try:
                    pending = os.open(f"{stage.report_id}.pending",
                        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                        dir_fd=directory_fd)
                except FileNotFoundError as exc:
                    raise CampaignExecutionDenied("Tool reservation missing") from exc
                try:
                    info = os.fstat(pending)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or info.st_uid != os.geteuid()
                            or info.st_mode & 0o077 or info.st_size != 65
                            or os.read(pending, 66) !=
                               (stage.report_id + "\n").encode("ascii")):
                        raise CampaignExecutionDenied("Tool reservation changed")
                finally:
                    os.close(pending)
            else:
                try:
                    os.stat(f"{stage.report_id}.pending", dir_fd=directory_fd,
                            follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise CampaignExecutionDenied(
                        "Unrun tool report cannot replace a reserved attempt")
            try:
                descriptor = os.open(f"{stage.report_id}.json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
            except FileExistsError:
                existing = os.open(f"{stage.report_id}.json",
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=directory_fd)
                try:
                    info = os.fstat(existing)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or info.st_uid != os.geteuid()
                            or info.st_mode & 0o077 or info.st_size != len(payload)
                            or info.st_size > MAX_REPORT_BYTES
                            or os.read(existing, MAX_REPORT_BYTES + 1) != payload):
                        raise CampaignExecutionDenied("Existing tool report differs")
                    return _digest(receipt)
                finally:
                    os.close(existing)
            with os.fdopen(descriptor, "wb") as output:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory_fd)
            return _digest(receipt)
        except OSError as exc:
            raise CampaignExecutionDenied("Private tool report write failed") from exc
        finally:
            os.close(directory_fd)

    def load(self, stage: PlannedStage) -> dict:
        """Recheck an owner-private persisted report before collector use."""
        directory_fd = self._tool_directory(stage)
        try:
            try:
                descriptor = os.open(f"{stage.report_id}.json",
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=directory_fd)
            except OSError as exc:
                raise CampaignExecutionDenied("Tool report unavailable") from exc
            try:
                info = os.fstat(descriptor)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_uid != os.geteuid()
                        or info.st_mode & 0o077
                        or not 1 <= info.st_size <= MAX_REPORT_BYTES):
                    raise CampaignExecutionDenied("Tool report is not owner-private")
                payload = os.read(descriptor, MAX_REPORT_BYTES + 1)
                if len(payload) != info.st_size:
                    raise CampaignExecutionDenied("Tool report size changed")
            finally:
                os.close(descriptor)
        finally:
            os.close(directory_fd)

        def unique_pairs(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise CampaignExecutionDenied("Duplicate tool report field")
                value[key] = item
            return value

        try:
            receipt = json.loads(payload.decode("utf-8"),
                object_pairs_hook=unique_pairs,
                parse_constant=lambda _: (_ for _ in ()).throw(
                    CampaignExecutionDenied("Invalid tool report number")))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise CampaignExecutionDenied("Tool report JSON is invalid") from exc
        _validate_saved_receipt(stage, receipt)
        return receipt

    def save_redacted_native_report(self, stage: PlannedStage,
                                    payload: bytes) -> str:
        """Persist a tool's bounded redacted native JSON report beside its receipt.

        This store is for already-redacted reports only. Raw response bodies,
        secrets, credentials, and other sensitive native evidence belong in
        ``NativeEvidenceStore``; this method intentionally does not encrypt or
        accept non-JSON blobs.
        """
        if (not _stage_shape(stage) or type(payload) is not bytes
                or not 1 <= len(payload) <= MAX_REPORT_BYTES):
            raise CampaignExecutionDenied("Bounded redacted native report required")
        try:
            value = json.loads(payload.decode("utf-8"))
            canonical = json.dumps(value, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False).encode("utf-8")
        except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
            raise CampaignExecutionDenied("Native report must be canonical JSON") from exc
        if type(value) is not dict or canonical != payload:
            raise CampaignExecutionDenied("Canonical redacted native JSON required")
        digest = hashlib.sha256(payload).hexdigest()
        directory_fd = self._tool_directory(stage)
        name = f"{stage.report_id}.native.json"
        descriptor = None
        try:
            try:
                descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
            except FileExistsError:
                existing = self.load_redacted_native_report(stage, digest)
                if existing != payload:
                    raise CampaignExecutionDenied("Native report slot already differs")
                return digest
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise CampaignExecutionDenied("Native report is not owner-private")
            view = memoryview(payload)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise CampaignExecutionDenied("Native report write incomplete")
                view = view[written:]
            os.fsync(descriptor)
            os.fsync(directory_fd)
            return digest
        except OSError as exc:
            raise CampaignExecutionDenied("Native report persistence failed") from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            os.close(directory_fd)

    def load_redacted_native_report(self, stage: PlannedStage,
                                    expected_sha256: str) -> bytes:
        """Reload one owner-private redacted report and authenticate its digest."""
        if (not _stage_shape(stage) or type(expected_sha256) is not str
                or _HEX.fullmatch(expected_sha256) is None):
            raise CampaignExecutionDenied("Exact native report identity required")
        directory_fd = self._tool_directory(stage)
        try:
            try:
                descriptor = os.open(f"{stage.report_id}.native.json",
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=directory_fd)
            except OSError as exc:
                raise CampaignExecutionDenied("Native report unavailable") from exc
            try:
                info = os.fstat(descriptor)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_uid != os.geteuid() or info.st_mode & 0o077
                        or not 1 <= info.st_size <= MAX_REPORT_BYTES):
                    raise CampaignExecutionDenied("Native report is not owner-private")
                payload = os.read(descriptor, MAX_REPORT_BYTES + 1)
                if len(payload) != info.st_size:
                    raise CampaignExecutionDenied("Native report size changed")
            finally:
                os.close(descriptor)
        finally:
            os.close(directory_fd)
        if hashlib.sha256(payload).hexdigest() != expected_sha256:
            raise CampaignExecutionDenied("Native report digest differs")
        try:
            value = json.loads(payload.decode("utf-8"))
            canonical = json.dumps(value, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False).encode("utf-8")
        except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
            raise CampaignExecutionDenied("Native report JSON is invalid") from exc
        if type(value) is not dict or canonical != payload:
            raise CampaignExecutionDenied("Native report JSON is noncanonical")
        return payload


def _receipt(stage: PlannedStage, *, status: str, reason: str,
             result: StageResult | None = None) -> dict:
    if status not in {"complete", "skipped", "held", "failed"}:
        raise CampaignExecutionDenied("Unknown tool report status")
    if (status == "complete") != (result is not None):
        raise CampaignExecutionDenied("Only a completed tool can return observations")
    candidate_ids = [] if result is None else list(result.candidate_ids)
    value = {
        "report_id": stage.report_id, "stage_order": stage.order,
        "tool": stage.tool_id, "phase": stage.phase,
        "owner_id": stage.owner_id, "expires_at": stage.expires_at,
        "authorization_id": stage.authorization_id,
        "policy_sha256": stage.policy_sha256,
        "security_focus_sha256": stage.security_focus_sha256,
        "requested_security_topics": list(stage.requested_security_topics),
        "excluded_security_topics": list(stage.excluded_security_topics),
        "unknown_security_topics": list(stage.unknown_security_topics),
        "security_categories": list(stage.security_categories),
        "matched_security_topics": list(stage.matched_security_topics),
        "scope_binding_sha256": stage.scope_binding_sha256,
        "expected_artifact_sha256": stage.expected_artifact_sha256,
        "tool_attestation_sha256": stage.tool_attestation_sha256,
        "operations": list(stage.operations),
        "estimated_requests": stage.estimated_requests,
        "max_total_requests": stage.campaign_max_total_requests,
        "status": status, "reason": reason,
        "native_report_sha256": None if result is None else result.native_report_sha256,
        "candidate_ids": candidate_ids,
        "suspected_count": len(candidate_ids),
        "requests_used": (result.requests_used if result is not None else
                          None if status == "failed" else 0),
        "scanner_execution_performed": (True if result is not None else
                                        None if status == "failed" else False),
        "execution_status": ("complete" if result is not None else
                             "uncertain" if status == "failed" else "not_started"),
        "coverage_kind": None if result is None else result.coverage_kind,
        "parse_status": None if result is None else result.parse_status,
        "dialect_status": None if result is None else result.dialect_status,
        "opaque_regions": None if result is None else result.opaque_regions,
        "validation_performed": False, "report_eligible": False,
        "submission_authorized": False,
    }
    value["receipt_sha256"] = _digest(value)
    return value


def _validate_saved_receipt(stage: PlannedStage, receipt: object) -> None:
    if not _stage_shape(stage) or type(receipt) is not dict:
        raise CampaignExecutionDenied("Exact redacted report required")
    keys = set(_receipt(stage, status="held", reason="runtime_admission_unavailable"))
    if set(receipt) != keys:
        raise CampaignExecutionDenied("Unknown tool report fields denied")
    identity = {
        "report_id": stage.report_id, "stage_order": stage.order,
        "tool": stage.tool_id, "phase": stage.phase,
        "owner_id": stage.owner_id, "expires_at": stage.expires_at,
        "authorization_id": stage.authorization_id,
        "policy_sha256": stage.policy_sha256,
        "security_focus_sha256": stage.security_focus_sha256,
        "requested_security_topics": list(stage.requested_security_topics),
        "excluded_security_topics": list(stage.excluded_security_topics),
        "unknown_security_topics": list(stage.unknown_security_topics),
        "security_categories": list(stage.security_categories),
        "matched_security_topics": list(stage.matched_security_topics),
        "scope_binding_sha256": stage.scope_binding_sha256,
        "expected_artifact_sha256": stage.expected_artifact_sha256,
        "tool_attestation_sha256": stage.tool_attestation_sha256,
        "operations": list(stage.operations),
        "estimated_requests": stage.estimated_requests,
        "max_total_requests": stage.campaign_max_total_requests,
    }
    if any(receipt[name] != value for name, value in identity.items()):
        raise CampaignExecutionDenied("Tool report differs from planned identity")
    status, reason = receipt["status"], receipt["reason"]
    if (status not in {"complete", "skipped", "held", "failed"}
            or type(reason) is not str
            or reason not in _PLANNED_REASONS | _RUNTIME_REASONS
            or status == "complete" and reason != "bounded_tool_report_saved"
            or status == "failed" and reason != "execution_failed_or_uncertain"
            or status == "skipped" and reason not in _PLANNED_REASONS):
        raise CampaignExecutionDenied("Unknown tool report disposition")
    candidates = receipt["candidate_ids"]
    if (type(candidates) is not list or len(candidates) > MAX_CANDIDATES_PER_STAGE
            or any(type(item) is not str or _HEX.fullmatch(item) is None
                   for item in candidates)
            or len(set(candidates)) != len(candidates)
            or type(receipt["suspected_count"]) is not int
            or receipt["suspected_count"] != len(candidates)
            or any(receipt[name] is not False for name in
                   ("validation_performed", "report_eligible", "submission_authorized"))):
        raise CampaignExecutionDenied("Only suspected redacted tool candidates allowed")
    if status == "complete":
        if (type(receipt["native_report_sha256"]) is not str
                or _HEX.fullmatch(receipt["native_report_sha256"]) is None
                or type(receipt["requests_used"]) is not int
                or not 0 <= receipt["requests_used"] <= stage.estimated_requests
                or receipt["scanner_execution_performed"] is not True
                or receipt["execution_status"] != "complete"):
            raise CampaignExecutionDenied("Completed tool report is inconsistent")
        if stage.tool_id == "sql_lexical_review":
            if (receipt["coverage_kind"] not in {
                        "no_sql_files", "bounded_ast_and_lexical_review",
                        "bounded_partial_ast_and_lexical_review"}
                    or receipt["parse_status"] not in {
                        "not_applicable", "parsed", "partial"}
                    or receipt["dialect_status"] not in
                       {"undetermined", "caller_declared_unverified"}
                    or type(receipt["opaque_regions"]) is not int
                    or not 0 <= receipt["opaque_regions"] <= MAX_SQL_OPAQUE_REGIONS):
                raise CampaignExecutionDenied("SQL lexical coverage must be explicit")
        elif any(receipt[name] is not None for name in
                 ("coverage_kind", "parse_status", "dialect_status", "opaque_regions")):
            raise CampaignExecutionDenied("Unknown scanner coverage claim")
    elif (candidates or receipt["native_report_sha256"] is not None
            or any(receipt[name] is not None for name in
                   ("coverage_kind", "parse_status", "dialect_status", "opaque_regions"))):
        raise CampaignExecutionDenied("Unrun tool cannot report candidates")
    elif status == "failed":
        if (receipt["requests_used"] is not None
                or receipt["scanner_execution_performed"] is not None
                or receipt["execution_status"] != "uncertain"):
            raise CampaignExecutionDenied("Failed tool activity must remain uncertain")
    elif (receipt["requests_used"] != 0
            or receipt["scanner_execution_performed"] is not False
            or receipt["execution_status"] != "not_started"):
        raise CampaignExecutionDenied("Held or skipped tool cannot claim execution")
    digest = receipt["receipt_sha256"]
    if type(digest) is not str or digest != _digest({
            key: value for key, value in receipt.items() if key != "receipt_sha256"}):
        raise CampaignExecutionDenied("Tool report digest differs")


def _valid_result(stage: PlannedStage, result: object) -> bool:
    redacted_report_valid = False
    if type(result) is StageResult and result.redacted_native_report is None:
        redacted_report_valid = True
    elif type(result) is StageResult and type(result.redacted_native_report) is bytes:
        payload = result.redacted_native_report
        if 1 <= len(payload) <= MAX_REPORT_BYTES:
            try:
                value = json.loads(payload.decode("utf-8"))
                canonical = json.dumps(value, sort_keys=True,
                    separators=(",", ":"), ensure_ascii=True,
                    allow_nan=False).encode("utf-8")
                redacted_report_valid = (
                    type(value) is dict and canonical == payload
                    and hashlib.sha256(payload).hexdigest()
                       == result.native_report_sha256)
            except (UnicodeError, ValueError, TypeError, RecursionError):
                redacted_report_valid = False
    return (type(result) is StageResult
        and redacted_report_valid
        and type(result.native_report_sha256) is str
        and _HEX.fullmatch(result.native_report_sha256) is not None
        and type(result.candidate_ids) is tuple
        and len(result.candidate_ids) <= MAX_CANDIDATES_PER_STAGE
        and all(type(item) is str and _HEX.fullmatch(item)
                for item in result.candidate_ids)
        and len(set(result.candidate_ids)) == len(result.candidate_ids)
        and type(result.requests_used) is int
        and 0 <= result.requests_used <= stage.estimated_requests
        and result.execution_complete is True
        and result.validation_performed is False
        and result.report_eligible is False
        and result.submission_authorized is False
        and ((result.coverage_kind in {
                  "no_sql_files", "bounded_ast_and_lexical_review",
                  "bounded_partial_ast_and_lexical_review"}
              and result.parse_status in {"not_applicable", "parsed", "partial"}
              and result.dialect_status in
                  {"undetermined", "caller_declared_unverified"}
              and type(result.opaque_regions) is int
              and 0 <= result.opaque_regions <= MAX_SQL_OPAQUE_REGIONS)
             if stage.tool_id == "sql_lexical_review" else
             (result.coverage_kind is None and result.parse_status is None
              and result.dialect_status is None
              and result.opaque_regions is None)))


def sql_stage_attestation_sha256() -> str:
    """Bind SQL rules and the local source-capture/manifest implementation."""
    from .tool_adapters import (code_binary, general_semgrep_runtime,
                                sql_source_runtime)

    sources = {}
    from . import scanner_exact_worker_stage, scanner_jobs

    for module in (sql_source_runtime, general_semgrep_runtime, code_binary,
                   scanner_jobs, scanner_exact_worker_stage):
        path = Path(module.__file__)
        try:
            before = path.lstat()
            if (not stat.S_ISREG(before.st_mode) or path.is_symlink()
                    or not 0 < before.st_size <= 200_000):
                raise CampaignExecutionDenied("SQL dependency source unavailable")
            content = path.read_bytes()
            after = path.lstat()
            if (len(content) != before.st_size or
                    (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
                raise CampaignExecutionDenied("SQL dependency source changed")
        except OSError as exc:
            raise CampaignExecutionDenied("SQL dependency source unavailable") from exc
        sources[module.__name__] = hashlib.sha256(content).hexdigest()
    return _digest({"source_closure_sha256": sources,
                    "fixed_rule_sha256": sql_source_runtime.RULE_SHA256,
                    "adapter_profile": sql_source_runtime.PROFILE,
                    "sqlglot_version": sql_source_runtime.SQLGLOT_VERSION})


def _validate_sql_receipt(result: object, expected_source: str) -> int:
    """Independently check the bounded SQL adapter receipt before reduction."""
    from .tool_adapters.sql_source_runtime import (
        MAX_CANDIDATES, MAX_RESULT_BYTES, MAX_SQL_FILES, MAX_SQL_STATEMENTS,
        MAX_TOKENS, PROFILE, RULE_SHA256, SQLGLOT_VERSION, VERSION, _RULES,
    )

    fields = {"profile", "tool", "tool_version", "fixed_rule_sha256",
        "parser", "parser_version", "opaque_statement_count",
        "source_manifest", "source_manifest_sha256", "source_sha256",
        "scanned_paths", "files", "dialect", "dialect_status", "parse_status",
        "coverage_kind", "observations", "suspected_count",
        "scanner_execution_performed", "validation_performed",
        "report_eligible", "submission_authorized", "live_target_scanned",
        "report_sha256"}
    if type(result) is not dict or set(result) != fields:
        raise CampaignExecutionDenied("SQL adapter receipt shape differs")
    try:
        encoded = json.dumps(result, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise CampaignExecutionDenied("SQL adapter receipt is not bounded JSON") from exc
    if (len(encoded) > MAX_RESULT_BYTES
            or result["profile"] != PROFILE
            or result["tool"] != "sql_lexical_review"
            or result["tool_version"] != VERSION
            or result["fixed_rule_sha256"] != RULE_SHA256
            or result["source_manifest_sha256"] != expected_source
            or result["source_sha256"] != expected_source
            or result["scanner_execution_performed"] is not True
            or result["live_target_scanned"] is not False
            or any(result[name] is not False for name in
                   ("validation_performed", "report_eligible",
                    "submission_authorized"))
            or result["dialect"] != "undetermined"
            or result["dialect_status"] != "undetermined"
            or result["parser"] != "sqlglot"
            or result["parser_version"] != SQLGLOT_VERSION
            or result["parse_status"] not in {"not_applicable", "parsed", "partial"}
            or result["coverage_kind"] not in {
                "no_sql_files", "bounded_ast_and_lexical_review",
                "bounded_partial_ast_and_lexical_review"}
            or type(result["opaque_statement_count"]) is not int
            or not 0 <= result["opaque_statement_count"] <= MAX_SQL_STATEMENTS):
        raise CampaignExecutionDenied("SQL parser or receipt identity differs")
    manifest = result["source_manifest"]
    paths = result["scanned_paths"]
    files = result["files"]
    observations = result["observations"]
    if (type(manifest) is not dict or not 1 <= len(manifest) <= 100
            or any(type(path) is not str or type(digest) is not str
                   or _HEX.fullmatch(digest) is None
                   for path, digest in manifest.items())
            or _digest(manifest) != expected_source
            or type(paths) is not list
            or paths != sorted(path for path in manifest
                               if path.lower().endswith(".sql"))
            or not 0 <= len(paths) <= MAX_SQL_FILES
            or type(files) is not list or len(files) != len(paths)
            or type(observations) is not list
            or len(observations) > MAX_CANDIDATES
            or type(result["suspected_count"]) is not int
            or result["suspected_count"] != len(observations)):
        raise CampaignExecutionDenied("SQL source coverage differs")
    file_counts = {}
    opaque = 0
    opaque_statements = 0
    for path, file in zip(paths, files):
        if (type(file) is not dict
                or set(file) != {"path", "sha256", "dialect", "dialect_status",
                                 "parse_status", "coverage_status",
                                 "statement_count", "opaque_statement_count",
                                 "token_count", "opaque_dollar_quoted_regions",
                                 "candidate_count"}
                or file["path"] != path or file["sha256"] != manifest[path]
                or file["dialect"] != "undetermined"
                or file["dialect_status"] != "undetermined"
                or file["parse_status"] not in {"parsed", "partial"}
                or file["coverage_status"] not in {
                    "parsed_ast_plus_lexical_rules",
                    "partial_ast_plus_lexical_rules"}
                or type(file["statement_count"]) is not int
                or not 0 <= file["statement_count"] <= MAX_SQL_STATEMENTS
                or type(file["opaque_statement_count"]) is not int
                or not 0 <= file["opaque_statement_count"] <= file["statement_count"]
                or (file["parse_status"] == "partial") !=
                   (file["opaque_statement_count"] > 0)
                or (file["coverage_status"] == "partial_ast_plus_lexical_rules") !=
                   (file["opaque_statement_count"] > 0)
                or type(file["token_count"]) is not int
                or not 0 <= file["token_count"] <= MAX_TOKENS
                or type(file["opaque_dollar_quoted_regions"]) is not int
                or not 0 <= file["opaque_dollar_quoted_regions"] <= MAX_SQL_OPAQUE_REGIONS
                or type(file["candidate_count"]) is not int
                or not 0 <= file["candidate_count"] <= MAX_CANDIDATES):
            raise CampaignExecutionDenied("SQL file coverage differs")
        file_counts[path] = file["candidate_count"]
        opaque += file["opaque_dollar_quoted_regions"]
        opaque_statements += file["opaque_statement_count"]
        if opaque > MAX_SQL_OPAQUE_REGIONS:
            raise CampaignExecutionDenied("SQL opaque coverage exceeds bound")
    if (opaque_statements != result["opaque_statement_count"]
            or (not paths and (result["parse_status"] != "not_applicable"
                               or result["coverage_kind"] != "no_sql_files"))
            or (paths and opaque_statements == 0
                and (result["parse_status"] != "parsed"
                     or result["coverage_kind"] != "bounded_ast_and_lexical_review"))
            or (paths and opaque_statements > 0
                and (result["parse_status"] != "partial"
                     or result["coverage_kind"] !=
                        "bounded_partial_ast_and_lexical_review"))):
        raise CampaignExecutionDenied("SQL parse coverage summary differs")
    seen = set()
    actual_counts = {path: 0 for path in paths}
    approved_rules = {rule[0] for rule in _RULES}
    for item in observations:
        if (type(item) is not dict
                or set(item) != {"observation_id", "evidence_sha256",
                                 "rule_id", "component", "line",
                                 "source_sha256", "status", "validated"}
                or type(item["component"]) is not str
                or item["component"] not in actual_counts
                or item["source_sha256"] != manifest[item["component"]]
                or item["rule_id"] not in approved_rules
                or type(item["line"]) is not int
                or not 1 <= item["line"] <= 100_000
                or item["status"] != "suspected"
                or item["validated"] is not False):
            raise CampaignExecutionDenied("SQL observation differs from reviewed source")
        expected = _digest({"path": item["component"],
            "source_sha256": item["source_sha256"],
            "line": item["line"], "rule_id": item["rule_id"]})
        if (item["observation_id"] != expected
                or item["evidence_sha256"] != expected or expected in seen):
            raise CampaignExecutionDenied("SQL observation identity differs")
        seen.add(expected)
        actual_counts[item["component"]] += 1
    if actual_counts != file_counts:
        raise CampaignExecutionDenied("SQL candidate counts differ from files")
    expected_report = _digest({key: value for key, value in result.items()
                               if key != "report_sha256"})
    if result["report_sha256"] != expected_report:
        raise CampaignExecutionDenied("SQL report digest differs")
    return opaque


def run_pinned_sql_stage(stage: PlannedStage, *, source_roots: Mapping[str, Path],
                         cancellation_check: Callable[[], None] | None = None,
                         native_evidence_sink: Callable[
                             [PlannedStage, str, str, bytes], object] | None = None,
                         ) -> StageResult:
    """Adapt the real local SQL reviewer to one admitted offline source stage.

    The campaign's runtime admission must precede this call. The adapter itself
    rehashes the exact local source tree before and after lexical review.
    """
    from .tool_adapters.sql_source_runtime import run_sql_source_review

    if (not _stage_shape(stage) or not stage.runnable
            or stage.phase != "source" or stage.tool_id != "sql_lexical_review"
            or stage.operations != ("READ_ONLY_STATIC_CODE_ANALYSIS",)
            or type(stage.expected_artifact_sha256) is not str
            or _HEX.fullmatch(stage.expected_artifact_sha256) is None
            or stage.tool_attestation_sha256 != sql_stage_attestation_sha256()
            or not isinstance(source_roots, Mapping)
            or type(stage.target) is not str or stage.target not in source_roots):
        raise CampaignExecutionDenied("Exact admitted offline SQL stage required")
    source_root = source_roots[stage.target]
    if (not isinstance(source_root, Path) or not source_root.is_absolute()
            or source_root.is_symlink()):
        raise CampaignExecutionDenied("Exact mapped local SQL source required")
    if (native_evidence_sink is not None
            and not callable(native_evidence_sink)):
        raise CampaignExecutionDenied("Trusted native evidence sink required")
    result = run_sql_source_review(source_root,
        expected_source_sha256=stage.expected_artifact_sha256,
        cancellation_check=cancellation_check)
    opaque = _validate_sql_receipt(result, stage.expected_artifact_sha256)
    if sql_stage_attestation_sha256() != stage.tool_attestation_sha256:
        raise CampaignExecutionDenied("SQL review result differs from scoped source")
    if native_evidence_sink is not None and result["observations"]:
        native_report = json.dumps(result, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False).encode("utf-8")
        for observation in result["observations"]:
            if cancellation_check is not None:
                cancellation_check()
            native_evidence_sink(stage, result["report_sha256"],
                observation["observation_id"], native_report)
    return StageResult(result["report_sha256"],
        tuple(item["observation_id"] for item in result["observations"]), 0,
        True, coverage_kind=result["coverage_kind"],
        parse_status=result["parse_status"],
        dialect_status=result["dialect_status"], opaque_regions=opaque)


def execute_campaign(
    plan: CampaignPlan, *,
    revalidate: Callable[[], CampaignPlan],
    admit_stage: Callable[[PlannedStage], bool],
    runners: Mapping[str, Callable[[PlannedStage], StageResult]],
    store: PrivateToolReportStore,
    checkpoint: Callable[[], None],
    admit_network_stage: Callable[[PlannedStage], bool] | None = None,
    admit_reuse: Callable[[PlannedStage, dict], bool] | None = None,
    admit_network_reuse: Callable[[PlannedStage, dict], bool] | None = None,
) -> tuple[dict, ...]:
    """Run eligible stages serially, saving each redacted report separately.

    Revalidation must read authoritative current records, not merely return
    this plan. Reuse of a completed prefix requires admit_reuse to check the
    current exact inputs independently; the default denies reuse. A failed or
    uncertain stage never replays, and no candidate is promoted here.
    """
    if (type(plan) is not CampaignPlan or plan.planning_only is not True
            or not 1 <= len(plan.stages) <= MAX_STAGES
            or type(plan.owner_id) is not str
            or _ARTIFACT_ID.fullmatch(plan.owner_id) is None
            or type(plan.expires_at) is not int
            or plan.expires_at <= int(_wall_time())
            or not callable(revalidate) or not callable(admit_stage)
            or not callable(checkpoint) or not isinstance(runners, Mapping)
            or type(store) is not PrivateToolReportStore
            or admit_network_stage is not None and not callable(admit_network_stage)
            or admit_reuse is not None and not callable(admit_reuse)
            or admit_network_reuse is not None and not callable(admit_network_reuse)):
        raise CampaignExecutionDenied("Finite reviewed campaign runtime required")
    if (len({stage.report_id for stage in plan.stages}) != len(plan.stages)
            or any(not _stage_shape(stage) for stage in plan.stages)
            or any(_PHASES.index(left.kind) > _PHASES.index(right.kind)
                   for left, right in zip(plan.stages, plan.stages[1:]))):
        raise CampaignExecutionDenied("Distinct per-tool report slots required")
    reports = []
    for index, stage in enumerate(plan.stages, 1):
        with store.stage_lock(stage):
            checkpoint()
            if (stage.order != index
                    or stage.authorization_id != plan.authorization_id
                    or stage.owner_id != plan.owner_id
                    or stage.expires_at != plan.expires_at
                    or int(_wall_time()) >= plan.expires_at
                    or stage.policy_sha256 != plan.policy_sha256):
                raise CampaignExecutionDenied("Reviewed campaign changed before execution")
            existing = store.inspect(stage)
            if existing is not None and existing["status"] == "failed":
                raise CampaignExecutionDenied("Failed or uncertain tool stage cannot replay")
            if existing is not None and existing["status"] == "complete":
                if (not stage.runnable or revalidate() != plan
                        or admit_stage(stage) is not True
                        or _network_stage(stage) and (
                            admit_network_reuse(stage, existing) is not True
                            if admit_network_reuse is not None else
                            (admit_network_stage is None or
                             admit_network_stage(stage) is not True))
                        or admit_reuse is None
                        or admit_reuse(stage, existing) is not True):
                    raise CampaignExecutionDenied(
                        "Completed tool stage cannot be reused without fresh admission")
                reports.append(existing)
                continue

            def save_unrun(receipt: dict) -> None:
                if existing is not None:
                    if existing == receipt:
                        return
                    store.archive_no_run(stage, existing)
                store.save(stage, receipt)

            if not stage.runnable:
                receipt = _receipt(stage, status=stage.status, reason=stage.reason)
                save_unrun(receipt)
                reports.append(receipt)
                if stage.status == "held":
                    break
                continue
            # A skipped stage cannot invoke a tool or touch the target. Avoid
            # re-reading every external policy, grant, and platform record for
            # these no-op receipts; each runnable stage is still revalidated
            # before execution, and the workflow revalidates before collection.
            if revalidate() != plan:
                raise CampaignExecutionDenied("Reviewed campaign changed before execution")
            if admit_stage(stage) is not True:
                receipt = _receipt(stage, status="held",
                                   reason="runtime_admission_unavailable")
                save_unrun(receipt)
                reports.append(receipt)
                break
            if (_network_stage(stage)
                    and (admit_network_stage is None
                         or admit_network_stage(stage) is not True)):
                receipt = _receipt(stage, status="held",
                                   reason="network_admission_unavailable")
                save_unrun(receipt)
                reports.append(receipt)
                break
            runner = runners.get(stage.tool_id)
            if not callable(runner):
                receipt = _receipt(stage, status="held",
                                   reason="verified_runner_unavailable")
                save_unrun(receipt)
                reports.append(receipt)
                break
            if existing is not None:
                store.archive_no_run(stage, existing)
            store.reserve(stage)
            try:
                result = runner(stage)
                checkpoint()
                if (int(_wall_time()) >= plan.expires_at
                        or revalidate() != plan or admit_stage(stage) is not True
                        or _network_stage(stage)
                        and (admit_network_stage is None
                             or admit_network_stage(stage) is not True)):
                    raise CampaignExecutionDenied("Reviewed stage changed during execution")
                if not _valid_result(stage, result):
                    raise CampaignExecutionDenied("Scanner result is incomplete or promoted")
                if result.redacted_native_report is not None:
                    saved_native_digest = store.save_redacted_native_report(
                        stage, result.redacted_native_report)
                    if (saved_native_digest != result.native_report_sha256
                            or store.load_redacted_native_report(
                                stage, result.native_report_sha256)
                               != result.redacted_native_report):
                        raise CampaignExecutionDenied(
                            "Redacted native scanner report did not persist exactly")
            except Exception:
                receipt = _receipt(stage, status="failed",
                                   reason="execution_failed_or_uncertain")
                store.save(stage, receipt)
                reports.append(receipt)
                break
            receipt = _receipt(stage, status="complete",
                               reason="bounded_tool_report_saved", result=result)
            store.save(stage, receipt)
            reports.append(receipt)
    return tuple(reports)
