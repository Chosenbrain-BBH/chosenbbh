"""Private idempotency receipts for completed HackerOne scanner jobs.

The job finder re-authenticates the live program and scanner grant before it
consults this store. A receipt only prevents repeating the same completed
assignment; it never grants scan or submission authority.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat


PROFILE = "hackerone_scanner_job_completion_v1"
MAX_RECORD_BYTES = 4096
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_FIELDS = frozenset({"profile", "owner_id", "platform", "program_id",
    "job_id", "assignment_sha256", "origin_sha256", "policy_sha256",
    "completed_at", "expires_at", "outcome_sha256"})


class HackerOneJobRunStoreHeld(ValueError):
    """A completion receipt, current job, or private store cannot be trusted."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise HackerOneJobRunStoreHeld("Canonical bounded job receipt required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _now(value: datetime | None) -> datetime:
    current = datetime.now(timezone.utc) if value is None else value
    if (type(current) is not datetime or current.tzinfo is None
            or current.utcoffset() is None
            or current.utcoffset().total_seconds() != 0):
        raise HackerOneJobRunStoreHeld("Current UTC time required")
    return current


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise HackerOneJobRunStoreHeld("Duplicate job receipt field")
        result[key] = value
    return result


class PrivateHackerOneJobRunStore:
    """Write-once owner-private completion receipts keyed by exact assignment.

    Receipts contain only identities, hashes, and timestamps. They are read
    only after the caller has independently rebuilt a current job assignment.
    A changed policy or grant yields a different assignment and is eligible as
    new work. Failed, held, or ambiguous runs are never recorded as complete.
    """

    def __init__(self, private_root: Path, *, trust_key: bytes):
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or private_root.is_symlink()
                or type(trust_key) is not bytes or len(trust_key) != 32):
            raise HackerOneJobRunStoreHeld(
                "Existing owner-private root and separate 32-byte key required")
        try:
            info = private_root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or private_root.resolve(strict=True) != private_root):
                raise HackerOneJobRunStoreHeld("Owner-private job root required")
        except OSError as exc:
            raise HackerOneJobRunStoreHeld("Private job root unavailable") from exc
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)
        self._key = trust_key

    def _directory(self, *, exclusive: bool) -> int:
        try:
            descriptor = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY
                | getattr(os, "O_NOFOLLOW", 0))
            info = os.fstat(descriptor)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or (info.st_dev, info.st_ino) != self._root_identity):
                os.close(descriptor)
                raise HackerOneJobRunStoreHeld("Private job root changed")
            fcntl.flock(descriptor, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            return descriptor
        except OSError as exc:
            raise HackerOneJobRunStoreHeld("Private job directory unavailable") from exc

    @staticmethod
    def _job_fields(job: object) -> dict:
        # Import locally: the job-seeker module uses this store, so importing
        # its types at module load time would create a cycle.
        from .scanner_hackerone_job_seeker import (
            HackerOneScannerJob, _assignment_digest,
        )
        from .scanner_platform_handoff import PlatformJobOrigin
        from .scanner_platform_route_store import OriginSource

        if (type(job) is not HackerOneScannerJob or job.planning_only is not True
                or type(job.origin) is not OriginSource
                or type(job.origin.origin) is not PlatformJobOrigin
                or type(job.origin.trusted_origin_hashes) is not frozenset
                or job.origin.origin.platform != "hackerone"
                or job.origin.origin.origin_sha256 not in job.origin.trusted_origin_hashes
                or job.origin.origin.owner_id != job.intake.owner_id
                or job.origin.origin.program_id != job.intake.program_id
                or job.origin.origin.policy_sha256 != job.intake.policy_sha256
                or job.assignment_sha256 != _assignment_digest(
                    job.intake, job.policy_focus, job.origin)):
            raise HackerOneJobRunStoreHeld("Exact authenticated scanner job required")
        values = {
            "owner_id": job.intake.owner_id,
            "platform": job.origin.origin.platform,
            "program_id": job.intake.program_id,
            "job_id": job.job_id,
            "assignment_sha256": job.assignment_sha256,
            "origin_sha256": job.origin.origin.origin_sha256,
            "policy_sha256": job.intake.policy_sha256,
            "expires_at": job.intake.expires_at,
        }
        if (any(type(values[name]) is not str or _ID.fullmatch(values[name]) is None
                for name in ("owner_id", "program_id", "job_id"))
                or values["platform"] != "hackerone"
                or any(type(values[name]) is not str or _SHA.fullmatch(values[name]) is None
                       for name in ("assignment_sha256", "origin_sha256", "policy_sha256"))
                or type(values["expires_at"]) is not int or values["expires_at"] <= 0):
            raise HackerOneJobRunStoreHeld("Exact bounded scanner-job identity required")
        return values

    @staticmethod
    def _run_identity(fields: dict) -> str:
        return _digest({key: fields[key] for key in (
            "owner_id", "platform", "program_id", "job_id",
            "assignment_sha256", "origin_sha256", "policy_sha256", "expires_at")})

    def _mac(self, body: dict) -> str:
        return hmac.new(self._key,
            b"chosenbbh.hackerone-job-completion.v1\n" + _canonical(body),
            hashlib.sha256).hexdigest()

    def _read(self, directory: int, filename: str) -> dict | None:
        try:
            descriptor = os.open(filename, os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise HackerOneJobRunStoreHeld("Saved job receipt unavailable") from exc
        try:
            before = os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_uid != os.geteuid() or before.st_mode & 0o077
                    or not 1 <= before.st_size <= MAX_RECORD_BYTES):
                raise HackerOneJobRunStoreHeld("Saved job receipt is not private")
            raw = os.read(descriptor, MAX_RECORD_BYTES + 1)
            after = os.fstat(descriptor)
            if (len(raw) != before.st_size
                    or (before.st_dev, before.st_ino, before.st_size,
                        before.st_mtime_ns, before.st_ctime_ns)
                    != (after.st_dev, after.st_ino, after.st_size,
                        after.st_mtime_ns, after.st_ctime_ns)):
                raise HackerOneJobRunStoreHeld("Saved job receipt changed during read")
        except OSError as exc:
            raise HackerOneJobRunStoreHeld("Saved job receipt read failed") from exc
        finally:
            os.close(descriptor)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise HackerOneJobRunStoreHeld("Saved job receipt is invalid") from exc
        if (type(record) is not dict or set(record) != _FIELDS | {"mac_sha256"}
                or raw != _canonical(record)):
            raise HackerOneJobRunStoreHeld("Saved job receipt shape changed")
        mac = record.pop("mac_sha256")
        if (type(mac) is not str or not hmac.compare_digest(mac, self._mac(record))
                or record.get("profile") != PROFILE):
            raise HackerOneJobRunStoreHeld("Saved job receipt authentication failed")
        return record

    def is_completed(self, job: object, *, now: datetime | None = None) -> bool:
        """Check whether this exact, freshly rebuilt assignment already finished."""
        current = _now(now)
        fields = self._job_fields(job)
        if int(current.timestamp()) >= fields["expires_at"]:
            raise HackerOneJobRunStoreHeld("Current scanner job expired")
        identity = self._run_identity(fields)
        directory = self._directory(exclusive=False)
        try:
            record = self._read(directory, identity + ".json")
        finally:
            os.close(directory)
        if record is None:
            return False
        expected = {"profile": PROFILE, **fields, "completed_at": record.get("completed_at"),
            "outcome_sha256": record.get("outcome_sha256")}
        if (record != expected or type(record["completed_at"]) is not int
                or not 0 < record["completed_at"] < fields["expires_at"]
                or record["completed_at"] > int(current.timestamp())
                or type(record["outcome_sha256"]) is not str
                or _SHA.fullmatch(record["outcome_sha256"]) is None):
            raise HackerOneJobRunStoreHeld("Completion receipt does not match current job")
        return True

    def _claim_descriptor(self, job: object, current: datetime) -> tuple[str, int]:
        fields = self._job_fields(job)
        if int(current.timestamp()) >= fields["expires_at"]:
            raise HackerOneJobRunStoreHeld("Current scanner job expired")
        identity = self._run_identity(fields)
        directory = self._directory(exclusive=False)
        try:
            try:
                descriptor = os.open(identity + ".lock",
                    os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                    0o600, dir_fd=directory)
            except OSError as exc:
                raise HackerOneJobRunStoreHeld(
                    "Private scanner job claim unavailable") from exc
        finally:
            os.close(directory)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077
                or info.st_size != 0):
            os.close(descriptor)
            raise HackerOneJobRunStoreHeld("Private scanner job claim changed")
        return identity, descriptor

    def is_claimed(self, job: object, *, now: datetime | None = None) -> bool:
        """Check whether another live worker owns this exact assignment claim."""
        current = _now(now)
        _identity, descriptor = self._claim_descriptor(job, current)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            except OSError as exc:
                raise HackerOneJobRunStoreHeld(
                    "Scanner job claim could not be checked") from exc
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            return False
        finally:
            os.close(descriptor)

    @contextmanager
    def claim(self, job: object, *, now: datetime | None = None):
        """Hold an OS-released, assignment-specific lock for one full scan run."""
        current = _now(now)
        _identity, descriptor = self._claim_descriptor(job, current)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise HackerOneJobRunStoreHeld(
                    "Exact scanner job is already running") from exc
            except OSError as exc:
                raise HackerOneJobRunStoreHeld(
                    "Scanner job claim could not be acquired") from exc
            yield
        finally:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)

    @staticmethod
    def _completed_outcome(job: object, result: object,
                           current: datetime) -> str:
        from .scanner_hackerone_job_seeker import (
            HackerOneScannerJob, HackerOneScannerWorkflowResult,
        )
        from .scanner_campaign_execution import (
            CampaignExecutionDenied, _stage_shape, _validate_saved_receipt,
        )
        from .scanner_campaign_plan import CampaignPlan
        from .scanner_collector import (
            CollectionBinding, _checked_plan, _digest as collector_digest,
        )
        from .scanner_workflow import ScannerWorkflowOutcome

        if (type(job) is not HackerOneScannerJob
                or type(result) is not HackerOneScannerWorkflowResult
                or result.job_id != job.job_id or result.origin != job.origin
                or type(result.plan) is not CampaignPlan
                or result.plan.planning_only is not True
                or result.plan.owner_id != job.intake.owner_id
                or result.plan.policy_sha256 != job.intake.policy_sha256
                or result.plan.authorization_id !=
                   job.intake.authorization.authorization_id
                or result.plan.expires_at != job.intake.expires_at
                or type(result.plan.stages) is not tuple or not result.plan.stages
                or any(not _stage_shape(stage) or stage.order != index
                    or stage.owner_id != result.plan.owner_id
                    or stage.authorization_id != result.plan.authorization_id
                    or stage.policy_sha256 != result.plan.policy_sha256
                    or stage.expires_at != result.plan.expires_at
                    for index, stage in enumerate(result.plan.stages, 1))
                or result.platform_submission_performed is not False
                or result.bounty_payment_observed is not False
                or type(result.outcome) is not ScannerWorkflowOutcome
                or result.outcome.status not in {"queued", "collected_no_verified"}
                or type(result.outcome.tool_reports) is not tuple
                or len(result.outcome.tool_reports) != len(result.plan.stages)
                or any(type(stage_report) is not dict
                    or stage_report.get("status") !=
                       ("complete" if stage.runnable else stage.status)
                    for stage, stage_report in zip(
                        result.plan.stages, result.outcome.tool_reports))
                or type(result.outcome.collector_result) is not dict
                or type(result.outcome.queued_submissions) is not tuple
                or type(result.report_review_drafts) is not tuple
                or any(type(item) is not dict for item in result.report_review_drafts)
                or type(result.report_review_holds) is not tuple
                or any(type(item) is not str for item in result.report_review_holds)
                or len(result.platform_routes) != len(result.outcome.queued_submissions)):
            raise HackerOneJobRunStoreHeld("Only a fully completed scanner workflow may be recorded")
        try:
            for stage, stage_report in zip(
                    result.plan.stages, result.outcome.tool_reports):
                _validate_saved_receipt(stage, stage_report)
        except (CampaignExecutionDenied, KeyError, TypeError, ValueError) as exc:
            raise HackerOneJobRunStoreHeld(
                "Campaign stage receipts are not complete and authenticated") from exc
        try:
            plan_sha256 = _checked_plan(result.plan, CollectionBinding(
                job.intake.owner_id, job.intake.program_id,
                job.intake.authorization.authorization_id,
                job.intake.policy_sha256,
                job.intake.authorization.expires_at), current)
        except Exception as exc:
            raise HackerOneJobRunStoreHeld(
                "Completed campaign no longer matches its current owner binding") from exc
        collector = result.outcome.collector_result
        collector_keys = {
            "profile", "owner_id", "program_id", "authorization_id",
            "policy_sha256", "expires_at", "plan_sha256",
            "scanner_report_sha256s", "candidate_count", "verified_handoffs",
            "rejected_audit", "unresolved", "collector_sha256",
        }
        if (set(collector) != collector_keys
                or collector.get("profile") != "offline_campaign_collector_v1"
                or collector.get("owner_id") != job.intake.owner_id
                or collector.get("program_id") != job.intake.program_id
                or collector.get("authorization_id") !=
                   job.intake.authorization.authorization_id
                or collector.get("policy_sha256") != job.intake.policy_sha256
                or collector.get("expires_at") != job.intake.expires_at
                or collector.get("plan_sha256") != plan_sha256
                or collector.get("scanner_report_sha256s") != [
                    report["receipt_sha256"] for report in result.outcome.tool_reports]
                or type(collector.get("verified_handoffs")) is not list
                or type(collector.get("rejected_audit")) is not list
                or type(collector.get("unresolved")) is not list
                or type(collector.get("candidate_count")) is not int
                or collector.get("candidate_count") !=
                    len(collector["verified_handoffs"])
                    + len(collector["rejected_audit"])
                    + len(collector["unresolved"])
                or collector["candidate_count"] != sum(
                    report["suspected_count"]
                    for report in result.outcome.tool_reports)
                or collector.get("collector_sha256") != collector_digest({
                    key: value for key, value in collector.items()
                    if key != "collector_sha256"})):
            raise HackerOneJobRunStoreHeld("Collector receipt does not bind to scanner job")
        queued = result.outcome.queued_submissions
        routes = result.platform_routes
        if result.outcome.status == "queued":
            if (not queued
                    or {item.get("handoff_id") for item in queued
                        if type(item) is dict}
                       != {item.get("handoff_id")
                           for item in collector["verified_handoffs"]
                           if type(item) is dict}
                    or any(type(item) is not dict
                        or item.get("status") != "pending_offline"
                        or item.get("delivery_attempted") is not False
                        or item.get("owner_id") != job.intake.owner_id
                        or item.get("program_id") != job.intake.program_id
                        for item in queued)
                    or any(type(route) is not dict
                    or route.get("status") != "pending_offline"
                    or route.get("delivery_attempted") is not False
                    or route.get("payment_observed") is not False
                    or route.get("job_id") != job.job_id
                    or route.get("collector_sha256") !=
                       collector["collector_sha256"]
                    or route.get("platform") != job.origin.origin.platform
                    or route.get("platform_program_id") !=
                       job.origin.origin.platform_program_id
                    for route in routes)
                    or {(route.get("queue_id"), route.get("handoff_id"))
                        for route in routes}
                       != {(item.get("queue_id"), item.get("handoff_id"))
                           for item in queued}):
                raise HackerOneJobRunStoreHeld("Same-platform offline routes are incomplete")
        elif queued or routes or collector["verified_handoffs"]:
            raise HackerOneJobRunStoreHeld("Unverified candidates cannot complete a routed job")
        source_commitment = None
        source_queue_count = 0
        if result.source_campaign_result is not None:
            source_commitment = PrivateHackerOneJobRunStore._completed_source_outcome(
                job, result.source_campaign_result, current)
            source_queue_count = len(
                result.source_campaign_result.outcome.queued_submissions)
        expected_review_count = len(queued) + source_queue_count
        if expected_review_count:
            draft_queue_ids = [draft.get("queue_id")
                               for draft in result.report_review_drafts]
            if (result.report_review_status != "ready_for_owner_review"
                    or len(result.report_review_drafts) != expected_review_count
                    or set(draft_queue_ids) != {
                        item["queue_id"] for item in queued}
                       | ({item["queue_id"] for item in
                           result.source_campaign_result.outcome.queued_submissions}
                          if source_queue_count else set())
                    or any(draft.get("status") != "pending_owner_review"
                           or type(draft.get("draft_sha256")) is not str
                           or _SHA.fullmatch(draft["draft_sha256"]) is None
                           or draft.get("human_review_confirmed") is not False
                           or draft.get("submission_authorized") is not False
                           or draft.get("delivery_attempted") is not False
                           for draft in result.report_review_drafts)):
                raise HackerOneJobRunStoreHeld(
                    "Every verified report must reach the owner review handoff")
        elif result.report_review_drafts or result.report_review_status not in {
                "not_configured", "no_verified_reports"}:
            raise HackerOneJobRunStoreHeld(
                "No-report review outcome differs from the scanner queue")
        return _digest({
            "status": result.outcome.status,
            "report_receipts": [item.get("receipt_sha256")
                                for item in result.outcome.tool_reports],
            "collector_sha256": result.outcome.collector_result.get("collector_sha256"),
            "queue_ids": [item.get("queue_id") for item in queued],
            "route_receipts": [item.get("receipt_sha256") for item in routes],
            "source_campaign_sha256": source_commitment,
            "report_review_draft_sha256s": [
                item.get("draft_sha256") for item in result.report_review_drafts],
            "report_review_status": result.report_review_status,
        })

    @staticmethod
    def _completed_source_outcome(job: object, source: object,
                                  current: datetime) -> str:
        """Validate and commit a source lane attached to the same H1 job."""
        from .scanner_campaign_execution import (
            CampaignExecutionDenied, _stage_shape, _validate_saved_receipt,
        )
        from .scanner_campaign_plan import CampaignPlan
        from .scanner_collector import (
            CollectionBinding, _checked_plan, _digest as collector_digest,
        )
        from .scanner_exact_source_campaign import ExactSourceVerifiedCampaignResult
        from .scanner_hackerone_job_seeker import HackerOneScannerJob
        from .scanner_workflow import ScannerWorkflowOutcome

        if (type(job) is not HackerOneScannerJob
                or type(source) is not ExactSourceVerifiedCampaignResult
                or type(source.plan) is not CampaignPlan
                or source.plan.planning_only is not True
                or source.plan.owner_id != job.intake.owner_id
                or source.plan.policy_sha256 != job.intake.policy_sha256
                or type(source.plan.expires_at) is not int
                or source.plan.expires_at > job.intake.expires_at
                or type(source.plan.stages) is not tuple
                or not source.plan.stages
                or any(not _stage_shape(stage) or stage.order != index
                    or stage.owner_id != job.intake.owner_id
                    or stage.authorization_id != source.plan.authorization_id
                    or stage.policy_sha256 != job.intake.policy_sha256
                    or stage.expires_at != source.plan.expires_at
                    for index, stage in enumerate(source.plan.stages, 1))
                or type(source.scanner_reports) is not tuple
                or len(source.scanner_reports) != len(source.plan.stages)
                or type(source.outcome) is not ScannerWorkflowOutcome
                or source.outcome.status not in {"queued", "collected_no_verified"}
                or source.outcome.tool_reports != source.scanner_reports
                or type(source.outcome.collector_result) is not dict
                or type(source.outcome.queued_submissions) is not tuple
                or type(source.platform_routes) is not tuple
                or len(source.platform_routes) != len(source.outcome.queued_submissions)
                or type(source.report_review_drafts) is not tuple
                or any(type(item) is not dict for item in source.report_review_drafts)
                or type(source.report_review_holds) is not tuple
                or any(type(item) is not str for item in source.report_review_holds)
                or source.report_review_status not in {
                    "not_configured", "no_verified_reports",
                    "ready_for_owner_review", "held"}):
            raise HackerOneJobRunStoreHeld(
                "Exact completed source campaign required")
        try:
            for stage, report in zip(source.plan.stages, source.scanner_reports):
                _validate_saved_receipt(stage, report)
                if report["status"] != ("complete" if stage.runnable else "skipped"):
                    raise CampaignExecutionDenied(
                        "Source report differs from its planned stage")
            source_plan_sha256 = _checked_plan(source.plan, CollectionBinding(
                job.intake.owner_id, job.intake.program_id,
                source.plan.authorization_id, job.intake.policy_sha256,
                datetime.fromtimestamp(source.plan.expires_at, timezone.utc)),
                current)
        except Exception as exc:
            raise HackerOneJobRunStoreHeld(
                "Source reports do not match their current job binding") from exc

        collector = source.outcome.collector_result
        collector_keys = {
            "profile", "owner_id", "program_id", "authorization_id",
            "policy_sha256", "expires_at", "plan_sha256",
            "scanner_report_sha256s", "candidate_count", "verified_handoffs",
            "rejected_audit", "unresolved", "collector_sha256",
        }
        if (set(collector) != collector_keys
                or collector.get("profile") != "offline_campaign_collector_v1"
                or collector.get("owner_id") != job.intake.owner_id
                or collector.get("program_id") != job.intake.program_id
                or collector.get("authorization_id") != source.plan.authorization_id
                or collector.get("policy_sha256") != job.intake.policy_sha256
                or collector.get("expires_at") != source.plan.expires_at
                or collector.get("plan_sha256") != source_plan_sha256
                or collector.get("scanner_report_sha256s") != [
                    report["receipt_sha256"] for report in source.scanner_reports]
                or type(collector.get("verified_handoffs")) is not list
                or type(collector.get("rejected_audit")) is not list
                or type(collector.get("unresolved")) is not list
                or type(collector.get("candidate_count")) is not int
                or collector.get("candidate_count") != sum(
                    report["suspected_count"] for report in source.scanner_reports)
                or collector.get("candidate_count") != (
                    len(collector["verified_handoffs"])
                    + len(collector["rejected_audit"])
                    + len(collector["unresolved"]))
                or collector.get("collector_sha256") != collector_digest({
                    key: value for key, value in collector.items()
                    if key != "collector_sha256"})):
            raise HackerOneJobRunStoreHeld(
                "Source collector receipt does not bind to the HackerOne job")

        queued = source.outcome.queued_submissions
        routes = source.platform_routes
        h1_origin = job.origin.origin
        source_scope_bindings = {stage.scope_binding_sha256
                                 for stage in source.plan.stages
                                 if stage.runnable}
        if source.outcome.status == "queued":
            if (not queued
                    or {item.get("handoff_id") for item in queued
                        if type(item) is dict}
                       != {item.get("handoff_id")
                           for item in collector["verified_handoffs"]
                           if type(item) is dict}
                    or any(type(item) is not dict
                        or item.get("status") != "pending_offline"
                        or item.get("delivery_attempted") is not False
                        or item.get("owner_id") != job.intake.owner_id
                        or item.get("program_id") != job.intake.program_id
                        for item in queued)
                    or any(type(route) is not dict
                        or route.get("status") != "pending_offline"
                        or route.get("delivery_attempted") is not False
                        or route.get("payment_observed") is not False
                        or route.get("job_id") != job.job_id
                        or route.get("platform") != "hackerone"
                        or route.get("owner_id") != job.intake.owner_id
                        or route.get("program_id") != job.intake.program_id
                        or route.get("authorization_id") !=
                           source.plan.authorization_id
                        or route.get("collector_sha256") !=
                           collector["collector_sha256"]
                        or route.get("policy_sha256") !=
                           job.intake.policy_sha256
                        or route.get("platform_program_id") !=
                           h1_origin.platform_program_id
                        or route.get("platform_scope_id") !=
                           job.intake.selected_scope_id
                        or route.get("scope_binding_sha256") !=
                           next(iter(source_scope_bindings), None)
                        or type(route.get("job_origin_receipt_sha256")) is not str
                        or _SHA.fullmatch(
                           route["job_origin_receipt_sha256"]) is None
                        or type(route.get("receipt_sha256")) is not str
                        or _SHA.fullmatch(route["receipt_sha256"]) is None
                        for route in routes)
                    or {(route.get("queue_id"), route.get("handoff_id"))
                        for route in routes}
                       != {(item.get("queue_id"), item.get("handoff_id"))
                           for item in queued}):
                raise HackerOneJobRunStoreHeld(
                    "Source reports are not safely queued to their originating job")
            draft_queue_ids = [draft.get("queue_id")
                               for draft in source.report_review_drafts]
            if (source.report_review_status != "ready_for_owner_review"
                    or len(source.report_review_drafts) != len(queued)
                    or set(draft_queue_ids) != {item.get("queue_id")
                                                for item in queued}
                    or any(draft.get("status") != "pending_owner_review"
                           or type(draft.get("draft_sha256")) is not str
                           or _SHA.fullmatch(draft["draft_sha256"]) is None
                           or draft.get("human_review_confirmed") is not False
                           or draft.get("submission_authorized") is not False
                           or draft.get("delivery_attempted") is not False
                           for draft in source.report_review_drafts)):
                raise HackerOneJobRunStoreHeld(
                    "Verified source reports did not reach owner review")
        elif queued or routes or collector["verified_handoffs"]:
            raise HackerOneJobRunStoreHeld(
                "Unverified source candidates cannot complete a routed job")
        elif (source.report_review_drafts or source.report_review_status not in {
                "not_configured", "no_verified_reports"}):
            raise HackerOneJobRunStoreHeld(
                "Source report-review outcome differs from verified queue")

        return _digest({
            "plan_sha256": source_plan_sha256,
            "report_receipts": [report["receipt_sha256"]
                                for report in source.scanner_reports],
            "collector_sha256": collector["collector_sha256"],
            "queue_ids": [item.get("queue_id") for item in queued],
            "route_receipts": [item.get("receipt_sha256") for item in routes],
            "report_review_draft_sha256s": [
                item.get("draft_sha256") for item in source.report_review_drafts],
            "report_review_status": source.report_review_status,
        })

    def record_completed(self, job: object, result: object, *,
                         now: datetime | None = None) -> dict:
        """Persist an idempotent receipt only after all scanner stages finish."""
        current = _now(now)
        fields = self._job_fields(job)
        completed_at = int(current.timestamp())
        if not 0 < completed_at < fields["expires_at"]:
            raise HackerOneJobRunStoreHeld("Current job lease expired before completion")
        outcome_sha256 = self._completed_outcome(job, result, current)
        body = {"profile": PROFILE, **fields,
                "completed_at": completed_at,
                "outcome_sha256": outcome_sha256}
        record = {**body, "mac_sha256": self._mac(body)}
        payload = _canonical(record)
        if len(payload) > MAX_RECORD_BYTES:
            raise HackerOneJobRunStoreHeld("Completion receipt exceeds bound")
        identity = self._run_identity(fields)
        directory = self._directory(exclusive=True)
        try:
            existing = self._read(directory, identity + ".json")
            if existing is not None:
                if ({key: value for key, value in existing.items()
                        if key != "completed_at"}
                        == {key: value for key, value in body.items()
                            if key != "completed_at"}):
                    return dict(existing)
                raise HackerOneJobRunStoreHeld("Exact job already has a different completion receipt")
            try:
                descriptor = os.open(identity + ".json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory)
            except FileExistsError as exc:
                raise HackerOneJobRunStoreHeld("Job completion raced another worker") from exc
            try:
                view = memoryview(payload)
                while view:
                    count = os.write(descriptor, view)
                    if count <= 0:
                        raise HackerOneJobRunStoreHeld("Completion receipt write incomplete")
                    view = view[count:]
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.fsync(directory)
            return body
        except OSError as exc:
            raise HackerOneJobRunStoreHeld("Completion receipt could not be saved") from exc
        finally:
            os.close(directory)
