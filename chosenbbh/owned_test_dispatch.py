"""One-shot owner job dispatch through the private scanner and verifier path.

This adapter accepts only jobs from :mod:`owned_test_jobs`. It binds one
short-lived owner authorization to one scan, writes each tool report through
``PrivateToolReportStore``, and archives the collection without enabling a
submission queue. Callers must provide the trusted runner and verifier
adapters; this module never invents a successful finding or a tool result.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import shutil
from typing import Callable, Mapping
import uuid

from .owned_test_jobs import (
    LOCAL_FIXTURE_SHA256, LOCAL_FIXTURE_TARGET,
    SOURCE_COMMIT, SOURCE_SHA256, owned_test_job_list,
)
from .scanner_campaign_execution import PrivateToolReportStore, StageResult
from .scanner_campaign_plan import (
    AvailableArtifact, CampaignPlan, PlannedStage, ReviewedAuthorization,
    ReviewedScope, ToolCapability, plan_campaign,
)
from .scanner_collector import CollectionBinding, IndependentVerificationReceipt
from .scanner_collector_archive import ScannerCollectorArchive
from .scanner_disposition_store import OfflineDispositionStore
from .scanner_workflow import ScannerWorkflowOutcome, run_verified_scanner_workflow


MAX_GRANT_LIFETIME = timedelta(minutes=15)
MAX_RUN_RECORD_BYTES = 2 * 1024 * 1024
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_RUN_ID = re.compile(r"[0-9a-f]{32}\Z")
_AUTHORITY_SOURCES = frozenset({"explicit_owner_request", "current_task_owner_request"})


class OwnedTestDispatchDenied(ValueError):
    """The exact job, authorization, runner, or persisted result is unavailable."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise OwnedTestDispatchDenied("Canonical bounded owner job record required") from exc


def _sha(value: object) -> str:
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise OwnedTestDispatchDenied("Lowercase SHA-256 identity required")
    return value


def _private_directory(path: Path, *, create: bool = False) -> Path:
    if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
        raise OwnedTestDispatchDenied("Absolute private report directory required")
    try:
        if create:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(path, 0o700)
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or path.resolve(strict=True) != path):
            raise OwnedTestDispatchDenied("Owner-only report directory required")
    except OSError as exc:
        raise OwnedTestDispatchDenied("Private report directory unavailable") from exc
    return path


@dataclass(frozen=True)
class OwnedJobGrant:
    """A one-job, one-use authorization supplied by an owner-approved caller.

    The dispatcher records its provenance as a plain audit field; this object
    is not a digital signature. Its fixed target and request ceiling are
    checked against the repository's immutable owner-job registry.
    """

    grant_id: str
    job_id: str
    owner_id: str
    authority_source: str
    authority_reference: str
    issued_at: datetime
    expires_at: datetime

    @classmethod
    def issue(cls, job_id: str, owner_id: str, *, authority_source: str,
              authority_reference: str,
              now: datetime | None = None,
              lifetime: timedelta = MAX_GRANT_LIFETIME) -> "OwnedJobGrant":
        current = datetime.now(timezone.utc) if now is None else now
        if (type(current) is not datetime or current.tzinfo is None
                or current.utcoffset() is None
                or type(lifetime) is not timedelta
                or not timedelta(seconds=1) <= lifetime <= MAX_GRANT_LIFETIME):
            raise OwnedTestDispatchDenied("Finite owner-job grant lifetime required")
        grant = cls(secrets.token_hex(16), job_id, owner_id, authority_source,
                    authority_reference, current, current + lifetime)
        grant.require_current(current)
        return grant

    def require_current(self, now: datetime, *, job_id: str | None = None,
                        owner_id: str | None = None) -> None:
        row = _job(self.job_id)
        if (type(now) is not datetime or now.tzinfo is None
                or now.utcoffset() is None
                or type(self.grant_id) is not str or _RUN_ID.fullmatch(self.grant_id) is None
                or type(self.owner_id) is not str or not _ID.fullmatch(self.owner_id)
                or type(self.authority_source) is not str
                or self.authority_source not in _AUTHORITY_SOURCES
                or type(self.authority_reference) is not str
                or not 1 <= len(self.authority_reference) <= 256
                or any(ord(char) < 32 for char in self.authority_reference)
                or type(self.issued_at) is not datetime
                or type(self.expires_at) is not datetime
                or self.issued_at.tzinfo is None or self.expires_at.tzinfo is None
                or self.issued_at.utcoffset() is None or self.expires_at.utcoffset() is None
                or not timedelta(0) < self.expires_at - self.issued_at <= MAX_GRANT_LIFETIME
                or not self.issued_at <= now < self.expires_at
                or job_id is not None and job_id != self.job_id
                or owner_id is not None and owner_id != self.owner_id
                or row["asset_type"] not in {"website", "git_repository"}):
            raise OwnedTestDispatchDenied("Current exact owner-job grant required")


@dataclass(frozen=True)
class OwnedJobAdapter:
    """A trusted, already-tested binding for one exact owner job."""

    capability: ToolCapability
    runner: Callable[[PlannedStage], StageResult]
    verify_candidate: Callable[
        [PlannedStage, dict, str], IndependentVerificationReceipt | None]
    authenticate_verification: Callable[[IndependentVerificationReceipt], bool]
    verify_source_reports: Callable[
        [CampaignPlan, tuple[dict, ...], CollectionBinding,
         Callable[[], datetime]], None] | None = None
    verify_report_bundle: Callable[..., None] | None = None
    read_saved_verification: Callable[
        [PlannedStage, dict, str], IndependentVerificationReceipt | None] | None = None
    preflight: Callable[[], object] | None = None


def _job(job_id: str) -> dict:
    for row in owned_test_job_list()["jobs"]:
        if row["id"] == job_id:
            return row
    raise OwnedTestDispatchDenied("Unknown owner test job")


def _grant_record(grant: OwnedJobGrant) -> dict:
    return {
        "grant_id": grant.grant_id, "job_id": grant.job_id,
        "owner_id": grant.owner_id, "authority_source": grant.authority_source,
        "authority_reference": grant.authority_reference,
        "issued_at": grant.issued_at.isoformat(),
        "expires_at": grant.expires_at.isoformat(),
    }


def _plan_record(plan: CampaignPlan) -> dict:
    return asdict(plan)


def _plan_from_record(value: object) -> CampaignPlan:
    if type(value) is not dict or set(value) != {
            "authorization_id", "policy_sha256", "planning_only", "stages",
            "owner_id", "expires_at", "uncovered_security_topics"}:
        raise OwnedTestDispatchDenied("Saved exact campaign plan required")
    if type(value["stages"]) is not list or not 1 <= len(value["stages"]) <= 16:
        raise OwnedTestDispatchDenied("Saved bounded campaign stages required")
    rows = []
    tuple_fields = ("operations", "requested_security_topics",
                    "excluded_security_topics", "unknown_security_topics",
                    "security_categories", "matched_security_topics")
    for item in value["stages"]:
        if type(item) is not dict:
            raise OwnedTestDispatchDenied("Saved planned stage required")
        copied = dict(item)
        for field in tuple_fields:
            if type(copied.get(field)) is not list:
                raise OwnedTestDispatchDenied("Saved stage arrays required")
            copied[field] = tuple(copied[field])
        rows.append(PlannedStage(**copied))
    topics = value["uncovered_security_topics"]
    if type(topics) is not list:
        raise OwnedTestDispatchDenied("Saved campaign topics required")
    return CampaignPlan(value["authorization_id"], value["policy_sha256"],
        value["planning_only"], tuple(rows), value["owner_id"],
        value["expires_at"], tuple(topics))


class OwnedTestJobDispatcher:
    """Run exact owner jobs through scanner, independent verifier, and archive.

    ``grant_issuer`` must be configured by the owner-only runtime and return a
    one-use :class:`OwnedJobGrant` for the requested fixed job. The private
    ``used`` marker is written before a runner can execute, so crashes and
    uncertain network results cannot be replayed by this dispatcher.
    """

    def __init__(self, private_root: Path, *, owner_id: str,
                 adapters: Mapping[str, OwnedJobAdapter],
                 grant_issuer: Callable[[str, str], OwnedJobGrant] | None = None,
                 clock: Callable[[], datetime] | None = None):
        self.private_root = _private_directory(private_root, create=True)
        if (type(owner_id) is not str or not _ID.fullmatch(owner_id)
                or not isinstance(adapters, Mapping)
                or any(job_id not in {row["id"] for row in owned_test_job_list()["jobs"]}
                       or type(adapter) is not OwnedJobAdapter
                       for job_id, adapter in adapters.items())
                or grant_issuer is not None and not callable(grant_issuer)
                or clock is not None and not callable(clock)):
            raise OwnedTestDispatchDenied("Trusted owner job runtime required")
        self.owner_id = owner_id
        self.adapters = dict(adapters)
        self.grant_issuer = grant_issuer
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def _require_owner(self, owner_id: str) -> None:
        if (type(owner_id) is not str or not _ID.fullmatch(owner_id)
                or owner_id != self.owner_id):
            raise OwnedTestDispatchDenied("Configured owner-only scanner job required")

    @property
    def configured(self) -> bool:
        if not self.adapters or self.grant_issuer is None:
            return False
        try:
            for job_id, adapter in self.adapters.items():
                _validate_adapter(_job(job_id), adapter)
        except (OwnedTestDispatchDenied, KeyError, TypeError, ValueError):
            return False
        return True

    @property
    def registered_job_ids(self) -> tuple[str, ...]:
        """Fixed registry jobs that this exact runtime has validated."""
        if not self.configured:
            return ()
        return tuple(sorted(self.adapters))

    def dispatch_for_owner(self, job_id: str, *, owner_id: str) -> dict:
        self._require_owner(owner_id)
        if self.grant_issuer is None:
            raise OwnedTestDispatchDenied("Owner job grant issuer is not configured")
        grant = self.grant_issuer(job_id, owner_id)
        return self.dispatch(job_id, grant=grant, owner_id=owner_id)

    def dispatch(self, job_id: str, *, grant: OwnedJobGrant,
                 owner_id: str) -> dict:
        now = self.clock()
        row = _job(job_id)
        adapter = self.adapters.get(job_id)
        self._require_owner(owner_id)
        if (adapter is None or not self.configured or type(grant) is not OwnedJobGrant):
            raise OwnedTestDispatchDenied("Configured owner-only scanner job required")
        grant.require_current(now, job_id=job_id, owner_id=owner_id)
        _validate_adapter(row, adapter)
        scope, artifact = _review_scope(row)
        policy_sha = hashlib.sha256(_canonical({
            "job_id": job_id, "scope": asdict(scope),
            "authority_source": grant.authority_source,
            "authority_reference": grant.authority_reference,
        })).hexdigest()
        authorization_id = "owner-" + grant.grant_id
        authorization = ReviewedAuthorization(
            authorization_id, owner_id, policy_sha, grant.issued_at,
            grant.expires_at, True, 1 if row["asset_type"] == "website" else 0,
            (scope,))
        capability = adapter.capability
        current = self.clock()
        grant.require_current(current, job_id=job_id, owner_id=owner_id)
        plan = plan_campaign(authorization, (capability,),
            () if artifact is None else (artifact,), now=current)
        if len(plan.stages) != 1 or not plan.stages[0].runnable:
            raise OwnedTestDispatchDenied("Exact owned job did not plan as runnable")
        binding = CollectionBinding(owner_id, _program_id(job_id),
            authorization_id, policy_sha, grant.expires_at)
        if adapter.preflight is not None:
            try:
                adapter.preflight()
            except Exception as exc:
                raise OwnedTestDispatchDenied(
                    f"Pinned scanner preflight failed ({type(exc).__name__})") from exc
        current = self.clock()
        grant.require_current(current, job_id=job_id, owner_id=owner_id)
        if plan_campaign(authorization, (capability,),
                () if artifact is None else (artifact,), now=current) != plan:
            raise OwnedTestDispatchDenied("Owner scope changed during preflight")

        grant_dir = _private_directory(self.private_root / "grants", create=True)
        jobs_dir = _private_directory(self.private_root / "job-reservations", create=True)
        runs_root = _private_directory(self.private_root / "runs", create=True)
        run_id = uuid.uuid4().hex
        run_dir = _private_directory(runs_root / run_id, create=True)
        marker = grant_dir / f"{grant.grant_id}.used"
        marker_payload = _canonical({"grant": _grant_record(grant), "run_id": run_id})
        job_marker = jobs_dir / f"{job_id}.used"
        try:
            job_fd = os.open(job_marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(job_fd, "wb") as stream:
                stream.write(_canonical({"job_id": job_id, "run_id": run_id}))
                stream.flush()
                os.fsync(stream.fileno())
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(marker_payload)
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError as exc:
            raise OwnedTestDispatchDenied(
                "Owner test job or grant was already consumed") from exc
        except OSError as exc:
            raise OwnedTestDispatchDenied(
                "One-use owner grant could not be reserved") from exc
        _sync_dir(grant_dir)
        _sync_dir(jobs_dir)
        _sync_dir(runs_root)

        report_root = _private_directory(run_dir / "reports", create=True)
        archive_root = _private_directory(run_dir / "collector", create=True)
        disposition_root = _private_directory(run_dir / "dispositions", create=True)
        report_store = PrivateToolReportStore(report_root)
        archive = ScannerCollectorArchive(archive_root)

        def check_current() -> None:
            grant.require_current(self.clock(), job_id=job_id, owner_id=owner_id)
            if not marker.is_file() or marker.is_symlink():
                raise OwnedTestDispatchDenied("One-use grant reservation changed")

        def revalidate() -> CampaignPlan:
            check_current()
            refreshed = plan_campaign(authorization, (capability,),
                () if artifact is None else (artifact,), now=self.clock())
            return refreshed

        def verify_bundle(*args) -> None:
            check_current()
            if adapter.verify_report_bundle is None:
                raise OwnedTestDispatchDenied("Independent report review adapter missing")
            adapter.verify_report_bundle(*args)

        def verify_source(*args) -> None:
            check_current()
            if adapter.verify_source_reports is None:
                raise OwnedTestDispatchDenied("Source report verifier missing")
            adapter.verify_source_reports(*args)

        def verify_candidate(stage, report, candidate):
            check_current()
            return adapter.verify_candidate(stage, report, candidate)

        def authenticate(receipt):
            check_current()
            return adapter.authenticate_verification(receipt)

        def read_saved(stage, report, candidate):
            if adapter.read_saved_verification is None:
                return None
            return adapter.read_saved_verification(stage, report, candidate)

        try:
            outcome = run_verified_scanner_workflow(plan,
                revalidate=revalidate,
                admit_stage=lambda stage: check_current() is None and stage == plan.stages[0],
                admit_network_stage=lambda stage: (
                    check_current() is None and row["asset_type"] == "website"
                    and stage.estimated_requests == 1),
                runners={capability.tool_id: adapter.runner},
                report_store=report_store, checkpoint=check_current,
                binding=binding, verify_candidate=verify_candidate,
                authenticate_verification=authenticate,
                discard_rejected=lambda _: True,
                quarantine_unresolved=lambda _: True,
                submission_queue=None, prepare_submission=None,
                clock=self.clock,
                disposition_store=OfflineDispositionStore(disposition_root),
                collector_archive=archive,
                read_saved_verification=read_saved,
                prepare_source_verification=(verify_source
                    if capability.kind == "source" else None),
                prepare_verification_bundle=(verify_bundle
                    if capability.kind != "source" else None),
                collection_only=True)
            current = self.clock()
            _write_run_record(run_dir, run_id=run_id, job=row, grant=grant,
                plan=plan, binding=binding, outcome=outcome,
                report_store=report_store, created_at=current)
            return self.read(run_id, owner_id=owner_id)
        except Exception as exc:
            # The attempt marker deliberately remains. A failed or interrupted
            # request cannot be silently retried under the same task grant.
            _write_failed_run_record(run_dir, run_id=run_id, job_id=job_id,
                grant=grant, created_at=self.clock(), error=type(exc).__name__,
                cause=(type(exc.__cause__).__name__
                    if exc.__cause__ is not None else None))
            raise OwnedTestDispatchDenied(
                "Owned scanner run failed or became uncertain; it was not retried") from exc

    def read(self, run_id: str, *, owner_id: str) -> dict:
        self._require_owner(owner_id)
        if type(run_id) is not str or _RUN_ID.fullmatch(run_id) is None:
            raise OwnedTestDispatchDenied("Owner-only run identity required")
        run_dir = _private_directory(self.private_root / "runs" / run_id, create=False)
        record = _read_run_record(run_dir)
        if record.get("run_id") != run_id or record.get("owner_id") != owner_id:
            raise OwnedTestDispatchDenied("Saved owner job identity changed")
        if record.get("status") == "failed_or_uncertain":
            return record
        try:
            expires_at = datetime.fromtimestamp(record["expires_at"], timezone.utc)
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise OwnedTestDispatchDenied("Exact report expiry required") from exc
        if self.clock() >= expires_at:
            raise OwnedTestDispatchDenied("Private owner report has expired")
        try:
            plan = _plan_from_record(record["plan"])
            binding = CollectionBinding(owner_id, record["program_id"],
                plan.authorization_id, plan.policy_sha256,
                datetime.fromtimestamp(plan.expires_at, timezone.utc))
            report_store = PrivateToolReportStore(run_dir / "reports")
            archive = ScannerCollectorArchive(run_dir / "collector")
            row = _job(record["job_id"])
            adapter = self.adapters[record["job_id"]]
            stored_reports = []
            for stage in plan.stages:
                report = report_store.load(stage)
                native = report_store.load_redacted_native_report(
                    stage, report["native_report_sha256"])
                stored_reports.append({"receipt": report,
                    "native_report": json.loads(native.decode("utf-8"))})
            collector, receipts = archive.load(
                record["collector_sha256"], plan=plan, binding=binding,
                report_store=report_store,
                revalidate_plan=lambda: plan,
                verify_candidate=adapter.read_saved_verification or
                    (lambda _stage, _report, _candidate: None),
                authenticate_verification=adapter.authenticate_verification,
                now=self.clock())
        except Exception as exc:
            raise OwnedTestDispatchDenied("Persisted scanner report readback failed") from exc
        result = dict(record)
        result["reports"] = stored_reports
        result["collector"] = collector
        result["verification_receipts"] = [asdict(item) for item in receipts]
        result["external_submission_enabled"] = False
        return result

    def latest_run_summaries(self, *, owner_id: str) -> dict[str, dict]:
        """Return metadata-only summaries for the newest unexpired run per job.

        Full reports are integrity-checked through read(), but only bounded
        counts, hashes, and exact operation coverage leave this private store.
        Raw observations and native report bodies stay on the run-detail route.
        """
        self._require_owner(owner_id)
        runs_root = self.private_root / "runs"
        if not runs_root.exists():
            return {}
        _private_directory(runs_root, create=False)
        candidates = []
        try:
            for entry in os.scandir(runs_root):
                if _RUN_ID.fullmatch(entry.name) is None or not entry.is_dir(follow_symlinks=False):
                    continue
                candidates.append((entry.stat(follow_symlinks=False).st_mtime_ns,
                                   entry.name))
        except OSError as exc:
            raise OwnedTestDispatchDenied("Private run index unavailable") from exc
        summaries: dict[str, dict] = {}
        valid_ids = {row["id"] for row in owned_test_job_list()["jobs"]}
        for _, run_id in sorted(candidates, reverse=True)[:32]:
            try:
                record = self.read(run_id, owner_id=owner_id)
            except OwnedTestDispatchDenied as exc:
                if "expired" in str(exc).lower():
                    continue
                raise
            job_id = record.get("job_id")
            if job_id not in valid_ids:
                raise OwnedTestDispatchDenied("Saved run refers to an unknown owner job")
            if job_id in summaries:
                continue
            if record.get("status") == "failed_or_uncertain":
                summaries[job_id] = {
                    "run_id": run_id, "status": "failed_or_uncertain",
                    "created_at": record.get("created_at"),
                    "expires_at": record.get("expires_at"),
                    "verified_finding_count": 0, "unresolved_count": 0,
                    "rejected_count": 0, "coverage": [],
                    "collector_sha256": None,
                    "report_receipt_sha256s": [],
                    "external_submission_enabled": False,
                }
                continue
            coverage = []
            reports = record.get("reports")
            if type(reports) is not list or len(reports) > 16:
                raise OwnedTestDispatchDenied("Bounded saved report list required")
            for item in reports:
                if type(item) is not dict or type(item.get("native_report")) is not dict:
                    raise OwnedTestDispatchDenied("Saved redacted report summary required")
                native = item["native_report"]
                profile = native.get("profile")
                if profile in {"owned-amcyberworld-root-head-v1",
                               "owned-cnbank-root-head-v1"}:
                    observation = native.get("observation")
                    if (native.get("method") != "HEAD" or native.get("path") != "/"
                            or native.get("request_count") != 1
                            or type(observation) is not dict
                            or type(observation.get("status")) is not int
                            or not 100 <= observation["status"] <= 599):
                        raise OwnedTestDispatchDenied("Exact bounded HEAD report required")
                    coverage.append({"tool": "bounded homepage check",
                        "kind": "web", "method": "HEAD", "path": "/",
                        "requests": 1, "http_status": observation["status"],
                        "https_observed": bool(observation.get("certificate_sha256")),
                        "headers_retained_as_hash_only": type(
                            observation.get("headers_sha256")) is str,
                        "security_header_names_available": type(
                            observation.get("security_header_names")) is list,
                        "cookie_metadata_available": any(key in observation for key in
                            ("cookie_flags", "set_cookie_names"))})
                elif profile in {"owned-amcyberworld-root-passive-get-v1",
                                 "owned-cnbank-root-passive-get-v1"}:
                    observation = native.get("observation")
                    html = native.get("html_summary")
                    if (native.get("method") != "GET" or native.get("path") != "/"
                            or native.get("request_count") != 1
                            or native.get("verification") != "unverified_observation"
                            or native.get("report_eligible") is not False
                            or native.get("submission_authorized") is not False
                            or type(observation) is not dict
                            or observation.get("method") != "GET"
                            or observation.get("path") != "/"
                            or type(observation.get("status")) is not int
                            or not 100 <= observation["status"] <= 599
                            or type(observation.get("body_bytes")) is not int
                            or not 0 <= observation["body_bytes"] <= 262144
                            or type(observation.get("cookie_flags")) is not list
                            or len(observation["cookie_flags"]) > 20
                            or type(html) is not dict
                            or html.get("mode") not in {"analyzed_html", "skipped_non_html"}
                            or any(key in native for key in
                                ("body", "html", "raw_headers", "set_cookie_values"))):
                        raise OwnedTestDispatchDenied("Exact redacted passive GET report required")
                    coverage.append({"tool": "bounded passive homepage review",
                        "kind": "web", "method": "GET", "path": "/",
                        "requests": 1, "http_status": observation["status"],
                        "https_observed": bool(observation.get("certificate_sha256")),
                        "headers_retained_as_hash_only": type(
                            observation.get("headers_sha256")) is str,
                        "security_header_names_available": type(
                            native.get("security_headers_present")) is list,
                        "cookie_metadata_available": True,
                        "html_mode": html["mode"]})
                elif profile == "owned-amcyberworld-gitleaks-v1":
                    receipt = native.get("gitleaks_receipt")
                    if (type(receipt) is not dict or receipt.get("tool") != "gitleaks"
                            or receipt.get("tool_version") != "8.30.1"
                            or type(receipt.get("captured_files")) is not int
                            or type(receipt.get("analyzed_files")) is not int
                            or type(receipt.get("suspected_count")) is not int
                            or not 0 <= receipt["analyzed_files"] <= 100
                            or not receipt["analyzed_files"] <= receipt["captured_files"] <= 100
                            or not 0 <= receipt["suspected_count"] <= 100
                            or receipt["suspected_count"] != record["unresolved_count"]):
                        raise OwnedTestDispatchDenied("Redacted Gitleaks summary required")
                    coverage.append({"tool": "Gitleaks 8.30.1", "kind": "source",
                        "captured_files": receipt["captured_files"],
                        "analyzed_files": receipt["analyzed_files"],
                        "suspected_count": receipt["suspected_count"]})
                elif profile == "owned-local-verifier-fixture-v1":
                    expected_candidate = hashlib.sha256(
                        ("local-fixture-candidate:" + LOCAL_FIXTURE_SHA256)
                        .encode("ascii")).hexdigest()
                    if (native.get("fixture_sha256") != LOCAL_FIXTURE_SHA256
                            or native.get("candidate_ids") != [expected_candidate]
                            or native.get("verification") != "synthetic_control_only"
                            or native.get("network_accessed") is not False
                            or native.get("report_eligible") is not False
                            or native.get("submission_authorized") is not False
                            or record.get("verified_finding_count") != 0
                            or record.get("unresolved_count") != 0
                            or record.get("rejected_count") != 1):
                        raise OwnedTestDispatchDenied(
                            "Exact offline verifier control summary required")
                    coverage.append({"tool": "offline verifier control fixture",
                        "kind": "source", "fixture_sha256": LOCAL_FIXTURE_SHA256,
                        "candidate_count": 1, "synthetic_only": True,
                        "external_target_contacted": False})
                else:
                    raise OwnedTestDispatchDenied("Unrecognized saved report profile")
            summaries[job_id] = {
                "run_id": run_id, "status": record.get("status"),
                "created_at": record.get("created_at"),
                "expires_at": record.get("expires_at"),
                "verified_finding_count": record.get("verified_finding_count", 0),
                "unresolved_count": record.get("unresolved_count", 0),
                "rejected_count": record.get("rejected_count", 0),
                "coverage": coverage,
                "collector_sha256": record.get("collector_sha256"),
                "report_receipt_sha256s": [
                    _sha(item["receipt"]["receipt_sha256"]) for item in reports],
                "external_submission_enabled": False,
            }
        return summaries

    def expire_run(self, run_id: str, *, now: datetime | None = None) -> bool:
        """Delete one expired report tree while retaining its one-use marker."""
        current = self.clock() if now is None else now
        if type(run_id) is not str or _RUN_ID.fullmatch(run_id) is None:
            raise OwnedTestDispatchDenied("Exact owner run identity required")
        runs_root = _private_directory(self.private_root / "runs", create=False)
        run_dir = _private_directory(runs_root / run_id, create=False)
        record = _read_run_record(run_dir)
        if (record.get("run_id") != run_id or type(record.get("expires_at")) is not int
                or type(current) is not datetime or current.tzinfo is None
                or current.utcoffset() is None):
            raise OwnedTestDispatchDenied("Authenticated owner report expiry required")
        if record["expires_at"] > int(current.timestamp()):
            return False
        shutil.rmtree(run_dir)
        _sync_dir(runs_root)
        return True

    def dispatch_status(self) -> tuple[str, str]:
        return (("configured", "configured") if self.configured else
                ("unavailable", "unavailable"))

    def listing_for_owner(self, *, owner_id: str) -> dict:
        """Return one exact owner's bounded API-listing inputs."""
        self._require_owner(owner_id)
        worker_status, report_store_status = self.dispatch_status()
        return {
            "worker_status": worker_status,
            "report_store_status": report_store_status,
            "latest_runs": self.latest_run_summaries(owner_id=owner_id),
            "available_job_ids": self.registered_job_ids,
        }


def _validate_adapter(job: dict, adapter: OwnedJobAdapter) -> None:
    if (type(adapter) is not OwnedJobAdapter
            or type(adapter.capability) is not ToolCapability):
        raise OwnedTestDispatchDenied("Registered exact-job scanner adapter required")
    capability = adapter.capability
    kind = "web" if job["asset_type"] == "website" else "source"
    expected_tool = _tool_id(job["id"])
    if kind == "web":
        methods = job.get("scope", {}).get("methods")
        expected_operation = {"HEAD": "HEAD_ROOT", "GET": "GET_ROOT"}.get(
            methods[0] if type(methods) is list and len(methods) == 1 else None)
        if (expected_operation is None
                or job.get("scope", {}).get("max_requests_per_run") != 1):
            raise OwnedTestDispatchDenied("One exact homepage request required")
    else:
        expected_operation = (
            "RUN_LOCAL_FIXTURE"
            if job["id"] == "owned-local-verifier-fixture"
            else "SCAN_PINNED_SOURCE")
    if (capability.tool_id != expected_tool
            or capability.kind != kind or capability.verified is not True
            or capability.operations != (expected_operation,)
            or capability.estimated_requests != (1 if kind == "web" else 0)
            or not callable(adapter.runner) or not callable(adapter.verify_candidate)
            or not callable(adapter.authenticate_verification)
            or kind == "source" and not callable(adapter.verify_source_reports)
            or kind == "web" and not callable(adapter.verify_report_bundle)):
        raise OwnedTestDispatchDenied("Registered exact-job scanner adapter required")
    _sha(capability.attestation_sha256)


def _review_scope(job: dict) -> tuple[ReviewedScope, AvailableArtifact | None]:
    if job["asset_type"] == "website":
        methods = job.get("scope", {}).get("methods")
        operation = {"HEAD": "HEAD_ROOT", "GET": "GET_ROOT"}.get(
            methods[0] if type(methods) is list and len(methods) == 1 else None)
        if (operation is None or job.get("scope", {}).get("paths") != ["/"]
                or job.get("scope", {}).get("max_requests_per_run") != 1
                or job.get("scope", {}).get("follow_redirects") is not False
                or job.get("scope", {}).get("send_credentials_or_cookies") is not False):
            raise OwnedTestDispatchDenied("Exact unauthenticated homepage scope required")
        target = job["target"] + "/"
        scope = ReviewedScope("web", target, (_tool_id(job["id"]),),
            (operation,), 1)
        return scope, None
    details = job["scope"]
    if job["id"] == "owned-local-verifier-fixture":
        if (job.get("environment") != "local_offline_fixture"
                or job.get("target") != LOCAL_FIXTURE_TARGET
                or details.get("fixture_path") !=
                    "tests/fixtures/chosenbbh_local_verifier_fixture.json"
                or details.get("fixture_sha256") != LOCAL_FIXTURE_SHA256
                or details.get("network_fetch_allowed") is not False
                or details.get("execute_fixture") is not False):
            raise OwnedTestDispatchDenied("Exact offline verifier fixture required")
        root = Path(__file__).resolve().parents[1]
        fixture_path = root / details["fixture_path"]
        try:
            exact_fixture_path = fixture_path.resolve(strict=True)
        except OSError as exc:
            raise OwnedTestDispatchDenied(
                "Offline verifier fixture unavailable") from exc
        if fixture_path.is_symlink() or exact_fixture_path != fixture_path:
            raise OwnedTestDispatchDenied("Offline verifier fixture path changed")
        try:
            raw = fixture_path.read_bytes()
        except OSError as exc:
            raise OwnedTestDispatchDenied("Offline verifier fixture unavailable") from exc
        if hashlib.sha256(raw).hexdigest() != LOCAL_FIXTURE_SHA256:
            raise OwnedTestDispatchDenied("Offline verifier fixture hash changed")
        scope = ReviewedScope("source", LOCAL_FIXTURE_TARGET,
            (_tool_id(job["id"]),), ("RUN_LOCAL_FIXTURE",), 0,
            LOCAL_FIXTURE_SHA256)
        return scope, AvailableArtifact(LOCAL_FIXTURE_TARGET, "source",
                                        LOCAL_FIXTURE_SHA256)
    if (details.get("repository_origin") !=
            "https://github.com/theprology/amcyberworld.git"
            or details.get("source_commit") != SOURCE_COMMIT
            or details.get("network_fetch_allowed") is not False
            or details.get("execute_source_code") is not False
            or details.get("source_sha256") != _sha(SOURCE_SHA256)):
        raise OwnedTestDispatchDenied("Pinned offline source job required")
    from .tool_adapters.general_semgrep_runtime import source_manifest_digest
    root = Path(__file__).resolve().parents[1]
    expected_path = root / details["checkout_path"]
    if expected_path.is_symlink():
        raise OwnedTestDispatchDenied("Pinned source checkout path changed")
    path = expected_path.resolve(strict=True)
    if path != expected_path:
        raise OwnedTestDispatchDenied("Pinned source checkout path changed")
    git = ["git", "-c", "core.fsmonitor=false",
           "-c", "core.hooksPath=/dev/null",
           "-c", "core.untrackedCache=false", "-C", str(path)]
    try:
        revision = subprocess.run([*git, "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True, timeout=5).stdout.strip()
        origin = subprocess.run([*git, "remote", "get-url", "origin"],
            check=True, capture_output=True, text=True, timeout=5).stdout.strip()
        changes = subprocess.run([*git, "status", "--porcelain",
            "--untracked-files=normal"], check=True, capture_output=True,
            text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise OwnedTestDispatchDenied("Pinned source checkout could not be verified") from exc
    if (revision != SOURCE_COMMIT or origin != details["repository_origin"] or changes):
        raise OwnedTestDispatchDenied("Pinned source checkout is changed or mismatched")
    source_sha = source_manifest_digest(path)
    if source_sha != details["source_sha256"]:
        raise OwnedTestDispatchDenied("Pinned source manifest differs")
    target = "amcyberworld_source"
    scope = ReviewedScope("source", target, (_tool_id(job["id"]),),
        ("SCAN_PINNED_SOURCE",), 0, source_sha)
    return scope, AvailableArtifact(target, "source", source_sha)


def _tool_id(job_id: str) -> str:
    return {"owned-amcyberworld-web": "owned_amcyberworld_head",
            "owned-cnbank-web": "owned_cnbank_head",
            "owned-amcyberworld-passive-web": "owned_amcyberworld_passive_get",
            "owned-cnbank-passive-web": "owned_cnbank_passive_get",
            "owned-amcyberworld-source": "owned_amcyberworld_gitleaks",
            "owned-local-verifier-fixture": "owned_local_verifier_fixture"}[job_id]


def _program_id(job_id: str) -> str:
    return "owner-job-" + job_id.removeprefix("owned-")


def _sync_dir(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY
                         | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_run_record(run_dir: Path, *, run_id: str, job: dict,
                      grant: OwnedJobGrant, plan: CampaignPlan,
                      binding: CollectionBinding,
                      outcome: ScannerWorkflowOutcome,
                      report_store: PrivateToolReportStore,
                      created_at: datetime) -> None:
    if (outcome.status != "collection_only" or outcome.collector_result is None
            or outcome.collection_archive_receipt is None
            or outcome.queued_submissions or outcome.tool_reports !=
                tuple(report_store.load(stage) for stage in plan.stages)):
        raise OwnedTestDispatchDenied("Persisted collection-only outcome required")
    native_reports = []
    for stage, receipt in zip(plan.stages, outcome.tool_reports):
        raw = report_store.load_redacted_native_report(
            stage, receipt["native_report_sha256"])
        native_reports.append({"report_id": receipt["report_id"],
            "native_report_sha256": receipt["native_report_sha256"],
            "native_report": json.loads(raw.decode("utf-8"))})
    record = {
        "schema": "chosenbbh-owned-test-run-v1", "run_id": run_id,
        "job_id": job["id"], "owner_id": grant.owner_id,
        "grant": _grant_record(grant), "created_at": created_at.isoformat(),
        "expires_at": plan.expires_at,
        "status": "collection_only", "program_id": binding.program_id,
        "authorization_id": plan.authorization_id,
        "policy_sha256": plan.policy_sha256, "plan": _plan_record(plan),
        "tool_report_receipts": list(outcome.tool_reports),
        "native_reports": native_reports,
        "collector_sha256": outcome.collector_result["collector_sha256"],
        "verified_finding_count": len(outcome.collector_result["verified_handoffs"]),
        "unresolved_count": len(outcome.collector_result["unresolved"]),
        "rejected_count": len(outcome.collector_result["rejected_audit"]),
        "external_submission_enabled": False,
    }
    record["record_sha256"] = hashlib.sha256(_canonical(record)).hexdigest()
    _write_exclusive(run_dir / "run.json", record)


def _write_failed_run_record(run_dir: Path, *, run_id: str, job_id: str,
                             grant: OwnedJobGrant, created_at: datetime,
                             error: str, cause: str | None = None) -> None:
    path = run_dir / "run.json"
    if path.exists():
        return
    record = {"schema": "chosenbbh-owned-test-run-v1", "run_id": run_id,
        "job_id": job_id, "owner_id": grant.owner_id,
        "grant": _grant_record(grant), "created_at": created_at.isoformat(),
        "expires_at": int(grant.expires_at.timestamp()),
        "status": "failed_or_uncertain", "error_type": error,
        "external_submission_enabled": False}
    if (type(cause) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", cause)
            and cause != error):
        record["cause_type"] = cause
    record["record_sha256"] = hashlib.sha256(_canonical(record)).hexdigest()
    try:
        _write_exclusive(path, record)
    except FileExistsError:
        pass


def _write_exclusive(path: Path, value: dict) -> None:
    payload = _canonical(value)
    if len(payload) > MAX_RUN_RECORD_BYTES:
        raise OwnedTestDispatchDenied("Owner job report exceeds storage bound")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    _sync_dir(path.parent)


def _read_run_record(run_dir: Path) -> dict:
    path = run_dir / "run.json"
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077
                    or not 1 <= info.st_size <= MAX_RUN_RECORD_BYTES):
                raise OwnedTestDispatchDenied("Owner-private run record required")
            raw = stream.read(MAX_RUN_RECORD_BYTES + 1)
    except OSError as exc:
        raise OwnedTestDispatchDenied("Saved owner run is unavailable") from exc
    if len(raw) != info.st_size:
        raise OwnedTestDispatchDenied("Saved owner run changed during read")
    try:
        record = json.loads(raw.decode("ascii"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise OwnedTestDispatchDenied("Saved owner run is invalid") from exc
    if (type(record) is not dict
            or record.get("schema") != "chosenbbh-owned-test-run-v1"
            or type(record.get("record_sha256")) is not str
            or record["record_sha256"] != hashlib.sha256(_canonical({
                key: value for key, value in record.items()
                if key != "record_sha256"})).hexdigest()):
        raise OwnedTestDispatchDenied("Saved owner run integrity differs")
    return record
