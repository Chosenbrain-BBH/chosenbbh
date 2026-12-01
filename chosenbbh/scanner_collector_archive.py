"""Durable collector provenance, rechecked against scanner and verifier stores.

An owner-private file preserves the exact offline collection across a restart.
It is not trusted merely because it exists: every load re-reads each planned
tool report and independently verifies every saved proof. It performs no
target request, report delivery, or payment observation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Callable

from .scanner_campaign_execution import PrivateToolReportStore
from .scanner_campaign_plan import CampaignPlan, PlannedStage
from .scanner_collector import (
    MAX_CANDIDATES, CollectionBinding, IndependentVerificationReceipt,
    collect_scanner_reports,
)


PROFILE = "scanner_collector_archive_v1"
MAX_BYTES = 1024 * 1024
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_RECORD_KEYS = frozenset({
    "profile", "collector_sha256", "owner_id", "program_id",
    "authorization_id", "policy_sha256", "expires_at", "collector",
    "verification_receipts", "record_sha256",
})
_PROOF_KEYS = frozenset(field.name for field in fields(
    IndependentVerificationReceipt))


class CollectorArchiveHeld(ValueError):
    """Current plan, tool reports, independent proofs, or private file differ."""


@dataclass(frozen=True)
class CollectorArchiveReceipt:
    collector_sha256: str
    record_sha256: str
    status: str = "stored_offline"


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise CollectorArchiveHeld("Canonical bounded collector record required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _now(value: datetime | None) -> datetime:
    result = datetime.now(timezone.utc) if value is None else value
    if (type(result) is not datetime or result.tzinfo is None
            or result.utcoffset() is None):
        raise CollectorArchiveHeld("Aware collector clock required")
    return result


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise CollectorArchiveHeld("Duplicate collector field")
        result[key] = value
    return result


def _proofs(rows: object) -> tuple[IndependentVerificationReceipt, ...]:
    if (type(rows) is not list or len(rows) > MAX_CANDIDATES):
        raise CollectorArchiveHeld("Bounded saved proof list required")
    result = []
    for row in rows:
        if type(row) is not dict or set(row) != _PROOF_KEYS:
            raise CollectorArchiveHeld("Exact saved proof shape required")
        try:
            result.append(IndependentVerificationReceipt(**row))
        except TypeError as exc:
            raise CollectorArchiveHeld("Saved proof cannot be parsed") from exc
    return tuple(result)


class ScannerCollectorArchive:
    """Write once and reload against current independent source records.

    ``verify_candidate`` must read a saved, authenticated verifier verdict.
    It must not start a new target check during archive save or reload.
    """

    def __init__(self, private_root: Path):
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or private_root.is_symlink()):
            raise CollectorArchiveHeld("Absolute private collector root required")
        try:
            if private_root.resolve(strict=True) != private_root:
                raise CollectorArchiveHeld("Unchanged collector root required")
            info = private_root.lstat()
        except OSError as exc:
            raise CollectorArchiveHeld("Private collector root unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise CollectorArchiveHeld("Owner-private collector root required")
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)

    def _directory(self) -> int:
        try:
            descriptor = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY
                | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise CollectorArchiveHeld("Private collector directory unavailable") from exc
        info = os.fstat(descriptor)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != self._root_identity):
            os.close(descriptor)
            raise CollectorArchiveHeld("Private collector directory changed")
        return descriptor

    @staticmethod
    def _sources(
        plan: CampaignPlan, binding: CollectionBinding,
        report_store: PrivateToolReportStore,
        verification_receipts: tuple[IndependentVerificationReceipt, ...],
        collector: dict, *,
        revalidate_plan: Callable[[], CampaignPlan],
        verify_candidate: Callable[[PlannedStage, dict, str],
                                   IndependentVerificationReceipt | None],
        authenticate_verification: Callable[[IndependentVerificationReceipt], bool],
        reports: tuple[dict, ...] | None, now: datetime,
    ) -> None:
        if (type(plan) is not CampaignPlan or type(binding) is not CollectionBinding
                or type(report_store) is not PrivateToolReportStore
                or type(verification_receipts) is not tuple
                or len(verification_receipts) > MAX_CANDIDATES
                or type(collector) is not dict
                or not callable(revalidate_plan)
                or not callable(verify_candidate)
                or not callable(authenticate_verification)
                or reports is not None and type(reports) is not tuple):
            raise CollectorArchiveHeld("Exact authenticated collector inputs required")
        try:
            if revalidate_plan() != plan:
                raise CollectorArchiveHeld("Reviewed campaign changed")
            saved = tuple(report_store.load(stage) for stage in plan.stages)
            if reports is not None and saved != reports:
                raise CollectorArchiveHeld("Tool reports changed before archive")
            by_report = {report["report_id"]: (stage, report)
                         for stage, report in zip(plan.stages, saved)}
            trusted = set()
            for receipt in verification_receipts:
                if type(receipt) is not IndependentVerificationReceipt:
                    raise CollectorArchiveHeld("Typed independent proof required")
                pair = by_report.get(receipt.tool_report_id)
                if pair is None:
                    raise CollectorArchiveHeld("Proof report is absent")
                stage, report = pair
                reloaded = verify_candidate(stage, report, receipt.candidate_id)
                if (reloaded != receipt
                        or authenticate_verification(receipt) is not True):
                    raise CollectorArchiveHeld("Independent proof changed")
                trusted.add(receipt.receipt_sha256)
            if revalidate_plan() != plan:
                raise CollectorArchiveHeld("Reviewed campaign changed")
            expected = collect_scanner_reports(plan, saved, verification_receipts,
                binding=binding, trusted_verification_hashes=frozenset(trusted),
                now=now)
            if expected != collector:
                raise CollectorArchiveHeld("Collector differs from current sources")
        except CollectorArchiveHeld:
            raise
        except Exception as exc:
            raise CollectorArchiveHeld("Current scanner or verifier source unavailable") from exc

    def save(
        self, plan: CampaignPlan, reports: tuple[dict, ...],
        verification_receipts: tuple[IndependentVerificationReceipt, ...],
        collector: dict, binding: CollectionBinding, *,
        report_store: PrivateToolReportStore,
        revalidate_plan: Callable[[], CampaignPlan],
        verify_candidate: Callable[[PlannedStage, dict, str],
                                   IndependentVerificationReceipt | None],
        authenticate_verification: Callable[[IndependentVerificationReceipt], bool],
        now: datetime | None = None,
    ) -> CollectorArchiveReceipt:
        current = _now(now)
        self._sources(plan, binding, report_store, verification_receipts,
            collector, revalidate_plan=revalidate_plan,
            verify_candidate=verify_candidate,
            authenticate_verification=authenticate_verification,
            reports=reports, now=current)
        record = {"profile": PROFILE,
            "collector_sha256": collector["collector_sha256"],
            "owner_id": binding.owner_id, "program_id": binding.program_id,
            "authorization_id": binding.authorization_id,
            "policy_sha256": binding.policy_sha256,
            "expires_at": int(binding.expires_at.timestamp()),
            "collector": collector,
            "verification_receipts": [asdict(item) for item in verification_receipts]}
        record["record_sha256"] = _digest(record)
        payload = _canonical(record)
        if len(payload) > MAX_BYTES:
            raise CollectorArchiveHeld("Collector archive exceeds bound")
        directory = self._directory()
        existing = False
        try:
            try:
                descriptor = os.open(record["collector_sha256"] + ".json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory)
            except FileExistsError:
                existing = True
            if not existing:
                with os.fdopen(descriptor, "wb") as output:
                    os.fchmod(output.fileno(), 0o600)
                    output.write(payload)
                    output.flush()
                    os.fsync(output.fileno())
                os.fsync(directory)
        except OSError as exc:
            raise CollectorArchiveHeld("Private collector write failed") from exc
        finally:
            os.close(directory)
        # A retry may continue only from an existing complete archive whose
        # current reports and independent saved verdicts are still identical.
        saved_collector, saved_receipts = self.load(
            collector["collector_sha256"], plan=plan, binding=binding,
            report_store=report_store, revalidate_plan=revalidate_plan,
            verify_candidate=verify_candidate,
            authenticate_verification=authenticate_verification, now=current)
        if saved_collector != collector or saved_receipts != verification_receipts:
            raise CollectorArchiveHeld("Existing collector archive differs")
        return CollectorArchiveReceipt(record["collector_sha256"],
                                       record["record_sha256"])

    def load(
        self, collector_sha256: str, *, plan: CampaignPlan,
        binding: CollectionBinding, report_store: PrivateToolReportStore,
        revalidate_plan: Callable[[], CampaignPlan],
        verify_candidate: Callable[[PlannedStage, dict, str],
                                   IndependentVerificationReceipt | None],
        authenticate_verification: Callable[[IndependentVerificationReceipt], bool],
        now: datetime | None = None,
    ) -> tuple[dict, tuple[IndependentVerificationReceipt, ...]]:
        current = _now(now)
        if (type(collector_sha256) is not str
                or _SHA.fullmatch(collector_sha256) is None):
            raise CollectorArchiveHeld("Exact collector digest required")
        directory = self._directory()
        try:
            try:
                descriptor = os.open(collector_sha256 + ".json", os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            except OSError as exc:
                raise CollectorArchiveHeld("Saved collector unavailable") from exc
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode)
                        or before.st_uid != os.geteuid() or before.st_nlink != 1
                        or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_BYTES):
                    raise CollectorArchiveHeld("Saved collector is not private")
                try:
                    raw = os.read(descriptor, MAX_BYTES + 1)
                    after = os.fstat(descriptor)
                except OSError as exc:
                    raise CollectorArchiveHeld("Saved collector read failed") from exc
                identity = lambda info: (info.st_dev, info.st_ino,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                if len(raw) != before.st_size or identity(before) != identity(after):
                    raise CollectorArchiveHeld("Saved collector changed while reading")
            finally:
                os.close(descriptor)
        finally:
            os.close(directory)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
            if (type(record) is not dict or set(record) != _RECORD_KEYS
                    or _canonical(record) != raw
                    or record["profile"] != PROFILE
                    or record["collector_sha256"] != collector_sha256
                    or record["owner_id"] != binding.owner_id
                    or record["program_id"] != binding.program_id
                    or record["authorization_id"] != binding.authorization_id
                    or record["policy_sha256"] != binding.policy_sha256
                    or record["expires_at"] != int(binding.expires_at.timestamp())
                    or record["record_sha256"] != _digest({key: value
                        for key, value in record.items() if key != "record_sha256"})):
                raise CollectorArchiveHeld("Saved collector identity differs")
            receipts = _proofs(record["verification_receipts"])
        except (UnicodeError, ValueError, TypeError, KeyError,
                RecursionError) as exc:
            if isinstance(exc, CollectorArchiveHeld):
                raise
            raise CollectorArchiveHeld("Saved collector format invalid") from exc
        self._sources(plan, binding, report_store, receipts,
            record["collector"], revalidate_plan=revalidate_plan,
            verify_candidate=verify_candidate,
            authenticate_verification=authenticate_verification,
            reports=None, now=current)
        return record["collector"], receipts
