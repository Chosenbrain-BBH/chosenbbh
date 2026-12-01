"""Durable, redacted dispositions for offline scanner candidates.

The caller must authenticate the collector and any independent verification
receipt before passing their hashes here. A digest by itself is not evidence of
independence. This store never opens scanner evidence, deletes it, contacts a
target or platform, or authorizes a submission.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_TOOL = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_COLLECTOR_KEYS = frozenset({
    "profile", "owner_id", "program_id", "authorization_id", "policy_sha256",
    "expires_at", "plan_sha256", "scanner_report_sha256s", "candidate_count",
    "verified_handoffs", "rejected_audit", "unresolved", "collector_sha256",
})
_ROW_KEYS = frozenset({
    "tool", "tool_report_id", "scanner_receipt_sha256", "candidate_id",
    "status", "verification_receipt_sha256",
})
_HANDOFF_KEYS = frozenset({
    "tool", "tool_report_id", "scanner_receipt_sha256", "candidate_id",
    "owner_id", "program_id", "authorization_id", "policy_sha256",
    "scope_binding_sha256", "verification_receipt_sha256",
    "positive_evidence_sha256", "negative_control_sha256",
    "impact_evidence_sha256", "status", "verification_complete",
    "report_eligible", "submission_authorized", "expires_at", "handoff_id",
})
MAX_CANDIDATES = 500
MAX_COLLECTOR_BYTES = 512 * 1024
MAX_RECORD_BYTES = 4096


class ScannerDispositionDenied(ValueError):
    """A collector binding or private audit-record invariant failed."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ScannerDispositionDenied("Bounded canonical JSON required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha(value: object) -> str:
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise ScannerDispositionDenied("Lowercase SHA-256 identity required")
    return value


def _identifier(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise ScannerDispositionDenied("Exact bounded identity required")
    return value


def _trusted_hashes(value: object) -> frozenset[str]:
    if (type(value) is not frozenset or len(value) > MAX_CANDIDATES
            or any(type(item) is not str or _HEX.fullmatch(item) is None
                   for item in value)):
        raise ScannerDispositionDenied("Authenticated bounded hash set required")
    return value


def _checked_identity(row: dict, report_hashes: set[str],
                      trusted_verifications: frozenset[str], *,
                      status: str) -> None:
    for field in ("tool_report_id", "scanner_receipt_sha256", "candidate_id"):
        _sha(row[field])
    if (type(row["tool"]) is not str or _TOOL.fullmatch(row["tool"]) is None
            or row["scanner_receipt_sha256"] not in report_hashes
            or row["status"] != status):
        raise ScannerDispositionDenied("Exact candidate and report binding required")
    verification_hash = row["verification_receipt_sha256"]
    if verification_hash is not None:
        if _sha(verification_hash) not in trusted_verifications:
            raise ScannerDispositionDenied("Verification provenance unavailable")
    elif status != "unresolved":
        raise ScannerDispositionDenied("Rejected candidate needs independent refutation")


def _checked_collector(
    collector: dict, trusted_collector_hashes: frozenset[str],
    trusted_verification_hashes: frozenset[str],
) -> tuple[dict, ...]:
    _trusted_hashes(trusted_collector_hashes)
    _trusted_hashes(trusted_verification_hashes)
    if (type(collector) is not dict or set(collector) != _COLLECTOR_KEYS
            or collector["profile"] != "offline_campaign_collector_v1"
            or type(collector["scanner_report_sha256s"]) is not list
            or not 1 <= len(collector["scanner_report_sha256s"]) <= 64
            or type(collector["verified_handoffs"]) is not list
            or type(collector["rejected_audit"]) is not list
            or type(collector["unresolved"]) is not list
            or type(collector["candidate_count"]) is not int
            or not 0 <= collector["candidate_count"] <= MAX_CANDIDATES
            or sum(len(collector[field]) for field in (
                "verified_handoffs", "rejected_audit", "unresolved"))
               != collector["candidate_count"]
            or type(collector["expires_at"]) is not int
            or collector["expires_at"] <= 0):
        raise ScannerDispositionDenied("Exact bounded collector result required")
    for field in ("owner_id", "program_id", "authorization_id"):
        _identifier(collector[field])
    for field in ("policy_sha256", "plan_sha256", "collector_sha256"):
        _sha(collector[field])
    report_hashes = set()
    for value in collector["scanner_report_sha256s"]:
        report_hashes.add(_sha(value))
    if len(report_hashes) != len(collector["scanner_report_sha256s"]):
        raise ScannerDispositionDenied("Duplicate scanner report receipt")
    body = _canonical({key: value for key, value in collector.items()
                       if key != "collector_sha256"})
    if (len(body) > MAX_COLLECTOR_BYTES
            or hashlib.sha256(body).hexdigest() != collector["collector_sha256"]
            or collector["collector_sha256"] not in trusted_collector_hashes):
        raise ScannerDispositionDenied("Collector integrity or trusted provenance unavailable")

    seen_candidates: set[str] = set()
    dispositions: list[dict] = []
    for field, status in (("verified_handoffs", "verified"),
                          ("rejected_audit", "rejected"),
                          ("unresolved", "unresolved")):
        for row in collector[field]:
            expected_keys = _HANDOFF_KEYS if status == "verified" else _ROW_KEYS
            if type(row) is not dict or set(row) != expected_keys:
                raise ScannerDispositionDenied("Exact redacted candidate shape required")
            _checked_identity(row, report_hashes,
                              trusted_verification_hashes, status=status)
            candidate_id = row["candidate_id"]
            if candidate_id in seen_candidates:
                raise ScannerDispositionDenied("Duplicate candidate disposition")
            seen_candidates.add(candidate_id)
            if status == "verified":
                for key in ("owner_id", "program_id", "authorization_id"):
                    if row[key] != collector[key]:
                        raise ScannerDispositionDenied("Verified owner binding changed")
                for key in ("policy_sha256", "scope_binding_sha256",
                            "positive_evidence_sha256", "negative_control_sha256",
                            "impact_evidence_sha256", "handoff_id"):
                    _sha(row[key])
                if (row["policy_sha256"] != collector["policy_sha256"]
                        or type(row["expires_at"]) is not int
                        or row["expires_at"] != collector["expires_at"]
                        or row["verification_complete"] is not True
                        or row["report_eligible"] is not False
                        or row["submission_authorized"] is not False
                        or row["handoff_id"] != _digest({
                            key: value for key, value in row.items()
                            if key != "handoff_id"})):
                    raise ScannerDispositionDenied("Verified handoff binding changed")
            else:
                dispositions.append(row)
    return tuple(dispositions)


def _receipt_base(collector: dict, row: dict, *,
                  raw_evidence_deleted: bool = False) -> dict:
    identity = {
        "owner_id": collector["owner_id"],
        "program_id": collector["program_id"],
        "authorization_id": collector["authorization_id"],
        "collector_sha256": collector["collector_sha256"],
        "tool_report_id": row["tool_report_id"],
        "scanner_receipt_sha256": row["scanner_receipt_sha256"],
        "candidate_id": row["candidate_id"],
    }
    return {
        "profile": "offline_scanner_disposition_v1",
        "disposition_id": _digest(identity),
        **identity,
        "policy_sha256": collector["policy_sha256"],
        "plan_sha256": collector["plan_sha256"],
        "expires_at": collector["expires_at"],
        "tool": row["tool"],
        "status": row["status"],
        "verification_receipt_sha256": row["verification_receipt_sha256"],
        "raw_evidence_deleted": raw_evidence_deleted,
        "submission_authorized": False,
    }


def _pairs_no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    value: dict = {}
    for key, item in pairs:
        if key in value:
            raise ScannerDispositionDenied("Duplicate saved receipt field")
        value[key] = item
    return value


class OfflineDispositionStore:
    """Write-once private audit files; an exact replay returns its first receipt."""

    def __init__(self, private_root: Path):
        if not isinstance(private_root, Path) or not private_root.is_absolute():
            raise ScannerDispositionDenied("Existing absolute private directory required")
        try:
            if (private_root.is_symlink()
                    or private_root.resolve(strict=True) != private_root):
                raise ScannerDispositionDenied("Existing absolute private directory required")
            info = private_root.lstat()
        except OSError as exc:
            raise ScannerDispositionDenied("Private disposition directory unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise ScannerDispositionDenied("Owner-only disposition directory required")
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)

    def _directory(self) -> int:
        try:
            fd = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY
                         | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise ScannerDispositionDenied("Private disposition directory unavailable") from exc
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != self._root_identity):
            os.close(fd)
            raise ScannerDispositionDenied("Private disposition directory changed")
        return fd

    @staticmethod
    def _read_existing(directory_fd: int, name: str, base: dict) -> dict:
        try:
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                         dir_fd=directory_fd)
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise ScannerDispositionDenied("Saved disposition is unavailable") from exc
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1
                    or not 1 <= info.st_size <= MAX_RECORD_BYTES):
                raise ScannerDispositionDenied("Owner-only saved disposition required")
            with os.fdopen(fd, "rb") as input_file:
                fd = -1
                raw = input_file.read(MAX_RECORD_BYTES + 1)
            if len(raw) > MAX_RECORD_BYTES:
                raise ScannerDispositionDenied("Saved disposition exceeds bound")
            record = json.loads(raw, object_pairs_hook=_pairs_no_duplicates)
            if (type(record) is not dict
                    or set(record) != set(base) | {"recorded_at", "receipt_sha256"}
                    or any(record[key] != value for key, value in base.items())
                    or type(record["recorded_at"]) is not int
                    or record["recorded_at"] <= 0
                    or record["receipt_sha256"] != _digest({
                        key: value for key, value in record.items()
                        if key != "receipt_sha256"})):
                raise ScannerDispositionDenied("Saved disposition differs from exact replay")
            return record
        except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
            if isinstance(exc, ScannerDispositionDenied):
                raise
            raise ScannerDispositionDenied("Saved disposition is invalid") from exc
        finally:
            if fd >= 0:
                os.close(fd)

    def record(
        self, collector_record: dict, *,
        trusted_collector_hashes: frozenset[str],
        trusted_verification_hashes: frozenset[str],
        raw_evidence_deleted_candidates: frozenset[str] = frozenset(),
    ) -> tuple[dict, ...]:
        """Persist rejected/unresolved rows only after complete exact preflight.

        A partially interrupted batch may contain some complete rows. Retrying
        the same authenticated collector resumes safely; a partial or changed
        row is held for inspection, never overwritten or removed.
        """
        rows = _checked_collector(collector_record, trusted_collector_hashes,
                                  trusted_verification_hashes)
        if (type(raw_evidence_deleted_candidates) is not frozenset
                or len(raw_evidence_deleted_candidates) > MAX_CANDIDATES
                or any(type(candidate) is not str
                       or _HEX.fullmatch(candidate) is None
                       for candidate in raw_evidence_deleted_candidates)):
            raise ScannerDispositionDenied(
                "Exact bounded raw-evidence deletion set required")
        rejected_candidates = {row["candidate_id"]
            for row in collector_record["rejected_audit"]}
        if not raw_evidence_deleted_candidates.issubset(rejected_candidates):
            raise ScannerDispositionDenied(
                "Only independently rejected candidates can be marked deleted")
        bases = tuple(_receipt_base(collector_record, row,
            raw_evidence_deleted=(row["candidate_id"] in
                                  raw_evidence_deleted_candidates))
            for row in rows)
        directory_fd = self._directory()
        try:
            receipts = []
            for base in bases:
                name = f"{base['disposition_id']}.json"
                try:
                    receipts.append(self._read_existing(directory_fd, name, base))
                    continue
                except FileNotFoundError:
                    pass
                record = {**base,
                          "recorded_at": int(datetime.now(timezone.utc).timestamp())}
                record["receipt_sha256"] = _digest(record)
                payload = _canonical(record)
                if len(payload) > MAX_RECORD_BYTES:
                    raise ScannerDispositionDenied("Disposition receipt exceeds bound")
                try:
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | getattr(os, "O_NOFOLLOW", 0), 0o600,
                                 dir_fd=directory_fd)
                except FileExistsError:
                    # Another writer won the same immutable identity.
                    receipts.append(self._read_existing(directory_fd, name, base))
                    continue
                except OSError as exc:
                    raise ScannerDispositionDenied("Disposition could not be created") from exc
                try:
                    with os.fdopen(fd, "wb") as output:
                        output.write(payload)
                        output.flush()
                        os.fsync(output.fileno())
                    os.fsync(directory_fd)
                except OSError as exc:
                    # Retain an interrupted file as an explicit hold.
                    raise ScannerDispositionDenied("Disposition could not be durably saved") from exc
                receipts.append(record)
            return tuple(receipts)
        finally:
            os.close(directory_fd)
