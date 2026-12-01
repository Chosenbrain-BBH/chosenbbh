"""Bind encrypted native scanner evidence to one exact campaign candidate.

The handoff stores no scanner bytes in a report or index.  A verifier must be
separately admitted before the encrypted evidence is decrypted, and every read
is re-bound to the saved stage receipt, owner, program, policy and expiry.
"""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
import os
import re
import stat
from typing import Callable

from .scanner_campaign_execution import _stage_shape, _validate_saved_receipt
from .scanner_campaign_plan import PlannedStage
from .scanner_collector import (
    CollectionBinding, IndependentVerificationReceipt,
    verification_receipt_digest,
)
from .scanner_native_evidence_store import (
    MAX_RETENTION_SECONDS, NativeEvidenceBinding, NativeEvidenceDenied,
    NativeEvidenceLease,
    NativeEvidenceReceipt, NativeEvidenceStore,
)


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_INDEX = re.compile(r"([1-9][0-9]{0,15})-([0-9a-f]{64})\.ref\Z")
MAX_INDEX_BYTES = 16_384


class NativeEvidenceHandoffDenied(ValueError):
    """The report, evidence authority, private pointer, or verifier differs."""


def resolve_native_evidence_lease(
    binding: CollectionBinding, *, now: int,
    lease: NativeEvidenceLease | None = None,
    lease_factory: Callable[[CollectionBinding, int], NativeEvidenceLease] | None = None,
) -> NativeEvidenceLease:
    """Resolve the trusted retention lease for one freshly checked campaign.

    A worker may serve many programs, so its configuration can provide a
    trusted factory instead of pinning one program's lease at process start.
    The caller must revalidate the exact job immediately before and after this
    function; this helper checks that the returned lease is bound to that job
    and has a bounded retention window.
    """
    if (type(binding) is not CollectionBinding or type(now) is not int
            or now < 0 or (lease is None) == (lease_factory is None)
            or lease_factory is not None and not callable(lease_factory)):
        raise NativeEvidenceHandoffDenied(
            "One exact campaign binding and one trusted lease source required")
    try:
        resolved = lease if lease is not None else lease_factory(binding, now)
        expiry = int(binding.expires_at.timestamp())
    except Exception as exc:
        raise NativeEvidenceHandoffDenied(
            "Current native-evidence lease unavailable") from exc
    if (type(resolved) is not NativeEvidenceLease
            or (resolved.owner_id, resolved.program_id,
                resolved.authorization_id, resolved.policy_sha256,
                resolved.expires_at) != (
                    binding.owner_id, binding.program_id,
                    binding.authorization_id, binding.policy_sha256, expiry)
            or type(resolved.retention_until) is not int
            or not now < resolved.retention_until <= expiry
            or resolved.retention_until > now + MAX_RETENTION_SECONDS):
        raise NativeEvidenceHandoffDenied(
            "Native-evidence lease differs from current campaign or retention")
    return resolved


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise NativeEvidenceHandoffDenied("Canonical evidence pointer required") from exc


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise NativeEvidenceHandoffDenied("Duplicate evidence pointer field")
        value[key] = item
    return value


def _binding_base(binding: NativeEvidenceBinding) -> dict:
    value = asdict(binding)
    value.pop("native_report_sha256")
    return value


def _lookup(binding: NativeEvidenceBinding) -> str:
    return _sha(_canonical({"version": 1, "binding": _binding_base(binding)}))


class NativeEvidenceHandoff:
    """Save and retrieve encrypted evidence for one checked tool candidate.

    The caller holds the encryption key and provides the current lease on each
    operation.  The ``scanner_report_sha256`` is the digest of the redacted
    tool-native report referenced by the campaign receipt.
    """

    def __init__(self, store: NativeEvidenceStore):
        if type(store) is not NativeEvidenceStore:
            raise NativeEvidenceHandoffDenied("Pinned native evidence store required")
        self.store = store

    def _reference_name(self, binding: NativeEvidenceBinding) -> str:
        return f"{binding.expires_at}-{_lookup(binding)}.ref"

    def _write_reference(self, binding: NativeEvidenceBinding,
                         receipt: NativeEvidenceReceipt) -> None:
        root_fd = self.store._directory()
        payload = _canonical({"version": 1, "binding": asdict(binding),
                              "receipt": asdict(receipt)})
        if not 1 <= len(payload) <= MAX_INDEX_BYTES:
            os.close(root_fd)
            raise NativeEvidenceHandoffDenied("Evidence pointer exceeds its bound")
        descriptor = None
        try:
            descriptor = os.open(self._reference_name(binding),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=root_fd)
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise NativeEvidenceHandoffDenied("Evidence pointer is not owner-private")
            view = memoryview(payload)
            while view:
                count = os.write(descriptor, view)
                if count <= 0:
                    raise NativeEvidenceHandoffDenied("Evidence pointer write incomplete")
                view = view[count:]
            os.fsync(descriptor)
            os.fsync(root_fd)
        except FileExistsError as exc:
            raise NativeEvidenceHandoffDenied("Evidence pointer identity already used") from exc
        except OSError as exc:
            raise NativeEvidenceHandoffDenied("Evidence pointer write failed") from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            os.close(root_fd)

    def capture_candidate(
        self, stage: PlannedStage, *, scanner_report_sha256: str,
        candidate_id: str, native_report: bytes, binding: CollectionBinding,
        lease: NativeEvidenceLease, key: bytes, now: int,
    ) -> NativeEvidenceReceipt:
        """Encrypt exact native bytes for a candidate and write a redacted pointer."""
        if (not _stage_shape(stage) or type(binding) is not CollectionBinding
                or type(scanner_report_sha256) is not str
                or _HEX.fullmatch(scanner_report_sha256) is None
                or type(candidate_id) is not str
                or _HEX.fullmatch(candidate_id) is None
                or type(native_report) is not bytes
                or type(now) is not int):
            raise NativeEvidenceHandoffDenied("Exact stage evidence required")
        if (binding.owner_id != stage.owner_id
                or binding.authorization_id != stage.authorization_id
                or binding.policy_sha256 != stage.policy_sha256
                or int(binding.expires_at.timestamp()) != stage.expires_at
                or lease.owner_id != binding.owner_id
                or lease.program_id != binding.program_id
                or lease.authorization_id != binding.authorization_id
                or lease.policy_sha256 != binding.policy_sha256
                or lease.expires_at != stage.expires_at):
            raise NativeEvidenceHandoffDenied("Evidence lease differs from campaign")
        evidence_binding = NativeEvidenceBinding(
            owner_id=binding.owner_id, program_id=binding.program_id,
            authorization_id=binding.authorization_id,
            policy_sha256=binding.policy_sha256, tool_id=stage.tool_id,
            tool_report_id=stage.report_id,
            scanner_receipt_sha256=scanner_report_sha256,
            candidate_id=candidate_id,
            native_report_sha256=_sha(native_report), expires_at=stage.expires_at)
        try:
            receipt = self.store.put(evidence_binding, native_report, key=key,
                                     lease=lease, now=now)
            self._write_reference(evidence_binding, receipt)
            return receipt
        except NativeEvidenceDenied as exc:
            raise NativeEvidenceHandoffDenied("Encrypted evidence capture failed") from exc

    def _load_pointer(self, expected: NativeEvidenceBinding) -> tuple[
            NativeEvidenceBinding, NativeEvidenceReceipt] | None:
        root_fd = self.store._directory()
        name = self._reference_name(expected)
        try:
            try:
                descriptor = os.open(name, os.O_RDONLY |
                    getattr(os, "O_NOFOLLOW", 0), dir_fd=root_fd)
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise NativeEvidenceHandoffDenied("Evidence pointer unavailable") from exc
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                        or before.st_uid != os.geteuid() or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_INDEX_BYTES):
                    raise NativeEvidenceHandoffDenied("Evidence pointer is unsafe")
                payload = os.read(descriptor, MAX_INDEX_BYTES + 1)
                after = os.fstat(descriptor)
                if (len(payload) != before.st_size
                        or (before.st_dev, before.st_ino, before.st_size,
                            before.st_mtime_ns) !=
                           (after.st_dev, after.st_ino, after.st_size,
                            after.st_mtime_ns)):
                    raise NativeEvidenceHandoffDenied("Evidence pointer changed")
            finally:
                os.close(descriptor)
        finally:
            os.close(root_fd)
        try:
            value = json.loads(payload.decode("ascii"), object_pairs_hook=_unique_pairs)
            if (type(value) is not dict or set(value) !=
                    {"version", "binding", "receipt"} or value["version"] != 1
                    or _canonical(value) != payload
                    or type(value["binding"]) is not dict
                    or set(value["binding"]) != set(asdict(expected))
                    or any(value["binding"].get(key) != item
                           for key, item in _binding_base(expected).items())):
                raise NativeEvidenceHandoffDenied("Evidence pointer binding differs")
            saved_binding = NativeEvidenceBinding(**value["binding"])
            saved_receipt = NativeEvidenceReceipt(**value["receipt"])
        except (UnicodeError, ValueError, TypeError, KeyError) as exc:
            if isinstance(exc, NativeEvidenceHandoffDenied):
                raise
            raise NativeEvidenceHandoffDenied("Evidence pointer is malformed") from exc
        if (type(saved_binding.native_report_sha256) is not str
                or _HEX.fullmatch(saved_binding.native_report_sha256) is None
                or _binding_base(saved_binding) != _binding_base(expected)
                or saved_receipt.identity_sha256 !=
                   _sha(_canonical({"version": 1, "binding": asdict(saved_binding)}))
                or saved_receipt.native_report_sha256 !=
                   saved_binding.native_report_sha256
                or saved_receipt.expires_at != expected.expires_at):
            raise NativeEvidenceHandoffDenied("Evidence pointer receipt differs")
        return saved_binding, saved_receipt

    def read_for_verifier(
        self, stage: PlannedStage, report: dict, candidate_id: str, *,
        binding: CollectionBinding, lease: NativeEvidenceLease, key: bytes,
        verifier_id: str,
        authorize_verifier: Callable[[NativeEvidenceBinding, str], bool],
        now: int,
    ) -> bytes | None:
        """Read only the exact candidate evidence after independent admission."""
        try:
            _validate_saved_receipt(stage, report)
        except Exception as exc:
            raise NativeEvidenceHandoffDenied("Saved scanner receipt required") from exc
        if (type(binding) is not CollectionBinding
                or report.get("status") != "complete"
                or candidate_id not in report.get("candidate_ids", ())
                or type(report.get("native_report_sha256")) is not str
                or _HEX.fullmatch(report["native_report_sha256"]) is None
                or binding.owner_id != stage.owner_id
                or binding.authorization_id != stage.authorization_id
                or binding.policy_sha256 != stage.policy_sha256
                or int(binding.expires_at.timestamp()) != stage.expires_at
                or lease.owner_id != binding.owner_id
                or lease.program_id != binding.program_id
                or lease.authorization_id != binding.authorization_id
                or lease.policy_sha256 != binding.policy_sha256
                or lease.expires_at != stage.expires_at):
            raise NativeEvidenceHandoffDenied("Verifier evidence binding differs")
        expected = NativeEvidenceBinding(
            owner_id=binding.owner_id, program_id=binding.program_id,
            authorization_id=binding.authorization_id,
            policy_sha256=binding.policy_sha256, tool_id=stage.tool_id,
            tool_report_id=stage.report_id,
            scanner_receipt_sha256=report["native_report_sha256"],
            candidate_id=candidate_id, native_report_sha256="0" * 64,
            expires_at=stage.expires_at)
        # The native body digest is learned from the authenticated pointer.
        pointer = self._load_pointer(expected)
        if pointer is None:
            return None
        saved_binding, receipt = pointer
        try:
            return self.store.read_for_verifier(saved_binding, receipt,
                key=key, lease=lease, verifier_id=verifier_id,
                authorize_verifier=authorize_verifier, now=now)
        except NativeEvidenceDenied as exc:
            raise NativeEvidenceHandoffDenied("Verifier evidence read was denied") from exc

    def discard_rejected_candidate(
        self, stage: PlannedStage, report: dict, candidate_id: str, *,
        verification_receipt: IndependentVerificationReceipt,
        authenticate_verification: Callable[[IndependentVerificationReceipt], bool],
        binding: CollectionBinding, lease: NativeEvidenceLease, now: int,
    ) -> bool:
        """Remove raw encrypted bytes only after authenticated refutation.

        Unresolved candidates are deliberately retained for a later review.
        This method leaves the redacted pointer and disposition audit in place
        until ordinary expiry cleanup, and returns true after exact-payload
        unlink (or an idempotent retry where those bytes are already absent).
        """
        try:
            _validate_saved_receipt(stage, report)
        except Exception as exc:
            raise NativeEvidenceHandoffDenied(
                "Saved scanner receipt required for evidence disposal") from exc
        if (type(binding) is not CollectionBinding
                or type(lease) is not NativeEvidenceLease
                or type(now) is not int
                or report.get("status") != "complete"
                or candidate_id not in report.get("candidate_ids", ())
                or type(report.get("native_report_sha256")) is not str
                or _HEX.fullmatch(report["native_report_sha256"]) is None
                or binding.owner_id != stage.owner_id
                or binding.authorization_id != stage.authorization_id
                or binding.policy_sha256 != stage.policy_sha256
                or int(binding.expires_at.timestamp()) != stage.expires_at
                or lease.owner_id != binding.owner_id
                or lease.program_id != binding.program_id
                or lease.authorization_id != binding.authorization_id
                or lease.policy_sha256 != binding.policy_sha256
                or lease.expires_at != stage.expires_at
                or type(verification_receipt) is not IndependentVerificationReceipt
                or verification_receipt.tool_report_id != report.get("report_id")
                or verification_receipt.scanner_receipt_sha256 !=
                   report.get("receipt_sha256")
                or verification_receipt.candidate_id != candidate_id
                or verification_receipt.program_id != binding.program_id
                or verification_receipt.authorization_id != binding.authorization_id
                or verification_receipt.policy_sha256 != binding.policy_sha256
                or verification_receipt.decision != "rejected"
                or verification_receipt.receipt_sha256 !=
                   verification_receipt_digest(verification_receipt)
                or not callable(authenticate_verification)):
            raise NativeEvidenceHandoffDenied(
                "Exact authenticated rejection and campaign binding required")
        try:
            if authenticate_verification(verification_receipt) is not True:
                raise NativeEvidenceHandoffDenied(
                    "Independent rejection provenance unavailable")
        except NativeEvidenceHandoffDenied:
            raise
        except Exception as exc:
            raise NativeEvidenceHandoffDenied(
                "Independent rejection authentication failed") from exc
        expected = NativeEvidenceBinding(
            owner_id=binding.owner_id, program_id=binding.program_id,
            authorization_id=binding.authorization_id,
            policy_sha256=binding.policy_sha256, tool_id=stage.tool_id,
            tool_report_id=stage.report_id,
            scanner_receipt_sha256=report["native_report_sha256"],
            candidate_id=candidate_id, native_report_sha256="0" * 64,
            expires_at=stage.expires_at)
        pointer = self._load_pointer(expected)
        if pointer is None:
            raise NativeEvidenceHandoffDenied(
                "Rejected candidate evidence pointer is unavailable")
        saved_binding, saved_receipt = pointer
        try:
            return self.store.discard_rejected(saved_binding, saved_receipt,
                lease=lease, now=now)
        except NativeEvidenceDenied as exc:
            raise NativeEvidenceHandoffDenied(
                "Rejected candidate evidence could not be discarded") from exc

    def cleanup_expired_references(self, *, now: int, limit: int = 100) -> int:
        """Delete expired redacted pointers without following links."""
        if type(now) is not int or type(limit) is not int or not 1 <= limit <= 1000:
            raise NativeEvidenceHandoffDenied("Bounded evidence cleanup required")
        root_fd = self.store._directory()
        removed = 0
        try:
            for name in sorted(os.listdir(root_fd)):
                match = _INDEX.fullmatch(name)
                if match is None or int(match[1]) > now:
                    continue
                descriptor = os.open(name, os.O_RDONLY |
                    getattr(os, "O_NOFOLLOW", 0), dir_fd=root_fd)
                try:
                    info = os.fstat(descriptor)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or info.st_uid != os.geteuid() or info.st_mode & 0o077
                            or not 1 <= info.st_size <= MAX_INDEX_BYTES):
                        raise NativeEvidenceHandoffDenied("Expired evidence pointer is unsafe")
                    os.unlink(name, dir_fd=root_fd)
                finally:
                    os.close(descriptor)
                removed += 1
                if removed >= limit:
                    break
            if removed:
                os.fsync(root_fd)
        except OSError as exc:
            raise NativeEvidenceHandoffDenied("Evidence pointer cleanup failed") from exc
        finally:
            os.close(root_fd)
        return removed
