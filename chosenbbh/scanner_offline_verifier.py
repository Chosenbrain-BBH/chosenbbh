"""Bounded, fixture-only independent verification for scanner candidates.

This verifies an Ed25519-signed transcript from a separately trusted *local*
fixture runner.  It proves a narrow authorization-disclosure fixture outcome,
not a real-world vulnerability.  No target, tool, model, or platform is called.
The owner-private receipt store uses a caller-held HMAC key; that key must be
kept outside this directory.  Neither a digest nor a scanner opinion is proof.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .scanner_campaign_execution import (
    CampaignExecutionDenied, _validate_saved_receipt,
)
from .scanner_campaign_plan import PlannedStage
from .scanner_collector import (
    CollectionBinding, IndependentVerificationReceipt,
    verification_receipt_digest,
)


PROFILE = "signed_local_access_fixture_v1"
STORE_PROFILE = "verified_signed_local_access_fixture_store_v2"
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_SHORT_HEX = re.compile(r"(?:[0-9a-f]{2}){8,64}\Z")
MAX_EVIDENCE_BYTES = 24_576
MAX_RESPONSE_BYTES = 4_096
MAX_EVIDENCE_AGE_SECONDS = 600
MAX_STORED_RECEIPT_BYTES = 8_192


class OfflineVerificationDenied(ValueError):
    """The local fixture, independent signature, or receipt trust failed."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise OfflineVerificationDenied("Bounded canonical JSON required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


@dataclass(frozen=True)
class LocalAccessFixtureEvidence:
    """Short synthetic transcript supplied by an independent fixture runner.

    The runner must exercise the same locally pinned source artifact with two
    unauthorized attempts, an unrelated denied control, and an authorized
    owner control.  Raw transcript bytes are deliberately not persisted.
    """

    profile: str
    tool_report_id: str
    scanner_receipt_sha256: str
    candidate_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    source_artifact_sha256: str
    runner_id: str
    observed_at: int
    unauthorized_subject_sha256: str
    owner_subject_sha256: str
    canary_hex: str
    unauthorized_first_hex: str
    unauthorized_second_hex: str
    denied_control_hex: str
    owner_control_hex: str


def _response(value: str) -> bytes:
    if (type(value) is not str or len(value) > MAX_RESPONSE_BYTES * 2
            or len(value) % 2 or re.fullmatch(r"[0-9a-f]*", value) is None):
        raise OfflineVerificationDenied("Bounded fixture response required")
    return bytes.fromhex(value)


def signed_fixture_payload(evidence: LocalAccessFixtureEvidence) -> bytes:
    """Canonical payload a *separate* fixture runner signs with Ed25519."""
    if type(evidence) is not LocalAccessFixtureEvidence:
        raise OfflineVerificationDenied("Exact local fixture evidence required")
    payload = _canonical(asdict(evidence))
    if len(payload) > MAX_EVIDENCE_BYTES:
        raise OfflineVerificationDenied("Fixture evidence exceeds bound")
    return payload


def verify_signed_local_access_fixture(
    stage: PlannedStage, scanner_report: dict,
    binding: CollectionBinding, evidence: LocalAccessFixtureEvidence,
    *, signature: bytes, trusted_runner_public_key: bytes,
    now: datetime | None = None,
) -> tuple[IndependentVerificationReceipt, str]:
    """Classify one signed *local fixture* outcome and return redacted proof.

    A verified fixture remains non-submittable in the collector.  Trusting the
    runner key and confirming that its fixture exercised the stated source
    artifact are deployment responsibilities outside this function.
    """
    current = datetime.now(timezone.utc) if now is None else now
    if (not isinstance(current, datetime) or current.tzinfo is None
            or current.utcoffset() is None or type(binding) is not CollectionBinding
            or not isinstance(binding.expires_at, datetime)
            or binding.expires_at.tzinfo is None
            or binding.expires_at.utcoffset() is None
            or type(evidence) is not LocalAccessFixtureEvidence
            or type(signature) is not bytes or len(signature) != 64
            or type(trusted_runner_public_key) is not bytes
            or len(trusted_runner_public_key) != 32):
        raise OfflineVerificationDenied("Trusted signed fixture context required")
    try:
        _validate_saved_receipt(stage, scanner_report)
    except (CampaignExecutionDenied, TypeError, KeyError, ValueError) as exc:
        raise OfflineVerificationDenied("Scanner report integrity failed") from exc
    if (stage.kind != "source" or scanner_report["status"] != "complete"
            or scanner_report["expected_artifact_sha256"] is None
            or evidence.profile != PROFILE
            or evidence.tool_report_id != scanner_report["report_id"]
            or evidence.scanner_receipt_sha256 != scanner_report["receipt_sha256"]
            or evidence.candidate_id not in scanner_report["candidate_ids"]
            or evidence.program_id != binding.program_id
            or evidence.authorization_id != binding.authorization_id
            or evidence.policy_sha256 != binding.policy_sha256
            or stage.authorization_id != binding.authorization_id
            or stage.owner_id != binding.owner_id
            or stage.expires_at != int(binding.expires_at.timestamp())
            or stage.policy_sha256 != binding.policy_sha256
            or evidence.source_artifact_sha256 !=
               scanner_report["expected_artifact_sha256"]
            or type(evidence.runner_id) is not str
            or _ID.fullmatch(evidence.runner_id) is None
            or evidence.runner_id in {stage.tool_id, "offline_local_fixture_verifier"}
            or type(evidence.observed_at) is not int
            or not 0 < evidence.observed_at <= int(current.timestamp())
            or int(current.timestamp()) - evidence.observed_at >
               MAX_EVIDENCE_AGE_SECONDS
            or evidence.observed_at >= int(binding.expires_at.timestamp())
            or not current < binding.expires_at):
        raise OfflineVerificationDenied("Local fixture report binding differs or expired")
    for subject in (evidence.unauthorized_subject_sha256,
                    evidence.owner_subject_sha256):
        if type(subject) is not str or _HEX.fullmatch(subject) is None:
            raise OfflineVerificationDenied("Hashed fixture subject required")
    if evidence.unauthorized_subject_sha256 == evidence.owner_subject_sha256:
        raise OfflineVerificationDenied("Fixture requires distinct subjects")
    if (type(evidence.canary_hex) is not str
            or _SHORT_HEX.fullmatch(evidence.canary_hex) is None):
        raise OfflineVerificationDenied("Synthetic fixture canary required")
    canary = bytes.fromhex(evidence.canary_hex)
    first = _response(evidence.unauthorized_first_hex)
    second = _response(evidence.unauthorized_second_hex)
    denied = _response(evidence.denied_control_hex)
    owner = _response(evidence.owner_control_hex)
    if (len(first) == 0 or len(second) == 0 or len(denied) == 0
            or len(owner) == 0):
        raise OfflineVerificationDenied("All independent fixture observations required")
    payload = signed_fixture_payload(evidence)
    try:
        Ed25519PublicKey.from_public_bytes(trusted_runner_public_key).verify(
            signature, payload)
    except (InvalidSignature, ValueError) as exc:
        raise OfflineVerificationDenied("Independent fixture signature failed") from exc
    if canary in denied or canary not in owner:
        raise OfflineVerificationDenied("Fixture controls do not establish canary boundary")

    reproduced = (canary in first, canary in second)
    if reproduced == (True, True):
        decision, basis = "verified", "independent_reproduction"
        positive = _digest({"first": evidence.unauthorized_first_hex,
                            "second": evidence.unauthorized_second_hex,
                            "artifact": evidence.source_artifact_sha256})
        negative = _digest({"denied_control": evidence.denied_control_hex,
                            "unauthorized_subject":
                                evidence.unauthorized_subject_sha256})
        impact = _digest({"canary": evidence.canary_hex,
                          "owner_control": evidence.owner_control_hex})
    elif reproduced == (False, False):
        decision, basis = "rejected", "negative_control_refutation"
        positive = impact = None
        negative = _digest({"first": evidence.unauthorized_first_hex,
                            "second": evidence.unauthorized_second_hex,
                            "owner_control": evidence.owner_control_hex,
                            "denied_control": evidence.denied_control_hex})
    else:
        decision, basis = "unresolved", "inconclusive"
        positive = negative = impact = None
    code_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    attestation = _digest({"profile": PROFILE,
        "verifier_source_sha256": code_hash,
        "runner_public_key_sha256":
            hashlib.sha256(trusted_runner_public_key).hexdigest()})
    receipt = IndependentVerificationReceipt(
        tool_report_id=evidence.tool_report_id,
        scanner_receipt_sha256=evidence.scanner_receipt_sha256,
        candidate_id=evidence.candidate_id,
        program_id=evidence.program_id,
        authorization_id=evidence.authorization_id,
        policy_sha256=evidence.policy_sha256,
        verifier_id="offline_local_fixture_verifier",
        verifier_attestation_sha256=attestation,
        observed_at=evidence.observed_at,
        decision=decision, basis=basis,
        positive_evidence_sha256=positive,
        negative_control_sha256=negative,
        impact_evidence_sha256=impact,
        receipt_sha256="0" * 64)
    receipt = replace(receipt,
                      receipt_sha256=verification_receipt_digest(receipt))
    return receipt, hashlib.sha256(payload + signature).hexdigest()


class OwnerOnlyVerificationStore:
    """Append-only signed-fixture receipts with a caller-held HMAC trust key.

    The trusted runner public key must come from independent owner policy.
    A caller cannot insert a hand-built receipt or a bare evidence hash.
    """

    def __init__(self, root: Path, *, trusted_runner_public_key: bytes):
        if not isinstance(root, Path) or not root.is_absolute() or root.is_symlink():
            raise OfflineVerificationDenied("Absolute owner-only receipt directory required")
        if (type(trusted_runner_public_key) is not bytes
                or len(trusted_runner_public_key) != 32):
            raise OfflineVerificationDenied("Pinned fixture-runner public key required")
        try:
            info = root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or root.resolve(strict=True) != root):
                raise OfflineVerificationDenied("Owner-only receipt directory required")
        except OSError as exc:
            raise OfflineVerificationDenied("Receipt directory unavailable") from exc
        self.root = root
        self.trusted_runner_public_key = trusted_runner_public_key

    def _directory(self) -> int:
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY |
                         getattr(os, "O_NOFOLLOW", 0))
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                os.close(fd)
                raise OfflineVerificationDenied("Receipt directory changed")
            return fd
        except OSError as exc:
            raise OfflineVerificationDenied("Receipt directory unavailable") from exc

    @staticmethod
    def _key(key: bytes) -> bytes:
        if type(key) is not bytes or len(key) < 32:
            raise OfflineVerificationDenied("Separate 32-byte receipt trust key required")
        return key

    def save(self, stage: PlannedStage, scanner_report: dict,
             binding: CollectionBinding, evidence: LocalAccessFixtureEvidence,
             *, signature: bytes, trust_key: bytes,
             now: datetime | None = None) -> IndependentVerificationReceipt:
        """Check the signed fixture again before minting collector trust."""
        key = self._key(trust_key)
        receipt, signed_evidence_sha256 = verify_signed_local_access_fixture(
            stage, scanner_report, binding, evidence, signature=signature,
            trusted_runner_public_key=self.trusted_runner_public_key, now=now)
        body = {"profile": STORE_PROFILE, "receipt": asdict(receipt),
                "signed_evidence_sha256": signed_evidence_sha256}
        mac = hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()
        payload = _canonical({**body, "mac_sha256": mac})
        if len(payload) > MAX_STORED_RECEIPT_BYTES:
            raise OfflineVerificationDenied("Verification receipt exceeds bound")
        fd = self._directory()
        try:
            try:
                output = os.open(receipt.receipt_sha256 + ".json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=fd)
            except FileExistsError as exc:
                raise OfflineVerificationDenied("Verification receipt already recorded") from exc
            with os.fdopen(output, "wb") as writer:
                writer.write(payload)
                writer.flush()
                os.fsync(writer.fileno())
            os.fsync(fd)
        except OSError as exc:
            raise OfflineVerificationDenied("Verification receipt write failed") from exc
        finally:
            os.close(fd)
        return receipt

    def authenticate(self, receipt: IndependentVerificationReceipt,
                     *, trust_key: bytes) -> bool:
        """Return true only for an unchanged receipt saved by this key."""
        key = self._key(trust_key)
        if (type(receipt) is not IndependentVerificationReceipt
                or receipt.receipt_sha256 != verification_receipt_digest(receipt)):
            raise OfflineVerificationDenied("Exact verification receipt required")
        fd = self._directory()
        try:
            try:
                source = os.open(receipt.receipt_sha256 + ".json",
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=fd)
            except FileNotFoundError:
                return False
            try:
                info = os.fstat(source)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_uid != os.geteuid() or info.st_mode & 0o077
                        or not 1 <= info.st_size <= MAX_STORED_RECEIPT_BYTES):
                    raise OfflineVerificationDenied("Receipt file is not owner-private")
                payload = os.read(source, MAX_STORED_RECEIPT_BYTES + 1)
                if len(payload) != info.st_size:
                    raise OfflineVerificationDenied("Receipt file size changed")
            finally:
                os.close(source)
        except OSError as exc:
            raise OfflineVerificationDenied("Verification receipt read failed") from exc
        finally:
            os.close(fd)

        def unique_pairs(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise OfflineVerificationDenied("Duplicate receipt field")
                result[name] = value
            return result

        try:
            record = json.loads(payload.decode("ascii"),
                object_pairs_hook=unique_pairs,
                parse_constant=lambda _: (_ for _ in ()).throw(
                    OfflineVerificationDenied("Invalid receipt number")))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise OfflineVerificationDenied("Verification receipt JSON differs") from exc
        if (type(record) is not dict
                or set(record) != {"profile", "receipt", "signed_evidence_sha256",
                                      "mac_sha256"}
                or record["profile"] != STORE_PROFILE
                or record["receipt"] != asdict(receipt)
                or type(record["signed_evidence_sha256"]) is not str
                or _HEX.fullmatch(record["signed_evidence_sha256"]) is None
                or type(record["mac_sha256"]) is not str
                or _HEX.fullmatch(record["mac_sha256"]) is None):
            raise OfflineVerificationDenied("Verification receipt content differs")
        supplied = record.pop("mac_sha256")
        expected = hmac.new(key, _canonical(record), hashlib.sha256).hexdigest()
        return hmac.compare_digest(supplied, expected)

    def trusted_hashes(self, receipts: tuple[IndependentVerificationReceipt, ...],
                       *, trust_key: bytes) -> frozenset[str]:
        """Produce collector trust identities only after private authentication."""
        if type(receipts) is not tuple or len(receipts) > 500:
            raise OfflineVerificationDenied("Bounded exact receipt tuple required")
        if any(type(item) is not IndependentVerificationReceipt
               for item in receipts):
            raise OfflineVerificationDenied("Exact verification receipts required")
        if len({item.receipt_sha256 for item in receipts}) != len(receipts):
            raise OfflineVerificationDenied("Duplicate verification receipt")
        if not all(self.authenticate(item, trust_key=trust_key) for item in receipts):
            raise OfflineVerificationDenied("Unauthenticated verification receipt")
        return frozenset(item.receipt_sha256 for item in receipts)
