"""Signed, offline web-fixture verification for one synthetic HTTPS target.

This module makes no request. Its observations must be supplied by a separate
fixture runner holding the Ed25519 private key. A scanner cannot sign its own
candidate. The fixed ``.test`` target deliberately prevents this fixture
verifier from being used as a live-site authorization or bug claim.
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


PROFILE = "independent_web_fixture_proof_v1"
STORE_PROFILE = "signed_web_fixture_store_v1"
FIXTURE_ORIGIN = "https://owned.example.test"
FIXTURE_PATH = "/controlled-canary"
FIXTURE_TOOL = "fixture_web"
MAX_PREIMAGE_BYTES = 64 * 1024
MAX_RECORD_BYTES = 16 * 1024
MAX_PROOF_LIFETIME_SECONDS = 15 * 60
_SIGNING_PREFIX = b"chosenbbh.independent-web-fixture.v1\n"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


class WebFixtureProofHeld(ValueError):
    """A proof, private store, or exact synthetic-web binding failed closed."""


@dataclass(frozen=True)
class WebFixtureClaim:
    """Redacted, independently signed claim about one scanner candidate."""

    profile: str
    owner_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    scope_binding_sha256: str
    target_origin: str
    target_path: str
    tool_id: str
    tool_report_id: str
    scanner_receipt_sha256: str
    native_report_sha256: str
    candidate_id: str
    verifier_id: str
    verifier_attestation_sha256: str
    observed_at: int
    expires_at: int
    attempt_one_id: str
    attempt_two_id: str
    unauthorized_subject_sha256: str
    owner_subject_sha256: str
    canary_sha256: str
    attempt_one_sha256: str
    attempt_two_sha256: str
    denied_control_sha256: str
    owner_control_sha256: str
    impact_evidence_sha256: str | None
    decision: str
    basis: str


@dataclass(frozen=True)
class WebFixtureObservations:
    """Bounded evidence preimages; never persisted in the proof store."""

    verifier_attestation: bytes
    canary: bytes
    attempt_one: bytes
    attempt_two: bytes
    denied_control: bytes
    owner_control: bytes
    impact_evidence: bytes | None


def _canonical(value: object) -> bytes:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise WebFixtureProofHeld("Canonical bounded proof required") from exc
    if not 1 <= len(raw) <= MAX_RECORD_BYTES:
        raise WebFixtureProofHeld("Web proof exceeds bound")
    return raw


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha(value: object) -> str:
    if type(value) is not str or _SHA.fullmatch(value) is None:
        raise WebFixtureProofHeld("Exact lowercase SHA-256 required")
    return value


def _id(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise WebFixtureProofHeld("Exact bounded identity required")
    return value


def _time(now: datetime | None) -> int:
    current = datetime.now(timezone.utc) if now is None else now
    if (not isinstance(current, datetime) or current.tzinfo is None
            or current.utcoffset() is None):
        raise WebFixtureProofHeld("Timezone-aware verifier time required")
    return int(current.timestamp())


def web_fixture_signing_payload(claim: WebFixtureClaim) -> bytes:
    """Domain-separated assertion bytes for a separately held signing key."""
    if type(claim) is not WebFixtureClaim:
        raise WebFixtureProofHeld("Typed web fixture claim required")
    return _SIGNING_PREFIX + _canonical(asdict(claim))


def _checked_binding(claim: WebFixtureClaim, stage: PlannedStage,
                     report: dict, binding: CollectionBinding, *,
                     pinned_verifier_id: str, now: int) -> None:
    if (type(claim) is not WebFixtureClaim or type(stage) is not PlannedStage
            or type(report) is not dict or type(binding) is not CollectionBinding):
        raise WebFixtureProofHeld("Exact web stage and separate owner context required")
    try:
        _validate_saved_receipt(stage, report)
    except (CampaignExecutionDenied, ValueError, TypeError, KeyError) as exc:
        raise WebFixtureProofHeld("Saved scanner report integrity differs") from exc
    if (stage.kind != "web" or stage.tool_id != FIXTURE_TOOL
            or stage.target != FIXTURE_ORIGIN + FIXTURE_PATH
            or stage.status != "eligible" or report["status"] != "complete"
            or report["phase"] != "web"
            or type(binding.expires_at) is not datetime
            or binding.expires_at.tzinfo is None
            or binding.expires_at.utcoffset() is None
            or stage.expires_at != int(binding.expires_at.timestamp())
            or not now < int(binding.expires_at.timestamp())
            or claim.profile != PROFILE
            or claim.target_origin != FIXTURE_ORIGIN
            or claim.target_path != FIXTURE_PATH
            or claim.tool_id != stage.tool_id
            or claim.tool_report_id != stage.report_id
            or claim.scanner_receipt_sha256 != report["receipt_sha256"]
            or claim.native_report_sha256 != report["native_report_sha256"]
            or claim.candidate_id not in report["candidate_ids"]
            or claim.owner_id != binding.owner_id
            or claim.owner_id != stage.owner_id
            or claim.program_id != binding.program_id
            or claim.authorization_id != binding.authorization_id
            or claim.authorization_id != stage.authorization_id
            or claim.policy_sha256 != binding.policy_sha256
            or claim.policy_sha256 != stage.policy_sha256
            or claim.scope_binding_sha256 != stage.scope_binding_sha256
            or claim.verifier_id != pinned_verifier_id
            or claim.verifier_id == stage.tool_id
            or type(claim.observed_at) is not int
            or type(claim.expires_at) is not int
            or not 0 < claim.observed_at <= now < claim.expires_at
            or claim.expires_at > stage.expires_at
            or claim.expires_at > int(binding.expires_at.timestamp())
            or claim.expires_at - claim.observed_at > MAX_PROOF_LIFETIME_SECONDS
            or claim.attempt_one_id == claim.attempt_two_id
            or claim.unauthorized_subject_sha256 == claim.owner_subject_sha256):
        raise WebFixtureProofHeld("Signed web proof binding or expiry differs")
    for value in (claim.owner_id, claim.program_id, claim.authorization_id,
                  claim.verifier_id, claim.attempt_one_id, claim.attempt_two_id):
        _id(value)
    for value in (claim.policy_sha256, claim.scope_binding_sha256,
                  claim.tool_report_id, claim.scanner_receipt_sha256,
                  claim.native_report_sha256, claim.candidate_id,
                  claim.verifier_attestation_sha256,
                  claim.unauthorized_subject_sha256,
                  claim.owner_subject_sha256, claim.canary_sha256,
                  claim.attempt_one_sha256, claim.attempt_two_sha256,
                  claim.denied_control_sha256, claim.owner_control_sha256):
        _sha(value)
    if claim.impact_evidence_sha256 is not None:
        _sha(claim.impact_evidence_sha256)
    bases = {"verified": "independent_reproduction",
             "rejected": "negative_control_refutation",
             "unresolved": "inconclusive"}
    if type(claim.decision) is not str or claim.basis != bases.get(claim.decision):
        raise WebFixtureProofHeld("Signed web verdict basis differs")


def _checked_preimages(claim: WebFixtureClaim,
                       observations: WebFixtureObservations) -> None:
    if type(observations) is not WebFixtureObservations:
        raise WebFixtureProofHeld("Typed independent fixture observations required")
    pairs = (
        (observations.verifier_attestation, claim.verifier_attestation_sha256),
        (observations.canary, claim.canary_sha256),
        (observations.attempt_one, claim.attempt_one_sha256),
        (observations.attempt_two, claim.attempt_two_sha256),
        (observations.denied_control, claim.denied_control_sha256),
        (observations.owner_control, claim.owner_control_sha256),
    )
    for preimage, digest in pairs:
        if (type(preimage) is not bytes or not 1 <= len(preimage) <= MAX_PREIMAGE_BYTES
                or hashlib.sha256(preimage).hexdigest() != digest):
            raise WebFixtureProofHeld("Fixture evidence preimage differs")
    if not 8 <= len(observations.canary) <= 128:
        raise WebFixtureProofHeld("Bounded independent fixture canary required")
    if (observations.canary in observations.denied_control
            or observations.canary not in observations.owner_control):
        raise WebFixtureProofHeld("Fixture controls do not establish boundary")
    reproduced = (observations.canary in observations.attempt_one,
                  observations.canary in observations.attempt_two)
    decision = ("verified" if reproduced == (True, True) else
                "rejected" if reproduced == (False, False) else "unresolved")
    if claim.decision != decision:
        raise WebFixtureProofHeld("Signed web verdict differs from observations")
    impact = observations.impact_evidence
    if decision == "verified":
        if (type(impact) is not bytes or not 1 <= len(impact) <= MAX_PREIMAGE_BYTES
                or hashlib.sha256(impact).hexdigest() !=
                   claim.impact_evidence_sha256):
            raise WebFixtureProofHeld("Verified fixture impact evidence required")
    elif impact is not None or claim.impact_evidence_sha256 is not None:
        raise WebFixtureProofHeld("Unverified fixture cannot claim impact")


def _receipt(claim: WebFixtureClaim) -> IndependentVerificationReceipt:
    if claim.decision == "verified":
        positive = _digest({"canary": claim.canary_sha256,
            "attempt_one": claim.attempt_one_sha256,
            "attempt_two": claim.attempt_two_sha256,
            "attempt_one_id": claim.attempt_one_id,
            "attempt_two_id": claim.attempt_two_id})
        negative = _digest({"denied": claim.denied_control_sha256,
            "unauthorized_subject": claim.unauthorized_subject_sha256})
        impact = claim.impact_evidence_sha256
    elif claim.decision == "rejected":
        positive = impact = None
        negative = _digest({"attempt_one": claim.attempt_one_sha256,
            "attempt_two": claim.attempt_two_sha256,
            "denied": claim.denied_control_sha256,
            "owner": claim.owner_control_sha256,
            "canary": claim.canary_sha256})
    else:
        positive = negative = impact = None
    item = IndependentVerificationReceipt(
        tool_report_id=claim.tool_report_id,
        scanner_receipt_sha256=claim.scanner_receipt_sha256,
        candidate_id=claim.candidate_id, program_id=claim.program_id,
        authorization_id=claim.authorization_id,
        policy_sha256=claim.policy_sha256,
        verifier_id=claim.verifier_id,
        verifier_attestation_sha256=claim.verifier_attestation_sha256,
        observed_at=claim.observed_at, decision=claim.decision, basis=claim.basis,
        positive_evidence_sha256=positive,
        negative_control_sha256=negative,
        impact_evidence_sha256=impact,
        receipt_sha256="0" * 64)
    return IndependentVerificationReceipt(**{
        **asdict(item), "receipt_sha256": verification_receipt_digest(item)})


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise WebFixtureProofHeld("Duplicate web proof field")
        result[key] = value
    return result


class SignedWebFixtureProofStore:
    """Owner-private write-once signed claims; only hashes survive ingestion.

    Reads enforce claim expiry. A deployment must separately delete expired
    files or place this root beneath an already expiring private run directory.
    """

    def __init__(self, private_root: Path, *, pinned_verifier_id: str,
                 pinned_public_key: bytes):
        _id(pinned_verifier_id)
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or private_root.is_symlink()):
            raise WebFixtureProofHeld("Absolute private proof root required")
        try:
            info = private_root.lstat()
            if (private_root.resolve(strict=True) != private_root
                    or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise WebFixtureProofHeld("Owner-private proof root required")
        except OSError as exc:
            raise WebFixtureProofHeld("Private web proof root unavailable") from exc
        if type(pinned_public_key) is not bytes or len(pinned_public_key) != 32:
            raise WebFixtureProofHeld("Pinned Ed25519 public key required")
        try:
            self._public_key = Ed25519PublicKey.from_public_bytes(pinned_public_key)
        except ValueError as exc:
            raise WebFixtureProofHeld("Pinned Ed25519 public key invalid") from exc
        self.private_root = private_root
        self.pinned_verifier_id = pinned_verifier_id
        self._root_identity = (info.st_dev, info.st_ino)

    def _directory(self) -> int:
        try:
            fd = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY |
                         getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise WebFixtureProofHeld("Private web proof directory unavailable") from exc
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != self._root_identity):
            os.close(fd)
            raise WebFixtureProofHeld("Private web proof directory changed")
        return fd

    def _verify_signature(self, claim: WebFixtureClaim, signature: bytes) -> None:
        if type(signature) is not bytes or len(signature) != 64:
            raise WebFixtureProofHeld("Independent Ed25519 signature required")
        try:
            self._public_key.verify(signature, web_fixture_signing_payload(claim))
        except InvalidSignature as exc:
            raise WebFixtureProofHeld("Independent web proof signature invalid") from exc

    def save(self, stage: PlannedStage, scanner_report: dict,
             binding: CollectionBinding, claim: WebFixtureClaim,
             signature: bytes, observations: WebFixtureObservations, *,
             now: datetime | None = None) -> IndependentVerificationReceipt:
        """Check signed preimages, then persist a private redacted receipt."""
        timestamp = _time(now)
        _checked_binding(claim, stage, scanner_report, binding,
                         pinned_verifier_id=self.pinned_verifier_id, now=timestamp)
        _checked_preimages(claim, observations)
        self._verify_signature(claim, signature)
        receipt = _receipt(claim)
        record = {"profile": STORE_PROFILE, "claim": asdict(claim),
            "signature_ed25519_hex": signature.hex(),
            "receipt": asdict(receipt), "preimages_checked_at": timestamp}
        record["record_sha256"] = _digest(record)
        body = _canonical(record)
        directory = self._directory()
        try:
            try:
                fd = os.open(claim.candidate_id + ".json", os.O_WRONLY |
                    os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600, dir_fd=directory)
            except FileExistsError as exc:
                raise WebFixtureProofHeld("Web proof replay or duplicate") from exc
            with os.fdopen(fd, "wb") as output:
                output.write(body)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory)
        except OSError as exc:
            raise WebFixtureProofHeld("Private web proof write failed") from exc
        finally:
            os.close(directory)
        return receipt

    def load_authenticated(self, stage: PlannedStage, scanner_report: dict,
                           binding: CollectionBinding, candidate_id: str, *,
                           now: datetime | None = None
                           ) -> tuple[IndependentVerificationReceipt, str]:
        """Return a current signed receipt and its authenticated collector digest."""
        _sha(candidate_id)
        timestamp = _time(now)
        directory = self._directory()
        try:
            try:
                fd = os.open(candidate_id + ".json", os.O_RDONLY |
                    getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            except OSError as exc:
                raise WebFixtureProofHeld("Signed web proof unavailable") from exc
            try:
                before = os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                        or before.st_uid != os.geteuid()
                        or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_RECORD_BYTES):
                    raise WebFixtureProofHeld("Saved web proof is not private")
                raw = os.read(fd, MAX_RECORD_BYTES + 1)
                after = os.fstat(fd)
                if (len(raw) != before.st_size or
                        (before.st_dev, before.st_ino, before.st_size,
                         before.st_mtime_ns, before.st_ctime_ns) !=
                        (after.st_dev, after.st_ino, after.st_size,
                         after.st_mtime_ns, after.st_ctime_ns)):
                    raise WebFixtureProofHeld("Saved web proof changed")
            finally:
                os.close(fd)
        finally:
            os.close(directory)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_pairs)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise WebFixtureProofHeld("Saved web proof malformed") from exc
        required = {"profile", "claim", "signature_ed25519_hex", "receipt",
                    "preimages_checked_at", "record_sha256"}
        if (type(record) is not dict or set(record) != required
                or record["profile"] != STORE_PROFILE
                or type(record["claim"]) is not dict
                or set(record["claim"]) != {field.name for field in fields(WebFixtureClaim)}
                or type(record["receipt"]) is not dict
                or set(record["receipt"]) != {
                    field.name for field in fields(IndependentVerificationReceipt)}
                or type(record["preimages_checked_at"]) is not int
                or not 0 < record["preimages_checked_at"] <= timestamp
                or type(record["record_sha256"]) is not str
                or record["record_sha256"] != _digest({
                    key: value for key, value in record.items()
                    if key != "record_sha256"})
                or _canonical(record) != raw):
            raise WebFixtureProofHeld("Saved web proof integrity differs")
        try:
            claim = WebFixtureClaim(**record["claim"])
            signature = bytes.fromhex(record["signature_ed25519_hex"])
        except (TypeError, ValueError) as exc:
            raise WebFixtureProofHeld("Saved web proof fields invalid") from exc
        _checked_binding(claim, stage, scanner_report, binding,
                         pinned_verifier_id=self.pinned_verifier_id, now=timestamp)
        if (claim.candidate_id != candidate_id or
                not claim.observed_at <= record["preimages_checked_at"]):
            raise WebFixtureProofHeld("Saved web proof identity differs")
        self._verify_signature(claim, signature)
        receipt = _receipt(claim)
        if record["receipt"] != asdict(receipt):
            raise WebFixtureProofHeld("Saved web verification receipt differs")
        return receipt, receipt.receipt_sha256

    def authenticate(self, stage: PlannedStage, scanner_report: dict,
                     binding: CollectionBinding,
                     receipt: IndependentVerificationReceipt, *,
                     now: datetime | None = None) -> bool:
        if type(receipt) is not IndependentVerificationReceipt:
            raise WebFixtureProofHeld("Typed web verification receipt required")
        saved, digest = self.load_authenticated(
            stage, scanner_report, binding, receipt.candidate_id, now=now)
        if saved != receipt or digest != receipt.receipt_sha256:
            raise WebFixtureProofHeld("Claimed web verification receipt differs")
        return True
