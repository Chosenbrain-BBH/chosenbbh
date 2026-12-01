"""Offline decision over an owner-granted, independently signed web proof.

This module performs no requests and accepts no credentials or response bodies.
The owner grant authorizes exactly four same-route authentication comparisons and
one same-origin impact read. A separately pinned verifier signs redacted outcome
observations. Neither a scanner lead nor an AI opinion can authorize a test or
assert a vulnerability. The caller must keep both signing keys outside the
scanner and use a private, durable nonce store; the returned digest is trusted
only for this checked invocation, not when loaded from an arbitrary file. A
signature authenticates the runner's assertion; the deployment must pin that
key to a runner which actually enforces the grant and records observations.
The trusted scanner capture and verifier runner must independently compute the
same HMAC-SHA256 commitment to the candidate input with an owner-private,
high-entropy key; an unkeyed password hash is never a valid binding.
The exact commitment message is the domain below, followed by the 32-byte
scanner receipt, 32-byte candidate ID, a four-byte big-endian input length,
and the exact input bytes. This binds even repeated values to one scanner lead.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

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


GRANT_PROFILE = "owner-controlled-web-proof-grant-v1"
TRANSCRIPT_PROFILE = "independent-controlled-web-proof-v1"
NONCE_PROFILE = "consumed-controlled-web-proof-v1"
CANDIDATE_INPUT_DOMAIN = b"chosenbbh.candidate-input.v1\n"
MAX_PROOF_LIFETIME_SECONDS = 10 * 60
MAX_RECORD_BYTES = 16 * 1024
_OWNER_PREFIX = b"chosenbbh.owner-controlled-web-proof-grant.v1\n"
_VERIFIER_PREFIX = b"chosenbbh.independent-controlled-web-proof.v1\n"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_NONCE = re.compile(r"[0-9a-f]{32}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,255}\Z")


class ControlledWebProofHeld(ValueError):
    """A proof grant, independent provenance, binding, or replay check failed."""


@dataclass(frozen=True)
class TrustedCandidateValueBinding:
    """Private scanner-capture HMAC identity for the exact candidate value.

    This value is trustworthy only when supplied from a separately checked
    scanner capture which HMACed the exact matched literal before redaction.
    ``key_id_sha256`` identifies an owner-private 256-bit-or-stronger key; the
    key and candidate value are never passed to this decision module. A plain
    SHA-256 of a guessed or low-entropy credential must not be supplied here.
    """

    scanner_receipt_sha256: str
    candidate_id: str
    key_id_sha256: str
    value_commitment_sha256: str


@dataclass(frozen=True)
class ControlledWebProofGrant:
    """Owner-signed, one-use authority for an exact comparison and impact read.

    ``subject_binding_sha256`` identifies one pseudonymous test subject, not a
    username. Oracle hashes bind separately approved success and impact checks;
    their raw rules and any secrets stay outside this record.
    """

    profile: str
    approval_id: str
    owner_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    tool_report_id: str
    scanner_receipt_sha256: str
    candidate_id: str
    target_origin: str
    login_method: str
    login_path: str
    impact_method: str
    impact_path: str
    request_shape_sha256: str
    subject_binding_sha256: str
    login_oracle_sha256: str
    impact_oracle_sha256: str
    commitment_key_id_sha256: str
    candidate_value_commitment_sha256: str
    max_requests: int
    issued_at: int
    expires_at: int
    nonce: str


@dataclass(frozen=True)
class ControlledWebObservation:
    """A verifier-classified outcome; contains no request or response content.

    ``request_shape_sha256`` excludes credential values. ``session_id_sha256``
    hashes a random witness ID, never a cookie or bearer token. Evidence hashes
    identify redacted runner records, never raw response bodies.
    """

    role: str
    attempt_id: str
    method: str
    path: str
    final_origin: str
    final_path: str
    redirect_count: int
    request_shape_sha256: str
    subject_binding_sha256: str
    oracle_sha256: str
    outcome: str
    evidence_sha256: str
    session_id_sha256: str | None
    input_value_commitment_sha256: str | None


@dataclass(frozen=True)
class ControlledWebTranscript:
    """Five-or-fewer separately signed, redacted observations for one grant."""

    profile: str
    grant_sha256: str
    verifier_id: str
    observed_at: int
    request_count: int
    candidate_first: ControlledWebObservation | None
    candidate_repeat: ControlledWebObservation | None
    invalid_control: ControlledWebObservation | None
    owner_control: ControlledWebObservation | None
    impact: ControlledWebObservation | None


def _canonical(value: object) -> bytes:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ControlledWebProofHeld("Bounded canonical proof required") from exc
    if not 1 <= len(raw) <= MAX_RECORD_BYTES:
        raise ControlledWebProofHeld("Proof record exceeds bound")
    return raw


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha(value: object) -> bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _id(value: object) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


def _path(value: object) -> bool:
    return (type(value) is str and _PATH.fullmatch(value) is not None
            and "//" not in value
            and all(part not in {".", ".."} for part in value.split("/")))


def _time(now: datetime | None) -> int:
    current = datetime.now(timezone.utc) if now is None else now
    if (not isinstance(current, datetime) or current.tzinfo is None
            or current.utcoffset() is None):
        raise ControlledWebProofHeld("Timezone-aware proof time required")
    return int(current.timestamp())


def owner_grant_signing_payload(grant: ControlledWebProofGrant) -> bytes:
    """Domain-separated bytes for a separately held owner signing key."""
    if type(grant) is not ControlledWebProofGrant:
        raise ControlledWebProofHeld("Typed owner proof grant required")
    return _OWNER_PREFIX + _canonical(asdict(grant))


def verifier_transcript_signing_payload(transcript: ControlledWebTranscript) -> bytes:
    """Domain-separated bytes for a separately held verifier signing key."""
    if type(transcript) is not ControlledWebTranscript:
        raise ControlledWebProofHeld("Typed independent proof transcript required")
    return _VERIFIER_PREFIX + _canonical(asdict(transcript))


def _verify_signature(public_key: bytes, signature: bytes, payload: bytes,
                      *, role: str) -> None:
    if (type(public_key) is not bytes or len(public_key) != 32
            or type(signature) is not bytes or len(signature) != 64):
        raise ControlledWebProofHeld("Pinned " + role + " Ed25519 key/signature required")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, payload)
    except (InvalidSignature, ValueError) as exc:
        raise ControlledWebProofHeld("Independent " + role + " signature invalid") from exc


def _checked_origin(target: object, origin: object) -> None:
    if type(target) is not str or type(origin) is not str:
        raise ControlledWebProofHeld("Exact web target and proof origin required")
    try:
        parsed = urlsplit(target)
        requested = urlsplit(origin)
        if (parsed.scheme != "https" or requested.scheme != "https"
                or parsed.hostname is None or parsed.hostname != requested.hostname
                or parsed.netloc != parsed.hostname
                or requested.netloc != requested.hostname
                or parsed.port is not None or requested.port is not None
                or parsed.username is not None or requested.username is not None
                or parsed.password is not None or requested.password is not None
                or parsed.query or parsed.fragment or requested.query
                or requested.fragment or requested.path
                or not _path(parsed.path or "/")
                or parsed.geturl() != target or requested.geturl() != origin):
            raise ControlledWebProofHeld("Proof route must remain on exact stage origin")
    except ValueError as exc:
        raise ControlledWebProofHeld("Proof origin malformed") from exc


def _checked_grant(stage: PlannedStage, report: dict,
                   binding: CollectionBinding, grant: ControlledWebProofGrant,
                   candidate_binding: TrustedCandidateValueBinding,
                   now: int) -> None:
    if (type(stage) is not PlannedStage or type(report) is not dict
            or type(binding) is not CollectionBinding
            or type(grant) is not ControlledWebProofGrant
            or type(candidate_binding) is not TrustedCandidateValueBinding):
        raise ControlledWebProofHeld("Exact scanner and owner proof context required")
    try:
        _validate_saved_receipt(stage, report)
    except (CampaignExecutionDenied, TypeError, KeyError, ValueError) as exc:
        raise ControlledWebProofHeld("Scanner report integrity differs") from exc
    if (not isinstance(binding.expires_at, datetime)
            or binding.expires_at.tzinfo is None
            or binding.expires_at.utcoffset() is None
            or stage.kind != "web" or stage.status != "eligible"
            or report["status"] != "complete" or report["phase"] != "web"
            or stage.authorization_id != binding.authorization_id
            or stage.owner_id != binding.owner_id
            or stage.policy_sha256 != binding.policy_sha256
            or stage.expires_at != int(binding.expires_at.timestamp())
            or not now < stage.expires_at
            or grant.profile != GRANT_PROFILE
            or not _id(grant.approval_id) or not _id(grant.owner_id)
            or not _id(grant.program_id) or not _id(grant.authorization_id)
            or grant.owner_id != binding.owner_id
            or grant.program_id != binding.program_id
            or grant.authorization_id != binding.authorization_id
            or grant.policy_sha256 != binding.policy_sha256
            or grant.tool_report_id != stage.report_id
            or grant.tool_report_id != report["report_id"]
            or grant.scanner_receipt_sha256 != report["receipt_sha256"]
            or grant.candidate_id not in report["candidate_ids"]
            or candidate_binding.scanner_receipt_sha256 !=
               report["receipt_sha256"]
            or candidate_binding.candidate_id != grant.candidate_id
            or grant.commitment_key_id_sha256 !=
               candidate_binding.key_id_sha256
            or grant.candidate_value_commitment_sha256 !=
               candidate_binding.value_commitment_sha256
            or grant.login_method != "POST" or grant.impact_method != "GET"
            or not _path(grant.login_path) or not _path(grant.impact_path)
            or grant.login_path == grant.impact_path
            or grant.max_requests != 5
            or not all(_sha(value) for value in (
                grant.policy_sha256, grant.tool_report_id,
                grant.scanner_receipt_sha256, grant.candidate_id,
                grant.request_shape_sha256, grant.subject_binding_sha256,
                grant.login_oracle_sha256, grant.impact_oracle_sha256,
                grant.commitment_key_id_sha256,
                grant.candidate_value_commitment_sha256))
            or grant.login_oracle_sha256 == grant.impact_oracle_sha256
            or type(grant.issued_at) is not int
            or type(grant.expires_at) is not int
            or not 0 < grant.issued_at <= now < grant.expires_at <= stage.expires_at
            or grant.expires_at - grant.issued_at > MAX_PROOF_LIFETIME_SECONDS
            or type(grant.nonce) is not str
            or _NONCE.fullmatch(grant.nonce) is None):
        raise ControlledWebProofHeld("Owner grant missing exact, current proof limits")
    _checked_origin(stage.target, grant.target_origin)


def _checked_observation(row: ControlledWebObservation | None, *, role: str,
                         grant: ControlledWebProofGrant) -> None:
    if row is None:
        return
    if type(row) is not ControlledWebObservation or row.role != role:
        raise ControlledWebProofHeld("Typed, role-bound observation required")
    is_impact = role == "impact"
    if (not _id(row.attempt_id)
            or row.method != (grant.impact_method if is_impact else grant.login_method)
            or row.path != (grant.impact_path if is_impact else grant.login_path)
            or row.final_origin != grant.target_origin
            or row.final_path != row.path or row.redirect_count != 0
            or type(row.redirect_count) is not int
            or not _sha(row.request_shape_sha256)
            or not _sha(row.subject_binding_sha256)
            or row.subject_binding_sha256 != grant.subject_binding_sha256
            or row.oracle_sha256 != (grant.impact_oracle_sha256 if is_impact
                                    else grant.login_oracle_sha256)
            or not _sha(row.evidence_sha256)
            or row.outcome not in ({"impact_observed", "impact_absent", "inconclusive"}
                                   if is_impact else
                                   {"access_granted", "access_denied", "inconclusive"})
            or (row.session_id_sha256 is not None
                and not _sha(row.session_id_sha256))
            or (is_impact and row.input_value_commitment_sha256 is not None)
            or (not is_impact and
                not _sha(row.input_value_commitment_sha256))):
        raise ControlledWebProofHeld("Observation route, method, or provenance differs")
    if not is_impact and row.request_shape_sha256 != grant.request_shape_sha256:
        raise ControlledWebProofHeld("Authentication comparison shape differs")
    if not is_impact and ((row.outcome == "access_granted") !=
                          (row.session_id_sha256 is not None)):
        raise ControlledWebProofHeld("Access outcome lacks distinct session witness")
    if is_impact and ((row.outcome == "impact_observed") !=
                      (row.session_id_sha256 is not None)):
        raise ControlledWebProofHeld("Impact outcome lacks candidate session witness")


def _checked_transcript(transcript: ControlledWebTranscript,
                        grant: ControlledWebProofGrant, grant_hash: str,
                        pinned_verifier_id: str, stage: PlannedStage,
                        now: int) -> None:
    if (type(transcript) is not ControlledWebTranscript
            or transcript.profile != TRANSCRIPT_PROFILE
            or transcript.grant_sha256 != grant_hash
            or not _id(pinned_verifier_id)
            or transcript.verifier_id != pinned_verifier_id
            or transcript.verifier_id == stage.tool_id
            or type(transcript.observed_at) is not int
            or not grant.issued_at <= transcript.observed_at <= now
            or transcript.observed_at >= grant.expires_at
            or now - transcript.observed_at > MAX_PROOF_LIFETIME_SECONDS
            or type(transcript.request_count) is not int
            or not 1 <= transcript.request_count <= grant.max_requests):
        raise ControlledWebProofHeld("Independent proof transcript binding differs")
    rows = (transcript.candidate_first, transcript.candidate_repeat,
            transcript.invalid_control, transcript.owner_control,
            transcript.impact)
    if transcript.request_count != sum(row is not None for row in rows):
        raise ControlledWebProofHeld("Bounded proof request count differs")
    for role, row in zip(("candidate_first", "candidate_repeat",
                          "invalid_control", "owner_control", "impact"), rows):
        _checked_observation(row, role=role, grant=grant)
    present = [row for row in rows if row is not None]
    if len({row.attempt_id for row in present}) != len(present):
        raise ControlledWebProofHeld("Duplicate proof attempt identity")
    # Candidate, invalid, and owner attempts must differ only in the secret slot.
    auth = [row for row in rows[:4] if row is not None]
    if len({row.request_shape_sha256 for row in auth}) > 1:
        raise ControlledWebProofHeld("Authentication controls are not comparable")
    if transcript.impact is not None and transcript.impact.session_id_sha256 is not None:
        candidate_sessions = {row.session_id_sha256 for row in rows[:2]
                              if row is not None and row.outcome == "access_granted"}
        if transcript.impact.session_id_sha256 not in candidate_sessions:
            raise ControlledWebProofHeld("Impact was not seen through candidate session")


class OneUseProofNonceStore:
    """Owner-private O_EXCL nonce ledger, preventing cross-process replay.

    The caller must provide an existing private directory on durable storage.
    Each consumed nonce stores only its hash and the redacted receipt identity.
    A crashed partial write still consumes the nonce, failing closed.
    """

    def __init__(self, private_root: Path):
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or private_root.is_symlink()):
            raise ControlledWebProofHeld("Absolute private nonce root required")
        try:
            info = private_root.lstat()
            if (private_root.resolve(strict=True) != private_root
                    or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise ControlledWebProofHeld("Owner-private nonce root required")
        except OSError as exc:
            raise ControlledWebProofHeld("Private nonce root unavailable") from exc
        self.private_root = private_root
        self._identity = (info.st_dev, info.st_ino)

    def consume(self, nonce: str, receipt_sha256: str) -> None:
        if (type(nonce) is not str or _NONCE.fullmatch(nonce) is None
                or not _sha(receipt_sha256)):
            raise ControlledWebProofHeld("Exact nonce and receipt identity required")
        try:
            directory = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY |
                getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise ControlledWebProofHeld("Private nonce directory unavailable") from exc
        try:
            info = os.fstat(directory)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or (info.st_dev, info.st_ino) != self._identity):
                raise ControlledWebProofHeld("Private nonce directory changed")
            record = _canonical({"profile": NONCE_PROFILE,
                "nonce_sha256": hashlib.sha256(nonce.encode("ascii")).hexdigest(),
                "receipt_sha256": receipt_sha256})
            try:
                fd = os.open(hashlib.sha256(nonce.encode("ascii")).hexdigest() +
                    ".json", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory)
            except FileExistsError as exc:
                raise ControlledWebProofHeld("Controlled proof grant replayed") from exc
            with os.fdopen(fd, "wb") as output:
                output.write(record)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory)
        except OSError as exc:
            raise ControlledWebProofHeld("Private nonce ledger write failed") from exc
        finally:
            os.close(directory)

    def consumed_receipt(self, nonce: str) -> str | None:
        """Return the receipt bound to a consumed nonce, rejecting bad records.

        The verifier uses this only to reauthenticate an already-consumed proof
        after a restart. It never makes an unconsumed grant valid and never
        returns owner or verifier evidence.
        """
        if type(nonce) is not str or _NONCE.fullmatch(nonce) is None:
            raise ControlledWebProofHeld("Exact proof nonce required")
        name = hashlib.sha256(nonce.encode("ascii")).hexdigest() + ".json"
        try:
            directory = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY |
                getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise ControlledWebProofHeld("Private nonce directory unavailable") from exc
        try:
            info = os.fstat(directory)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or (info.st_dev, info.st_ino) != self._identity):
                raise ControlledWebProofHeld("Private nonce directory changed")
            try:
                descriptor = os.open(name, os.O_RDONLY |
                    getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise ControlledWebProofHeld("Proof nonce record unavailable") from exc
            try:
                record_info = os.fstat(descriptor)
                if (not stat.S_ISREG(record_info.st_mode)
                        or record_info.st_nlink != 1
                        or record_info.st_uid != os.geteuid()
                        or record_info.st_mode & 0o077
                        or record_info.st_size > 4096):
                    raise ControlledWebProofHeld("Proof nonce record is not private")
                with os.fdopen(descriptor, "rb") as source:
                    descriptor = -1
                    raw = source.read(4097)
                expected_nonce = hashlib.sha256(nonce.encode("ascii")).hexdigest()
                try:
                    decoded = json.loads(raw.decode("ascii"))
                except (UnicodeError, ValueError) as exc:
                    raise ControlledWebProofHeld("Proof nonce record is invalid") from exc
                if (type(decoded) is not dict or set(decoded) != {
                        "profile", "nonce_sha256", "receipt_sha256"}
                        or decoded.get("profile") != NONCE_PROFILE
                        or decoded.get("nonce_sha256") != expected_nonce
                        or not _sha(decoded.get("receipt_sha256"))
                        or _canonical(decoded) != raw):
                    raise ControlledWebProofHeld("Proof nonce record is invalid")
                return decoded["receipt_sha256"]
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
        except OSError as exc:
            raise ControlledWebProofHeld("Proof nonce record could not be read") from exc
        finally:
            os.close(directory)


def _evaluate_controlled_web_proof(
    stage: PlannedStage, scanner_report: dict, binding: CollectionBinding,
    grant: ControlledWebProofGrant, grant_signature: bytes,
    transcript: ControlledWebTranscript, transcript_signature: bytes, *,
    trusted_candidate_binding: TrustedCandidateValueBinding,
    pinned_owner_public_key: bytes, pinned_verifier_public_key: bytes,
    pinned_verifier_id: str, nonce_store: OneUseProofNonceStore,
    now: datetime | None = None,
) -> tuple[IndependentVerificationReceipt, str]:
    """Evaluate signed proof material into one collector receipt.

    Verified means two matching candidate grants of access, a denied invalid
    control, a working owner control, and a separately attested privileged
    impact through a candidate session. Two denied candidate attempts are
    rejected only when both controls are comparable and decisive. Anything
    else is unresolved. Rejected refutes only this candidate's access claim,
    not the security of the target as a whole. This never submits a report or
    performs a network test. The trusted scanner capture must supply a keyed
    commitment for the exact lead value; otherwise no positive or negative
    candidate verdict is available.
    """
    timestamp = _time(now)
    _checked_grant(stage, scanner_report, binding, grant,
                   trusted_candidate_binding, timestamp)
    if (type(nonce_store) is not OneUseProofNonceStore
            or pinned_owner_public_key == pinned_verifier_public_key):
        raise ControlledWebProofHeld("Independent owner and verifier trust required")
    owner_payload = owner_grant_signing_payload(grant)
    _verify_signature(pinned_owner_public_key, grant_signature, owner_payload,
                      role="owner")
    grant_hash = hashlib.sha256(owner_payload).hexdigest()
    _checked_transcript(transcript, grant, grant_hash, pinned_verifier_id,
                        stage, timestamp)
    _verify_signature(pinned_verifier_public_key, transcript_signature,
                      verifier_transcript_signing_payload(transcript),
                      role="verifier")
    first, repeat = transcript.candidate_first, transcript.candidate_repeat
    invalid, owner, impact = (transcript.invalid_control,
                              transcript.owner_control, transcript.impact)
    candidate_value_bound = (
        first is not None and repeat is not None
        and first.input_value_commitment_sha256 ==
            grant.candidate_value_commitment_sha256
        and repeat.input_value_commitment_sha256 ==
            grant.candidate_value_commitment_sha256)
    distinct_controls = (
        invalid is not None and owner is not None
        and invalid.input_value_commitment_sha256 not in {
            grant.candidate_value_commitment_sha256,
            owner.input_value_commitment_sha256}
        and owner.input_value_commitment_sha256 !=
            grant.candidate_value_commitment_sha256)
    comparable_controls = (invalid is not None and owner is not None
                           and candidate_value_bound and distinct_controls
                           and invalid.outcome == "access_denied"
                           and owner.outcome == "access_granted")
    if (first is not None and repeat is not None and comparable_controls
            and first.outcome == repeat.outcome == "access_granted"
            and first.session_id_sha256 != repeat.session_id_sha256
            and owner.session_id_sha256 not in {
                first.session_id_sha256, repeat.session_id_sha256}
            and impact is not None and impact.outcome == "impact_observed"
            and len({first.evidence_sha256, repeat.evidence_sha256,
                     invalid.evidence_sha256, owner.evidence_sha256,
                     impact.evidence_sha256}) == 5):
        decision, basis = "verified", "independent_reproduction"
        positive = _digest({"grant_sha256": grant_hash,
            "first": asdict(first), "repeat": asdict(repeat)})
        negative = _digest({"grant_sha256": grant_hash,
            "invalid_control": asdict(invalid), "owner_control": asdict(owner)})
        impact_hash = _digest({"grant_sha256": grant_hash,
            "impact": asdict(impact)})
    elif (first is not None and repeat is not None and comparable_controls
          and first.outcome == repeat.outcome == "access_denied"):
        decision, basis = "rejected", "negative_control_refutation"
        positive = impact_hash = None
        negative = _digest({"grant_sha256": grant_hash,
            "first": asdict(first), "repeat": asdict(repeat),
            "invalid_control": asdict(invalid), "owner_control": asdict(owner)})
    else:
        decision, basis = "unresolved", "inconclusive"
        positive = negative = impact_hash = None
    attestation = _digest({"profile": TRANSCRIPT_PROFILE,
        "verifier_public_key_sha256": hashlib.sha256(
            pinned_verifier_public_key).hexdigest(),
        "transcript_signature_sha256": hashlib.sha256(
            transcript_signature).hexdigest()})
    receipt = IndependentVerificationReceipt(
        tool_report_id=grant.tool_report_id,
        scanner_receipt_sha256=grant.scanner_receipt_sha256,
        candidate_id=grant.candidate_id, program_id=grant.program_id,
        authorization_id=grant.authorization_id,
        policy_sha256=grant.policy_sha256,
        verifier_id=transcript.verifier_id,
        verifier_attestation_sha256=attestation,
        observed_at=transcript.observed_at, decision=decision, basis=basis,
        positive_evidence_sha256=positive,
        negative_control_sha256=negative,
        impact_evidence_sha256=impact_hash,
        receipt_sha256="0" * 64)
    receipt = replace(receipt,
        receipt_sha256=verification_receipt_digest(receipt))
    return receipt, receipt.receipt_sha256


def decide_controlled_web_proof(
    stage: PlannedStage, scanner_report: dict, binding: CollectionBinding,
    grant: ControlledWebProofGrant, grant_signature: bytes,
    transcript: ControlledWebTranscript, transcript_signature: bytes, *,
    trusted_candidate_binding: TrustedCandidateValueBinding,
    pinned_owner_public_key: bytes, pinned_verifier_public_key: bytes,
    pinned_verifier_id: str, nonce_store: OneUseProofNonceStore,
    now: datetime | None = None,
) -> tuple[IndependentVerificationReceipt, str]:
    """Authenticate one proof and atomically consume its owner-granted nonce."""
    receipt, digest = _evaluate_controlled_web_proof(
        stage, scanner_report, binding, grant, grant_signature, transcript,
        transcript_signature,
        trusted_candidate_binding=trusted_candidate_binding,
        pinned_owner_public_key=pinned_owner_public_key,
        pinned_verifier_public_key=pinned_verifier_public_key,
        pinned_verifier_id=pinned_verifier_id, nonce_store=nonce_store,
        now=now)
    nonce_store.consume(grant.nonce, digest)
    return receipt, digest


def reauthenticate_consumed_controlled_web_proof(
    stage: PlannedStage, scanner_report: dict, binding: CollectionBinding,
    grant: ControlledWebProofGrant, grant_signature: bytes,
    transcript: ControlledWebTranscript, transcript_signature: bytes, *,
    trusted_candidate_binding: TrustedCandidateValueBinding,
    pinned_owner_public_key: bytes, pinned_verifier_public_key: bytes,
    pinned_verifier_id: str, nonce_store: OneUseProofNonceStore,
    now: datetime | None = None,
) -> tuple[IndependentVerificationReceipt, str]:
    """Recheck signed proof material against its already-consumed nonce.

    This is the restart-safe read path used by the verifier. It cannot mint a
    new proof: a matching durable nonce record must already exist.
    """
    receipt, digest = _evaluate_controlled_web_proof(
        stage, scanner_report, binding, grant, grant_signature, transcript,
        transcript_signature,
        trusted_candidate_binding=trusted_candidate_binding,
        pinned_owner_public_key=pinned_owner_public_key,
        pinned_verifier_public_key=pinned_verifier_public_key,
        pinned_verifier_id=pinned_verifier_id, nonce_store=nonce_store,
        now=now)
    if nonce_store.consumed_receipt(grant.nonce) != digest:
        raise ControlledWebProofHeld("Controlled proof has no matching consumed nonce")
    return receipt, digest


def controlled_web_evidence_preimages(
    grant: ControlledWebProofGrant, transcript: ControlledWebTranscript,
    receipt: IndependentVerificationReceipt,
) -> tuple[bytes, bytes, bytes] | None:
    """Rebuild redacted report evidence from the signed transcript.

    The payloads contain only the approved grant identity and redacted
    observations. Their hashes must match the already-issued independent
    receipt. No request or response bodies, credential values, or session
    tokens are included.
    """
    if (type(grant) is not ControlledWebProofGrant
            or type(transcript) is not ControlledWebTranscript
            or type(receipt) is not IndependentVerificationReceipt):
        raise ControlledWebProofHeld("Typed signed proof evidence required")
    if receipt.decision != "verified":
        return None
    first, repeat = transcript.candidate_first, transcript.candidate_repeat
    invalid, owner, impact = (transcript.invalid_control,
                              transcript.owner_control, transcript.impact)
    if any(type(row) is not ControlledWebObservation for row in (
            first, repeat, invalid, owner, impact)):
        raise ControlledWebProofHeld("Complete signed evidence transcript required")
    grant_hash = hashlib.sha256(owner_grant_signing_payload(grant)).hexdigest()
    values = (
        {"grant_sha256": grant_hash,
         "first": asdict(first), "repeat": asdict(repeat)},
        {"grant_sha256": grant_hash,
         "invalid_control": asdict(invalid), "owner_control": asdict(owner)},
        {"grant_sha256": grant_hash, "impact": asdict(impact)},
    )
    try:
        payloads = tuple(_canonical(value) for value in values)
    except ControlledWebProofHeld:
        raise
    expected = (receipt.positive_evidence_sha256,
                receipt.negative_control_sha256,
                receipt.impact_evidence_sha256)
    if any(type(content) is not bytes or not _sha(digest)
           or hashlib.sha256(content).hexdigest() != digest
           for content, digest in zip(payloads, expected)):
        raise ControlledWebProofHeld("Signed report evidence differs from verdict")
    return payloads
