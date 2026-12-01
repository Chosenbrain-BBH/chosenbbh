"""Private, signed provenance for independently checked source-suite leads.

Only an independently operated verifier may hold the Ed25519 private key. The
scanner/model can provide candidates, but neither can mint a trusted digest.
The caller must obtain the pinned public key and the candidate from separately
trusted configuration and an integrity-checked source receipt, respectively.
Evidence preimages are checked at ingestion and never persisted here. This
store authenticates the verifier's assertion; it does not itself reproduce a
vulnerability or authorize a report or submission.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, fields
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Mapping

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .scanner_source_verifier import SourceIndependentProof, source_proof_digest


PROFILE = "signed_source_proof_store_v1"
EVIDENCE_PROFILE = "signed_source_proof_store_v2_encrypted_evidence"
MAX_RECORD_BYTES = 320 * 1024
MAX_PREIMAGE_BYTES = 64 * 1024
MAX_LIFETIME_SECONDS = 24 * 60 * 60
_SIGNING_PREFIX = b"chosenbbh.signed-source-proof.v1\n"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_TOOLS = frozenset({"semgrep", "gitleaks", "trivy", "checkov"})
_BASIS = {
    "verified": ("independent_reproduction", (True, True, True)),
    "rejected": ("negative_control_refutation", (False, True, False)),
    "unresolved": ("inconclusive", (False, False, False)),
}
_RECORD_FIELDS = frozenset({
    "profile", "proof", "signature_ed25519_hex", "preimages_checked_at",
    "record_sha256",
})
_RECORD_FIELDS_WITH_EVIDENCE = _RECORD_FIELDS | {"evidence_envelope"}
_EVIDENCE_ENVELOPE_FIELDS = frozenset({"nonce", "ciphertext"})
_PROOF_FIELDS = frozenset(field.name for field in fields(SourceIndependentProof))


class SourceProofHeld(ValueError):
    """A source proof, signer, evidence preimage, or private receipt failed closed."""


def _canonical(value: object) -> bytes:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise SourceProofHeld("Canonical source proof required") from exc
    if len(raw) > MAX_RECORD_BYTES:
        raise SourceProofHeld("Source proof exceeds storage bound")
    return raw


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha(value: object) -> str:
    if type(value) is not str or _SHA.fullmatch(value) is None:
        raise SourceProofHeld("Exact lowercase SHA-256 identity required")
    return value


def _id(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise SourceProofHeld("Exact bounded identity required")
    return value


def _current(now: datetime | None) -> int:
    value = datetime.now(timezone.utc) if now is None else now
    if (not isinstance(value, datetime) or value.tzinfo is None
            or value.utcoffset() is None):
        raise SourceProofHeld("Timezone-aware time required")
    return int(value.timestamp())


def _checked_proof(proof: SourceIndependentProof, *, candidate: Mapping[str, object],
                   pinned_verifier_id: str, now: int) -> None:
    if type(proof) is not SourceIndependentProof or not isinstance(candidate, Mapping):
        raise SourceProofHeld("Typed proof and checked candidate required")
    for value in (proof.owner_id, proof.program_id, proof.authorization_id,
                  proof.source_job_id, proof.source_approval_id, proof.verifier_id):
        _id(value)
    for value in (proof.policy_sha256, proof.source_manifest_sha256,
                  proof.parent_receipt_sha256, proof.tool_report_id,
                  proof.scanner_report_sha256, proof.candidate_id,
                  proof.observation_id, proof.file_content_sha256,
                  proof.verifier_attestation_sha256, proof.receipt_sha256):
        _sha(value)
    for value in (proof.positive_evidence_sha256,
                  proof.negative_control_sha256, proof.impact_evidence_sha256):
        if value is not None:
            _sha(value)
    expected = _BASIS.get(proof.decision) if type(proof.decision) is str else None
    if (proof.verifier_id != pinned_verifier_id
            or proof.verifier_id == proof.tool
            or type(proof.tool) is not str
            or proof.tool not in _TOOLS
            or expected is None or proof.basis != expected[0]
            or tuple(value is not None for value in (
                proof.positive_evidence_sha256,
                proof.negative_control_sha256,
                proof.impact_evidence_sha256)) != expected[1]
            or type(proof.observed_at) is not int
            or type(proof.expires_at) is not int
            or not 0 < proof.observed_at <= now < proof.expires_at
            or proof.expires_at - proof.observed_at > MAX_LIFETIME_SECONDS
            or proof.receipt_sha256 != source_proof_digest(proof)):
        raise SourceProofHeld("Signed source proof is incomplete or expired")
    if (proof.decision == "verified" and len({
            proof.positive_evidence_sha256,
            proof.negative_control_sha256,
            proof.impact_evidence_sha256}) != 3):
        raise SourceProofHeld("Independent evidence roles must differ")
    expected_fields = {
        "owner_id": proof.owner_id,
        "program_id": proof.program_id,
        "policy_sha256": proof.policy_sha256,
        "source_manifest_sha256": proof.source_manifest_sha256,
        "tool": proof.tool,
        "tool_report_id": proof.tool_report_id,
        "report_sha256": proof.scanner_report_sha256,
        "candidate_id": proof.candidate_id,
        "observation_id": proof.observation_id,
        "source_sha256": proof.file_content_sha256,
    }
    if any(candidate.get(name) != value for name, value in expected_fields.items()):
        raise SourceProofHeld("Signed proof differs from exact scanner candidate")


def source_proof_signing_payload(proof: SourceIndependentProof) -> bytes:
    """Domain-separated bytes that an *independent* runner signs externally."""
    if type(proof) is not SourceIndependentProof:
        raise SourceProofHeld("Typed source proof required")
    return _SIGNING_PREFIX + _canonical(asdict(proof))


def _checked_preimage(value: bytes | None, digest: str | None) -> None:
    if digest is None:
        if value is not None:
            raise SourceProofHeld("Unexpected evidence preimage")
        return
    if (type(value) is not bytes or not 1 <= len(value) <= MAX_PREIMAGE_BYTES
            or hashlib.sha256(value).hexdigest() != digest):
        raise SourceProofHeld("Evidence preimage differs from signed proof")


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise SourceProofHeld("Duplicate signed proof field")
        result[key] = value
    return result


def _pack_evidence(*parts: bytes) -> bytes:
    if len(parts) != 3:
        raise SourceProofHeld("Exact verifier evidence triplet required")
    payload = bytearray(b"SPRE1")
    for part in parts:
        if type(part) is not bytes or not 1 <= len(part) <= MAX_PREIMAGE_BYTES:
            raise SourceProofHeld("Bounded verifier evidence required")
        payload.extend(len(part).to_bytes(4, "big"))
        payload.extend(part)
    return bytes(payload)


def _unpack_evidence(payload: bytes) -> tuple[bytes, bytes, bytes]:
    if type(payload) is not bytes or not payload.startswith(b"SPRE1"):
        raise SourceProofHeld("Encrypted verifier evidence format invalid")
    cursor = 5
    parts = []
    for _ in range(3):
        if cursor + 4 > len(payload):
            raise SourceProofHeld("Encrypted verifier evidence truncated")
        size = int.from_bytes(payload[cursor:cursor + 4], "big")
        cursor += 4
        if not 1 <= size <= MAX_PREIMAGE_BYTES or cursor + size > len(payload):
            raise SourceProofHeld("Encrypted verifier evidence size invalid")
        parts.append(payload[cursor:cursor + size])
        cursor += size
    if cursor != len(payload):
        raise SourceProofHeld("Encrypted verifier evidence has trailing bytes")
    return tuple(parts)


class SourceProofStore:
    """One owner-private, non-replayable signed receipt per source candidate."""

    def __init__(self, private_root: Path, *, pinned_verifier_id: str,
                 pinned_public_key: bytes):
        _id(pinned_verifier_id)
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or private_root.is_symlink()):
            raise SourceProofHeld("Absolute private proof root required")
        try:
            if private_root.resolve(strict=True) != private_root:
                raise SourceProofHeld("Unchanged private proof root required")
            info = private_root.lstat()
        except OSError as exc:
            raise SourceProofHeld("Private proof root unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise SourceProofHeld("Owner-private proof directory required")
        if type(pinned_public_key) is not bytes or len(pinned_public_key) != 32:
            raise SourceProofHeld("Pinned Ed25519 public key required")
        try:
            self._public_key = Ed25519PublicKey.from_public_bytes(pinned_public_key)
        except ValueError as exc:
            raise SourceProofHeld("Pinned Ed25519 public key invalid") from exc
        self.private_root = private_root
        self.pinned_verifier_id = pinned_verifier_id
        self._root_identity = (info.st_dev, info.st_ino)

    def _directory(self) -> int:
        try:
            fd = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY |
                         getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise SourceProofHeld("Private proof directory unavailable") from exc
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != self._root_identity):
            os.close(fd)
            raise SourceProofHeld("Private proof directory changed")
        return fd

    def _verify_signature(self, proof: SourceIndependentProof,
                          signature: bytes) -> None:
        if type(signature) is not bytes or len(signature) != 64:
            raise SourceProofHeld("Independent Ed25519 signature required")
        try:
            self._public_key.verify(signature, source_proof_signing_payload(proof))
        except InvalidSignature as exc:
            raise SourceProofHeld("Independent source proof signature invalid") from exc

    def save(self, proof: SourceIndependentProof, signature: bytes, *,
             candidate: Mapping[str, object], verifier_attestation: bytes,
             positive_evidence: bytes | None = None,
             negative_control: bytes | None = None,
             impact_evidence: bytes | None = None,
             evidence_key: bytes | None = None,
             now: datetime | None = None) -> dict:
        """Verify a signed proof; optionally retain verified evidence encrypted.

        Evidence is hash-only by default. Supplying a per-operation AES-256-GCM
        key stores the three verified evidence preimages in the same immutable
        owner-private record, bound to the signed proof and its expiry. The key
        is never retained by this store.
        """
        timestamp = _current(now)
        _checked_proof(proof, candidate=candidate,
                       pinned_verifier_id=self.pinned_verifier_id, now=timestamp)
        _checked_preimage(verifier_attestation,
                          proof.verifier_attestation_sha256)
        _checked_preimage(positive_evidence, proof.positive_evidence_sha256)
        _checked_preimage(negative_control, proof.negative_control_sha256)
        _checked_preimage(impact_evidence, proof.impact_evidence_sha256)
        self._verify_signature(proof, signature)
        if evidence_key is not None and (
                type(evidence_key) is not bytes or len(evidence_key) != 32
                or proof.decision != "verified"
                or positive_evidence is None or negative_control is None
                or impact_evidence is None):
            raise SourceProofHeld(
                "Encrypted evidence requires a verified proof and AES-256 key")
        record = {
            "profile": (EVIDENCE_PROFILE if evidence_key is not None else PROFILE),
            "proof": asdict(proof),
            "signature_ed25519_hex": signature.hex(),
            "preimages_checked_at": timestamp,
        }
        if evidence_key is not None:
            nonce = os.urandom(12)
            aad = (b"chosenbbh.source-proof-evidence.v1\n"
                   + source_proof_signing_payload(proof))
            ciphertext = AESGCM(evidence_key).encrypt(nonce,
                _pack_evidence(positive_evidence, negative_control,
                               impact_evidence), aad)
            record["evidence_envelope"] = {
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            }
        record["record_sha256"] = _digest(record)
        payload = _canonical(record)
        directory = self._directory()
        try:
            try:
                fd = os.open(proof.candidate_id + ".json", os.O_WRONLY |
                    os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600, dir_fd=directory)
            except FileExistsError as exc:
                raise SourceProofHeld("Source proof replay or duplicate") from exc
            with os.fdopen(fd, "wb") as output:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.fsync(directory)
        except OSError as exc:
            raise SourceProofHeld("Private source proof write failed") from exc
        finally:
            os.close(directory)
        return {"candidate_id": proof.candidate_id,
                "receipt_sha256": proof.receipt_sha256,
                "expires_at": proof.expires_at}

    def _read_record(self, candidate_id: str, timestamp: int) -> dict:
        directory = self._directory()
        try:
            try:
                fd = os.open(candidate_id + ".json", os.O_RDONLY |
                    getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            except OSError as exc:
                raise SourceProofHeld("Signed source proof unavailable") from exc
            try:
                before = os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode)
                        or before.st_uid != os.geteuid()
                        or before.st_nlink != 1 or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_RECORD_BYTES):
                    raise SourceProofHeld("Saved source proof is not private")
                raw = os.read(fd, MAX_RECORD_BYTES + 1)
                after = os.fstat(fd)
                if (len(raw) != before.st_size or
                        (before.st_dev, before.st_ino, before.st_size,
                         before.st_mtime_ns, before.st_ctime_ns) !=
                        (after.st_dev, after.st_ino, after.st_size,
                         after.st_mtime_ns, after.st_ctime_ns)):
                    raise SourceProofHeld("Saved source proof changed")
            finally:
                os.close(fd)
        finally:
            os.close(directory)
        try:
            record = json.loads(raw.decode("ascii"),
                                object_pairs_hook=_unique_pairs)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise SourceProofHeld("Saved source proof malformed") from exc
        profile = record.get("profile") if type(record) is dict else None
        expected_fields = (_RECORD_FIELDS if profile == PROFILE else
            _RECORD_FIELDS_WITH_EVIDENCE
            if profile == EVIDENCE_PROFILE else frozenset())
        if (type(record) is not dict or set(record) != expected_fields
                or type(record["proof"]) is not dict
                or set(record["proof"]) != _PROOF_FIELDS
                or type(record["preimages_checked_at"]) is not int
                or not 0 < record["preimages_checked_at"] <= timestamp
                or type(record["record_sha256"]) is not str
                or record["record_sha256"] != _digest({
                    key: value for key, value in record.items()
                    if key != "record_sha256"})
                or _canonical(record) != raw):
            raise SourceProofHeld("Saved source proof integrity differs")
        if profile == EVIDENCE_PROFILE:
            envelope = record["evidence_envelope"]
            if (type(envelope) is not dict
                    or set(envelope) != _EVIDENCE_ENVELOPE_FIELDS
                    or type(envelope["nonce"]) is not str
                    or type(envelope["ciphertext"]) is not str):
                raise SourceProofHeld("Encrypted evidence envelope is malformed")
        return record

    def load_authenticated(self, candidate_id: str, *,
                           candidate: Mapping[str, object],
                           now: datetime | None = None
                           ) -> tuple[SourceIndependentProof, str]:
        """Return only a current signed proof and its authenticated digest."""
        _sha(candidate_id)
        timestamp = _current(now)
        record = self._read_record(candidate_id, timestamp)
        try:
            proof = SourceIndependentProof(**record["proof"])
            signature = bytes.fromhex(record["signature_ed25519_hex"])
        except (TypeError, ValueError) as exc:
            raise SourceProofHeld("Saved source proof fields invalid") from exc
        _checked_proof(proof, candidate=candidate,
                       pinned_verifier_id=self.pinned_verifier_id, now=timestamp)
        if (proof.candidate_id != candidate_id
                or not proof.observed_at <= record["preimages_checked_at"]):
            raise SourceProofHeld("Saved proof identity or receipt time differs")
        self._verify_signature(proof, signature)
        return proof, proof.receipt_sha256

    def load_evidence_preimages(self, candidate_id: str, *,
                                candidate: Mapping[str, object],
                                evidence_key: bytes,
                                now: datetime | None = None
                                ) -> tuple[bytes, bytes, bytes]:
        """Decrypt only the evidence for a currently signed verified proof.

        Callers must still authenticate the program policy and exact scanner
        crosswalk. The decryption key is per-operation and is not retained.
        """
        if type(evidence_key) is not bytes or len(evidence_key) != 32:
            raise SourceProofHeld("Per-operation AES-256 evidence key required")
        proof, digest = self.load_authenticated(candidate_id,
            candidate=candidate, now=now)
        if proof.decision != "verified":
            raise SourceProofHeld("Only verified proof evidence can be restored")
        timestamp = _current(now)
        record = self._read_record(candidate_id, timestamp)
        if (record["profile"] != EVIDENCE_PROFILE
                or record["proof"] != asdict(proof)):
            raise SourceProofHeld("Encrypted verifier evidence unavailable")
        envelope = record["evidence_envelope"]
        try:
            nonce = base64.b64decode(envelope["nonce"], validate=True)
            ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
            if len(nonce) != 12 or not 16 <= len(ciphertext) <= 3 * MAX_PREIMAGE_BYTES + 64:
                raise SourceProofHeld("Encrypted verifier evidence size invalid")
            aad = (b"chosenbbh.source-proof-evidence.v1\n"
                   + source_proof_signing_payload(proof))
            plaintext = AESGCM(evidence_key).decrypt(nonce, ciphertext, aad)
        except (ValueError, TypeError, InvalidTag) as exc:
            raise SourceProofHeld("Encrypted verifier evidence authentication failed") from exc
        positive, negative, impact = _unpack_evidence(plaintext)
        for content, expected in zip((positive, negative, impact), (
                proof.positive_evidence_sha256,
                proof.negative_control_sha256,
                proof.impact_evidence_sha256)):
            if hashlib.sha256(content).hexdigest() != expected:
                raise SourceProofHeld("Restored evidence differs from signed proof")
        latest, latest_digest = self.load_authenticated(candidate_id,
            candidate=candidate, now=now)
        if latest != proof or latest_digest != digest:
            raise SourceProofHeld("Signed source proof changed during evidence read")
        return positive, negative, impact

    def authenticated_digest(self, proof: SourceIndependentProof, *,
                             candidate: Mapping[str, object],
                             now: datetime | None = None) -> str:
        """Authenticate a claimed proof digest before passing it to the bridge."""
        if type(proof) is not SourceIndependentProof:
            raise SourceProofHeld("Typed source proof required")
        saved, digest = self.load_authenticated(proof.candidate_id,
                                                candidate=candidate, now=now)
        if saved != proof:
            raise SourceProofHeld("Claimed proof differs from saved signed proof")
        return digest
