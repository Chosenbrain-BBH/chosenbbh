"""Owner-private, short-lived native scanner evidence for an offline verifier.

This store does not run a scanner or decide that a suspected finding is a bug.
The caller must independently establish the current authorization/retention
lease and the saved scanner receipt before creating a binding. A separate,
trusted verifier must be admitted by the caller before native bytes are read.
The AES-256-GCM key is passed per operation and is never saved here.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


MAX_NATIVE_REPORT_BYTES = 8 * 1024 * 1024
MAX_RETENTION_SECONDS = 24 * 60 * 60
MAX_ENVELOPE_BYTES = 12 * 1024 * 1024
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_TOOL = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_FILENAME = re.compile(r"([1-9][0-9]{0,15})-([0-9a-f]{64})\.nve\Z")


class NativeEvidenceDenied(ValueError):
    """The evidence, private store, verifier admission, or retention differs."""


@dataclass(frozen=True)
class NativeEvidenceBinding:
    """Exact identity for one candidate in one completed tool report.

    Hashes must come from a separately checked scanner receipt. One native
    report may contain several candidates, each with its own encrypted slot.
    """

    owner_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    tool_id: str
    tool_report_id: str
    scanner_receipt_sha256: str
    candidate_id: str
    native_report_sha256: str
    expires_at: int


@dataclass(frozen=True)
class NativeEvidenceLease:
    """Trusted current authority and its narrower approved retention bound."""

    owner_id: str
    program_id: str
    authorization_id: str
    policy_sha256: str
    expires_at: int
    retention_until: int


@dataclass(frozen=True)
class NativeEvidenceReceipt:
    """Redacted persistence identity; contains no key or native scanner data."""

    identity_sha256: str
    envelope_sha256: str
    native_report_sha256: str
    plaintext_bytes: int
    expires_at: int


def _json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _clock(now: int | None) -> int:
    moment = int(time.time()) if now is None else now
    if type(moment) is not int or not 0 <= moment <= 2**53:
        raise NativeEvidenceDenied("Bounded evidence clock required")
    return moment


def _check_key(key: bytes) -> None:
    if type(key) is not bytes or len(key) != 32:
        raise NativeEvidenceDenied("Caller-held AES-256-GCM key required")


def _check_binding(binding: NativeEvidenceBinding,
                   lease: NativeEvidenceLease, now: int) -> str:
    if type(binding) is not NativeEvidenceBinding or type(lease) is not NativeEvidenceLease:
        raise NativeEvidenceDenied("Exact evidence binding and trusted lease required")
    for value in (binding.owner_id, binding.program_id, binding.authorization_id,
                  lease.owner_id, lease.program_id, lease.authorization_id):
        if type(value) is not str or _ID.fullmatch(value) is None:
            raise NativeEvidenceDenied("Evidence identity is invalid")
    if type(binding.tool_id) is not str or _TOOL.fullmatch(binding.tool_id) is None:
        raise NativeEvidenceDenied("Exact tool identity required")
    for value in (binding.policy_sha256, binding.tool_report_id,
                  binding.scanner_receipt_sha256, binding.candidate_id,
                  binding.native_report_sha256, lease.policy_sha256):
        if type(value) is not str or _HEX.fullmatch(value) is None:
            raise NativeEvidenceDenied("Lowercase SHA-256 identities required")
    if (binding.owner_id != lease.owner_id
            or binding.program_id != lease.program_id
            or binding.authorization_id != lease.authorization_id
            or binding.policy_sha256 != lease.policy_sha256
            or type(binding.expires_at) is not int
            or type(lease.expires_at) is not int
            or type(lease.retention_until) is not int
            or not now < binding.expires_at <= lease.expires_at
            or binding.expires_at > lease.retention_until
            or binding.expires_at > now + MAX_RETENTION_SECONDS):
        raise NativeEvidenceDenied("Current exact authority and retention required")
    return _sha(_json({"version": 1, "binding": asdict(binding)}))


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise NativeEvidenceDenied("Evidence envelope has duplicate fields")
        result[key] = value
    return result


class NativeEvidenceStore:
    """Write-once encrypted slots; native bytes are readable only by a verifier.

    The root must already be an absolute, owner-owned 0700 directory. The
    verifier callback is supplied by a separate trusted authority; a caller
    cannot establish independence by merely choosing a verifier name.
    """

    def __init__(self, root: Path):
        if not isinstance(root, Path) or not root.is_absolute() or root.is_symlink():
            raise NativeEvidenceDenied("Absolute owner-private evidence root required")
        try:
            info = root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or root.resolve(strict=True) != root):
                raise NativeEvidenceDenied("Owner-private evidence root required")
        except OSError as exc:
            raise NativeEvidenceDenied("Owner-private evidence root unavailable") from exc
        self.root = root
        self._root_identity = (info.st_dev, info.st_ino)

    def _directory(self) -> int:
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY |
                         getattr(os, "O_NOFOLLOW", 0))
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or (info.st_dev, info.st_ino) != self._root_identity):
                os.close(fd)
                raise NativeEvidenceDenied("Private evidence directory changed")
            return fd
        except OSError as exc:
            raise NativeEvidenceDenied("Private evidence directory unavailable") from exc

    @staticmethod
    def _name(binding: NativeEvidenceBinding, identity: str) -> str:
        return f"{binding.expires_at}-{identity}.nve"

    @staticmethod
    def _private_regular(fd: int, *, max_size: int | None = None) -> os.stat_result:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or max_size is not None and not 1 <= info.st_size <= max_size):
            raise NativeEvidenceDenied("Native evidence file is not owner-private")
        return info

    def put(self, binding: NativeEvidenceBinding, native_report: bytes, *,
            key: bytes, lease: NativeEvidenceLease,
            now: int | None = None) -> NativeEvidenceReceipt:
        """Encrypt one bounded report in a new immutable identity slot."""
        current = _clock(now)
        _check_key(key)
        identity = _check_binding(binding, lease, current)
        if (type(native_report) is not bytes
                or not 1 <= len(native_report) <= MAX_NATIVE_REPORT_BYTES
                or _sha(native_report) != binding.native_report_sha256):
            raise NativeEvidenceDenied("Exact bounded native report required")
        header = {"version": 1, "binding": asdict(binding),
                  "identity_sha256": identity, "created_at": current,
                  "plaintext_bytes": len(native_report),
                  "nonce": base64.b64encode(os.urandom(12)).decode("ascii")}
        aad = _json(header)
        nonce = base64.b64decode(header["nonce"], validate=True)
        ciphertext = AESGCM(key).encrypt(nonce, native_report, aad)
        envelope = _json({"header": header,
                          "ciphertext": base64.b64encode(ciphertext).decode("ascii")})
        if len(envelope) > MAX_ENVELOPE_BYTES:
            raise NativeEvidenceDenied("Native evidence envelope exceeds bound")
        receipt = NativeEvidenceReceipt(identity, _sha(envelope),
                                        binding.native_report_sha256,
                                        len(native_report), binding.expires_at)
        directory_fd = self._directory()
        fd = None
        try:
            fd = os.open(self._name(binding, identity),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0), 0o600,
                         dir_fd=directory_fd)
            self._private_regular(fd)
            view = memoryview(envelope)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise NativeEvidenceDenied("Native evidence write incomplete")
                view = view[written:]
            os.fsync(fd)
            os.fsync(directory_fd)
        except FileExistsError as exc:
            raise NativeEvidenceDenied("Native evidence identity already used") from exc
        except OSError as exc:
            # A partial file remains reserved; reusing the identity would
            # silently turn an uncertain write into a different observation.
            raise NativeEvidenceDenied("Native evidence write unavailable") from exc
        finally:
            if fd is not None:
                os.close(fd)
            os.close(directory_fd)
        return receipt

    def read_for_verifier(
        self, binding: NativeEvidenceBinding, receipt: NativeEvidenceReceipt, *,
        key: bytes, lease: NativeEvidenceLease, verifier_id: str,
        authorize_verifier: Callable[[NativeEvidenceBinding, str], bool],
        now: int | None = None,
    ) -> bytes:
        """Return native bytes only after exact storage and verifier checks.

        The trusted callback must authenticate the separate verifier's origin,
        tool access and current authorization; this store does not mint that
        authority. No native bytes are included in errors or receipts.
        """
        current = _clock(now)
        _check_key(key)
        identity = _check_binding(binding, lease, current)
        if (type(receipt) is not NativeEvidenceReceipt
                or receipt.identity_sha256 != identity
                or receipt.native_report_sha256 != binding.native_report_sha256
                or receipt.expires_at != binding.expires_at
                or type(receipt.plaintext_bytes) is not int
                or not 1 <= receipt.plaintext_bytes <= MAX_NATIVE_REPORT_BYTES
                or type(receipt.envelope_sha256) is not str
                or _HEX.fullmatch(receipt.envelope_sha256) is None):
            raise NativeEvidenceDenied("Exact evidence receipt required")
        if (type(verifier_id) is not str or _ID.fullmatch(verifier_id) is None
                or verifier_id == binding.tool_id
                or not callable(authorize_verifier)):
            raise NativeEvidenceDenied("Separate verifier admission required")
        try:
            authorized = authorize_verifier(binding, verifier_id)
        except Exception as exc:
            raise NativeEvidenceDenied("Separate verifier admission unavailable") from exc
        if authorized is not True:
            raise NativeEvidenceDenied("Separate verifier admission denied")
        directory_fd = self._directory()
        try:
            fd = os.open(self._name(binding, identity), os.O_RDONLY |
                         getattr(os, "O_NOFOLLOW", 0), dir_fd=directory_fd)
            try:
                before = self._private_regular(fd, max_size=MAX_ENVELOPE_BYTES)
                envelope = os.read(fd, MAX_ENVELOPE_BYTES + 1)
                after = self._private_regular(fd, max_size=MAX_ENVELOPE_BYTES)
                if (len(envelope) != before.st_size or before.st_ino != after.st_ino
                        or before.st_size != after.st_size
                        or before.st_mtime_ns != after.st_mtime_ns
                        or _sha(envelope) != receipt.envelope_sha256):
                    raise NativeEvidenceDenied("Native evidence changed")
            finally:
                os.close(fd)
        except OSError as exc:
            raise NativeEvidenceDenied("Native evidence unavailable") from exc
        finally:
            os.close(directory_fd)
        try:
            value = json.loads(envelope.decode("ascii"),
                               object_pairs_hook=_unique_pairs)
            if type(value) is not dict or set(value) != {"header", "ciphertext"}:
                raise NativeEvidenceDenied("Evidence envelope is invalid")
            header = value["header"]
            if (type(header) is not dict
                    or set(header) != {"version", "binding", "identity_sha256",
                                          "created_at", "plaintext_bytes", "nonce"}
                    or type(header["version"]) is not int or header["version"] != 1
                    or header["binding"] != asdict(binding)
                    or header["identity_sha256"] != identity
                    or type(header["created_at"]) is not int
                    or not 0 <= header["created_at"] <= current < binding.expires_at
                    or binding.expires_at > header["created_at"] + MAX_RETENTION_SECONDS
                    or header["plaintext_bytes"] != receipt.plaintext_bytes
                    or type(value["ciphertext"]) is not str
                    or type(header["nonce"]) is not str
                    or _json(value) != envelope):
                raise NativeEvidenceDenied("Evidence envelope binding differs")
            nonce = base64.b64decode(header["nonce"], validate=True)
            ciphertext = base64.b64decode(value["ciphertext"], validate=True)
            if (len(nonce) != 12 or len(ciphertext) != receipt.plaintext_bytes + 16
                    or base64.b64encode(nonce).decode("ascii") != header["nonce"]
                    or base64.b64encode(ciphertext).decode("ascii") != value["ciphertext"]):
                raise NativeEvidenceDenied("Evidence envelope encoding differs")
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, _json(header))
            if (len(plaintext) != receipt.plaintext_bytes
                    or _sha(plaintext) != binding.native_report_sha256):
                raise NativeEvidenceDenied("Native report integrity differs")
            return plaintext
        except (InvalidTag, ValueError, TypeError, KeyError, UnicodeError,
                OverflowError) as exc:
            raise NativeEvidenceDenied("Native evidence authentication failed") from exc

    def discard_rejected(
        self, binding: NativeEvidenceBinding, receipt: NativeEvidenceReceipt, *,
        lease: NativeEvidenceLease, now: int | None = None,
    ) -> bool:
        """Unlink one exact encrypted payload after an authenticated refutation.

        The caller must first authenticate the corresponding independent
        rejected-verdict receipt and resolve this exact pointer. Missing bytes
        are treated as an idempotent prior deletion; changed or mismatched
        bytes are held. This removes the encrypted file logically; physical
        erasure is filesystem-dependent.
        """
        current = _clock(now)
        identity = _check_binding(binding, lease, current)
        if (type(receipt) is not NativeEvidenceReceipt
                or receipt.identity_sha256 != identity
                or receipt.native_report_sha256 != binding.native_report_sha256
                or receipt.expires_at != binding.expires_at
                or type(receipt.plaintext_bytes) is not int
                or not 1 <= receipt.plaintext_bytes <= MAX_NATIVE_REPORT_BYTES
                or type(receipt.envelope_sha256) is not str
                or _HEX.fullmatch(receipt.envelope_sha256) is None):
            raise NativeEvidenceDenied("Exact rejected-evidence pointer required")
        directory_fd = self._directory()
        try:
            name = self._name(binding, identity)
            try:
                fd = os.open(name, os.O_RDONLY |
                    getattr(os, "O_NOFOLLOW", 0), dir_fd=directory_fd)
            except FileNotFoundError:
                return True
            try:
                before = self._private_regular(fd, max_size=MAX_ENVELOPE_BYTES)
                envelope = os.read(fd, MAX_ENVELOPE_BYTES + 1)
                after = self._private_regular(fd, max_size=MAX_ENVELOPE_BYTES)
                if (len(envelope) != before.st_size
                        or (before.st_dev, before.st_ino, before.st_size,
                            before.st_mtime_ns, before.st_ctime_ns) !=
                           (after.st_dev, after.st_ino, after.st_size,
                            after.st_mtime_ns, after.st_ctime_ns)
                        or _sha(envelope) != receipt.envelope_sha256):
                    raise NativeEvidenceDenied("Rejected evidence file changed")
                try:
                    value = json.loads(envelope.decode("ascii"),
                                       object_pairs_hook=_unique_pairs)
                    header = value.get("header") if type(value) is dict else None
                except (UnicodeError, ValueError, TypeError) as exc:
                    raise NativeEvidenceDenied(
                        "Rejected evidence envelope is invalid") from exc
                if (type(value) is not dict
                        or set(value) != {"header", "ciphertext"}
                        or type(header) is not dict
                        or set(header) != {"version", "binding", "identity_sha256",
                                           "created_at", "plaintext_bytes", "nonce"}
                        or header.get("version") != 1
                        or header.get("binding") != asdict(binding)
                        or header.get("identity_sha256") != identity
                        or header.get("plaintext_bytes") != receipt.plaintext_bytes
                        or _json(value) != envelope):
                    raise NativeEvidenceDenied("Rejected evidence envelope binding differs")
                current_info = os.stat(name, dir_fd=directory_fd,
                                       follow_symlinks=False)
                if (before.st_dev, before.st_ino) != (
                        current_info.st_dev, current_info.st_ino):
                    raise NativeEvidenceDenied("Rejected evidence slot changed")
                os.unlink(name, dir_fd=directory_fd)
                os.fsync(directory_fd)
                return True
            finally:
                os.close(fd)
        except OSError as exc:
            raise NativeEvidenceDenied("Rejected evidence deletion failed") from exc
        finally:
            os.close(directory_fd)

    def cleanup_expired(self, *, now: int | None = None, limit: int = 100) -> int:
        """Delete bounded expired slots by filename deadline, without a key.

        This assumes the owner-private directory itself is trustworthy. It
        deliberately ignores unrelated files and refuses unsafe matched files.
        """
        current = _clock(now)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise NativeEvidenceDenied("Bounded cleanup limit required")
        directory_fd = self._directory()
        removed = 0
        try:
            for name in sorted(os.listdir(directory_fd)):
                match = _FILENAME.fullmatch(name)
                if match is None or int(match[1]) > current:
                    continue
                try:
                    fd = os.open(name, os.O_RDONLY |
                                 getattr(os, "O_NOFOLLOW", 0), dir_fd=directory_fd)
                    try:
                        info = self._private_regular(fd)
                        current_info = os.stat(name, dir_fd=directory_fd,
                                               follow_symlinks=False)
                        if (info.st_ino != current_info.st_ino
                                or info.st_dev != current_info.st_dev):
                            raise NativeEvidenceDenied("Expired evidence slot changed")
                        os.unlink(name, dir_fd=directory_fd)
                        removed += 1
                    finally:
                        os.close(fd)
                except OSError as exc:
                    raise NativeEvidenceDenied("Expired evidence cleanup unavailable") from exc
                if removed >= limit:
                    break
            if removed:
                os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return removed
