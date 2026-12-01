"""Offline runtime bridge to separately produced controlled-web proofs.

This reader never runs a verifier, signs a verdict, or contacts a target.
Readiness means the adapter is wired, not that independent reproduction ran.
Captured-page leads have no proof route and remain unresolved. Raw evidence
remains in the encrypted native handoff; this bridge retains only its digest.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .owned_controlled_web_proof import (
    ControlledWebProofGrant, ControlledWebTranscript, ControlledWebObservation,
    TrustedCandidateValueBinding, OneUseProofNonceStore,
)
from .scanner_campaign_execution import _validate_saved_receipt
from .scanner_campaign_plan import CampaignPlan
from .scanner_collector import CollectionBinding, MAX_CANDIDATES
from .scanner_native_evidence_store import (
    NativeEvidenceBinding, NativeEvidenceLease, MAX_RETENTION_SECONDS,
)
from .scanner_verification_dispatch import (
    ControlledWebProofMaterial, ControlledWebProofProvider,
    OfflineVerificationDispatcher, VerificationRoute, CONTROLLED_WEB_PROOF,
    VerificationDispatchHeld,
)
from .scanner_workflow import (
    CampaignNativeReportForVerifier, CandidateNativeReportForVerifier,
    MAX_VERIFIER_NATIVE_BUNDLE_BYTES,
)


class RuntimeVerifierHeld(VerificationDispatchHeld):
    """Protected proof material or the exact raw-report handoff is unavailable."""


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RuntimeVerifierHeld("Duplicate protected material field")
        result[key] = value
    return result


class _PrivateRecords:
    def __init__(self, root: Path):
        if (not isinstance(root, Path) or not root.is_absolute()
                or root.is_symlink() or root.resolve(strict=True) != root):
            raise RuntimeVerifierHeld("Canonical private material root required")
        self.root = root
        info = root.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise RuntimeVerifierHeld("Owner-private material root required")
        self.identity = (info.st_dev, info.st_ino)

    def read(self, candidate_id):
        if (type(candidate_id) is not str
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", candidate_id) is None):
            raise RuntimeVerifierHeld("Bounded candidate identity required")
        directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if ((info.st_dev, info.st_ino) != self.identity
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise RuntimeVerifierHeld("Protected material root changed")
            try:
                fd = os.open(candidate_id + '.json', os.O_RDONLY | os.O_NOFOLLOW,
                             dir_fd=directory)
            except FileNotFoundError:
                return None
            try:
                before = os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                        or stat.S_IMODE(before.st_mode) != 0o600
                        or before.st_nlink != 1 or not 1 <= before.st_size <= 65536):
                    raise RuntimeVerifierHeld("Bounded owner-private material required")
                raw = os.read(fd, 65537)
                if len(raw) != before.st_size or _identity(before) != _identity(os.fstat(fd)):
                    raise RuntimeVerifierHeld("Protected material changed during read")
            finally:
                os.close(fd)
        finally:
            os.close(directory)
        value = json.loads(raw.decode('ascii'), object_pairs_hook=_unique)
        if (type(value) is not dict or json.dumps(value, sort_keys=True,
                separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii') != raw):
            raise RuntimeVerifierHeld("Canonical protected material required")
        return value


class RuntimeControlledWebVerifier:
    """Exact-job signed-proof consumer, with no signing key or network runner.

    proof_root/<candidate>.json contains grant, grant_signature (hex),
    transcript, transcript_signature (hex). capture_root/<candidate>.json is
    the separately trusted scanner capture's TrustedCandidateValueBinding.
    Never derive the latter from the grant/transcript or from a guessed secret.
    """
    def __init__(self, proof_root: Path, capture_root: Path, nonce_root: Path,
                 owner_public_key: bytes, verifier_public_key: bytes,
                 verifier_id: str, clock=None, *, require_consumed_nonce=False):
        self.proofs = _PrivateRecords(proof_root)
        self.captures = _PrivateRecords(capture_root)
        nonce_records = _PrivateRecords(nonce_root)
        if len({self.proofs.identity, self.captures.identity, nonce_records.identity}) != 3:
            raise RuntimeVerifierHeld("Separate proof, capture, and nonce roots required")
        if (type(owner_public_key) is not bytes or len(owner_public_key) != 32
                or type(verifier_public_key) is not bytes or len(verifier_public_key) != 32
                or owner_public_key == verifier_public_key
                or type(verifier_id) is not str or not verifier_id
                or clock is not None and not callable(clock)
                or type(require_consumed_nonce) is not bool):
            raise RuntimeVerifierHeld("Distinct pinned owner and verifier keys required")
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.verifier_id = verifier_id
        self.provider = ControlledWebProofProvider(self._lookup,
            OneUseProofNonceStore(nonce_root), owner_public_key,
            verifier_public_key, verifier_id,
            require_consumed_nonce=require_consumed_nonce)
        self._dispatchers = {}
        self._candidate_digests = {}

    def _lookup(self, stage, report, binding, candidate_id):
        try:
            record = self.proofs.read(candidate_id)
            if record is None:
                return None
            capture = self.captures.read(candidate_id)
            if capture is None:
                raise RuntimeVerifierHeld("Independent scanner capture binding missing")
            if set(record) != {'grant', 'grant_signature', 'transcript', 'transcript_signature'}:
                raise RuntimeVerifierHeld("Exact signed proof envelope required")
            transcript = dict(record['transcript'])
            for key in ('candidate_first', 'candidate_repeat', 'invalid_control', 'owner_control', 'impact'):
                if transcript[key] is not None:
                    transcript[key] = ControlledWebObservation(**transcript[key])
            material = ControlledWebProofMaterial(
                ControlledWebProofGrant(**record['grant']), bytes.fromhex(record['grant_signature']),
                ControlledWebTranscript(**transcript), bytes.fromhex(record['transcript_signature']),
                TrustedCandidateValueBinding(**capture))
            if (material.candidate_binding.candidate_id != candidate_id
                    or material.candidate_binding.scanner_receipt_sha256 != report['receipt_sha256']
                    or self.proofs.read(candidate_id) != record
                    or self.captures.read(candidate_id) != capture):
                raise RuntimeVerifierHeld("Proof or separate capture binding changed")
            return material
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise RuntimeVerifierHeld("Protected signed proof material unavailable") from exc

    def dispatcher_factory(self, job):
        from .scanner_hackerone_job_seeker import HackerOneScannerJob
        if type(job) is not HackerOneScannerJob:
            raise RuntimeVerifierHeld("Exact current scanner job required")
        from .scanner_job_intake import ScannerIntakeHandoff
        from .scanner_campaign_plan import ReviewedAuthorization
        intake = job.intake
        if (type(intake) is not ScannerIntakeHandoff
                or type(intake.authorization) is not ReviewedAuthorization
                or intake.authorization.owner_id != intake.owner_id
                or intake.authorization.policy_sha256 != intake.policy_sha256
                or int(intake.authorization.expires_at.timestamp()) != intake.expires_at):
            raise RuntimeVerifierHeld("Exact authorized scanner intake required")
        binding = CollectionBinding(intake.owner_id, intake.program_id,
            intake.authorization.authorization_id, intake.policy_sha256,
            datetime.fromtimestamp(intake.expires_at, timezone.utc))
        if self.clock() >= binding.expires_at:
            raise RuntimeVerifierHeld("Current scanner authorization required")
        if binding in self._dispatchers:
            return self._dispatchers[binding]
        if len(self._dispatchers) >= 64:
            self._dispatchers = {key: value for key, value in self._dispatchers.items()
                                 if self.clock() < key.expires_at}
        if len(self._dispatchers) >= 64:
            raise RuntimeVerifierHeld("Runtime verifier campaign capacity exceeded")
        dispatcher = OfflineVerificationDispatcher(binding, (
            VerificationRoute('web', 'client_side_auth_review', CONTROLLED_WEB_PROOF, self.provider),
        ), clock=self.clock)
        self._candidate_digests = {key: value for key, value in self._candidate_digests.items()
                                   if key in self._dispatchers}
        self._dispatchers[binding] = dispatcher
        return dispatcher

    def _require_binding(self, binding):
        if (binding not in self._dispatchers
                or self.clock() >= binding.expires_at):
            raise RuntimeVerifierHeld("Exact current runtime campaign required")

    def native_evidence_lease_factory(self, binding, now):
        self._require_binding(binding)
        expiry = int(binding.expires_at.timestamp())
        if type(now) is not int or now >= expiry:
            raise RuntimeVerifierHeld("Current native evidence lease required")
        return NativeEvidenceLease(binding.owner_id, binding.program_id,
            binding.authorization_id, binding.policy_sha256, expiry,
            min(expiry, now + MAX_RETENTION_SECONDS))

    def authorize_native_evidence_verifier(self, native_binding, verifier_id):
        if type(native_binding) is not NativeEvidenceBinding:
            return False
        return any(verifier_id == self.verifier_id and self.clock() < binding.expires_at
            and (native_binding.owner_id, native_binding.program_id,
                 native_binding.authorization_id, native_binding.policy_sha256,
                 native_binding.expires_at) == (binding.owner_id, binding.program_id,
                 binding.authorization_id, binding.policy_sha256,
                 int(binding.expires_at.timestamp())) for binding in self._dispatchers)

    def prepare_source_verification(self, *args):
        raise RuntimeVerifierHeld("Source review pin and independent source verifier are not configured")

    def prepare_verification_bundle(self, plan, reports, tool_reports, candidates, binding, boundary):
        self._require_binding(binding)
        boundary()
        self._candidate_digests.pop(binding, None)
        if (type(plan) is not CampaignPlan or type(reports) is not tuple or len(plan.stages) != len(reports)
                or type(tool_reports) is not tuple or type(candidates) is not tuple
                or len(candidates) > MAX_CANDIDATES):
            raise RuntimeVerifierHeld("Complete bounded native bundle required")
        expected_tools, expected_candidates = [], []
        for stage, report in zip(plan.stages, reports):
            _validate_saved_receipt(stage, report)
            if (stage.owner_id, stage.authorization_id, stage.policy_sha256,
                    stage.expires_at) != (binding.owner_id, binding.authorization_id,
                    binding.policy_sha256, int(binding.expires_at.timestamp())):
                raise RuntimeVerifierHeld('Native report belongs to a different campaign')
            if stage.kind == 'source':
                # The planner includes out-of-scope capabilities as skipped
                # audit rows. They carry no native bytes or proof obligation.
                # A runnable/completed/held source lane still needs its own
                # independent integration and must never silently pass here.
                if (not stage.runnable and stage.status == 'skipped'
                        and report['status'] == 'skipped'
                        and not report['candidate_ids']):
                    continue
                raise RuntimeVerifierHeld("Source proof integration is not configured")
            prefix = (stage.tool_id, report['report_id'], report['receipt_sha256'], report['native_report_sha256'])
            if report['status'] == 'complete':
                expected_tools.append(prefix)
            expected_candidates.extend(prefix + (candidate,) for candidate in report['candidate_ids'])
        if (len(expected_tools) != len(tool_reports)
                or len(expected_candidates) != len(candidates)):
            raise RuntimeVerifierHeld("Native bundle omits or duplicates reports/candidates")
        unique, digests = {}, {}
        for expected, item in list(zip(expected_tools, tool_reports)) + list(zip(expected_candidates, candidates)):
            candidate = len(expected) == 5
            wanted = CandidateNativeReportForVerifier if candidate else CampaignNativeReportForVerifier
            if type(item) is not wanted:
                raise RuntimeVerifierHeld("Typed native report required")
            actual = (item.tool_id, item.report_id, item.report_receipt_sha256, item.scanner_report_sha256)
            if candidate:
                actual += (item.candidate_id,)
            if (actual != expected or type(item.native_report) is not bytes
                    or not item.native_report or len(item.native_report) > MAX_VERIFIER_NATIVE_BUNDLE_BYTES
                    or hashlib.sha256(item.native_report).hexdigest() != item.native_report_sha256
                    or not candidate and item.native_report_sha256 != item.scanner_report_sha256):
                raise RuntimeVerifierHeld("Native bundle differs from saved report")
            unique[item.native_report_sha256] = len(item.native_report)
            if candidate:
                digests[(item.report_receipt_sha256, item.candidate_id)] = item.native_report_sha256
        if sum(unique.values()) > MAX_VERIFIER_NATIVE_BUNDLE_BYTES:
            raise RuntimeVerifierHeld("Native bundle exceeds byte bound")
        boundary()
        self._require_binding(binding)
        self._candidate_digests[binding] = digests

    def verify_candidate_with_native_evidence(self, stage, report, candidate_id, raw):
        if type(raw) is not bytes:
            raise RuntimeVerifierHeld("Native bytes required")
        matching = [dispatcher for binding, dispatcher in self._dispatchers.items()
            if (stage.owner_id, stage.authorization_id, stage.policy_sha256,
                stage.expires_at) == (binding.owner_id, binding.authorization_id,
                binding.policy_sha256, int(binding.expires_at.timestamp()))
            and self._candidate_digests.get(binding, {}).get(
                (report['receipt_sha256'], candidate_id)) == hashlib.sha256(raw).hexdigest()]
        if len(matching) != 1:
            raise RuntimeVerifierHeld("Complete exact native bundle must precede verification")
        return matching[0].verify_candidate(stage, report, candidate_id)
