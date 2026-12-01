"""Persist an authenticated HackerOne job origin for later report routing.

The stored target is only a lookup key.  Each read re-runs the independent
current-opportunity and scanner-grant readers; neither a local MAC nor a
platform listing grants testing or report delivery.  This module makes no
network request and never submits a report.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Callable

from .scanner_job_intake import (
    CurrentProgramOpportunity, ScannerIntakeHandoff, TrustedScannerGrant,
    intake_scanner_job, _native_authenticated_opportunity_reader,
)
from .scanner_platform_handoff import PlatformJobOrigin, origin_commitment
from .scanner_platform_route_store import OriginSource, RouteLookup


PROFILE = "authenticated_hackerone_job_origin_v2"
MAX_RECORD_BYTES = 4096
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_MAC_PREFIX = b"chosenbbh.hackerone-job-origin.v2\n"
_ORIGIN_KEYS = frozenset({
    "owner_id", "program_id", "authorization_id", "policy_sha256",
    "scope_binding_sha256",
    "job_id", "platform", "platform_program_id",
    "platform_program_handle", "platform_scope_id", "source_receipt_sha256",
    "observed_at", "expires_at", "origin_sha256",
})
_RECORD_KEYS = frozenset({
    "profile", "job_id", "target_url", "origin", "recorded_at",
    "mac_sha256",
})


class JobOriginStoreHeld(ValueError):
    """The current job, testing grant, or private origin record differs."""


@dataclass(frozen=True)
class JobOriginPin:
    job_id: str
    origin_sha256: str


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise JobOriginStoreHeld("Canonical job origin required") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise JobOriginStoreHeld("Duplicate job-origin field")
        result[key] = value
    return result


def _now(value: datetime | None) -> datetime:
    current = datetime.now(timezone.utc) if value is None else value
    if (type(current) is not datetime or current.tzinfo is None
            or current.utcoffset() is None
            or current.utcoffset().total_seconds() != 0):
        raise JobOriginStoreHeld("UTC job-origin clock required")
    return current


def _serialized(origin: PlatformJobOrigin) -> dict:
    return {
        "owner_id": origin.owner_id, "program_id": origin.program_id,
        "authorization_id": origin.authorization_id,
        "policy_sha256": origin.policy_sha256,
        "scope_binding_sha256": origin.scope_binding_sha256,
        "job_id": origin.job_id,
        "platform": origin.platform,
        "platform_program_id": origin.platform_program_id,
        "platform_program_handle": origin.platform_program_handle,
        "platform_scope_id": origin.platform_scope_id,
        "source_receipt_sha256": origin.source_receipt_sha256,
        "observed_at": origin.observed_at.isoformat(),
        "expires_at": origin.expires_at.isoformat(),
        "origin_sha256": origin.origin_sha256,
    }


class HackerOneJobOriginStore:
    """Write once and reload only against current independent job sources."""

    def __init__(self, private_root: Path, *, trust_key: bytes,
                 load_current_opportunity: Callable[[str, str, str, str],
                                                    CurrentProgramOpportunity | None],
                 authenticate_opportunity: Callable[[CurrentProgramOpportunity], bool],
                 load_trusted_scanner_grant: Callable[[str, str, str, str],
                                                     TrustedScannerGrant | None],
                 authenticate_grant: Callable[[TrustedScannerGrant], bool]):
        if (not isinstance(private_root, Path) or not private_root.is_absolute()
                or type(trust_key) is not bytes or len(trust_key) != 32
                or any(not callable(item) for item in (
                    load_current_opportunity, authenticate_opportunity,
                    load_trusted_scanner_grant, authenticate_grant))):
            raise JobOriginStoreHeld("Private root, key, and independent readers required")
        try:
            if (private_root.is_symlink()
                    or private_root.resolve(strict=True) != private_root):
                raise JobOriginStoreHeld("Unchanged private origin root required")
            info = private_root.lstat()
        except OSError as exc:
            raise JobOriginStoreHeld("Private origin root unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise JobOriginStoreHeld("Owner-private origin root required")
        self.private_root = private_root
        self._root_identity = (info.st_dev, info.st_ino)
        self._key = trust_key
        self._opportunity = load_current_opportunity
        self._authenticate_opportunity = authenticate_opportunity
        self._grant = load_trusted_scanner_grant
        self._authenticate_grant = authenticate_grant

    def _directory(self) -> int:
        try:
            descriptor = os.open(self.private_root, os.O_RDONLY | os.O_DIRECTORY
                | getattr(os, "O_NOFOLLOW", 0))
            info = os.fstat(descriptor)
        except OSError as exc:
            raise JobOriginStoreHeld("Private origin directory unavailable") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != self._root_identity):
            os.close(descriptor)
            raise JobOriginStoreHeld("Private origin directory changed")
        return descriptor

    def _mac(self, body: dict) -> str:
        return hmac.new(self._key, _MAC_PREFIX + _canonical(body),
                        hashlib.sha256).hexdigest()

    def _current(self, owner_id: str, program_id: str, target_url: str,
                 current: datetime) -> PlatformJobOrigin:
        intake = intake_scanner_job(owner_id=owner_id, platform="hackerone",
            program_id=program_id, target_url=target_url,
            load_current_opportunity=self._opportunity,
            authenticate_opportunity=self._authenticate_opportunity,
            load_trusted_scanner_grant=self._grant,
            authenticate_grant=self._authenticate_grant, now=current)
        if type(intake) is not ScannerIntakeHandoff:
            raise JobOriginStoreHeld("Authenticated current job and scanner grant required")
        try:
            opportunity = self._opportunity(owner_id, "hackerone", program_id,
                                            target_url)
            if (type(opportunity) is not CurrentProgramOpportunity
                    or not (_native_authenticated_opportunity_reader(self._opportunity,
                        self._authenticate_opportunity)
                        or self._authenticate_opportunity(opportunity) is True)
                    or opportunity.review_id != intake.review_id
                    or opportunity.inventory_context_sha256 !=
                       intake.inventory_context_sha256
                    or opportunity.scope_rules_sha256 != intake.scope_rules_sha256
                    or opportunity.selected_scope_id != intake.selected_scope_id
                    or type(opportunity.platform_program_handle) is not str
                    or opportunity.policy_sha256 != intake.policy_sha256
                    or opportunity.target_url != target_url
                    or not 0 < opportunity.observed_at <= int(current.timestamp())
                    or opportunity.expires_at < intake.expires_at):
                raise JobOriginStoreHeld("Current platform source changed")
            authorization_id = intake.authorization.authorization_id
            job_id = _digest({"owner_id": owner_id, "platform": "hackerone",
                "program_id": program_id, "target_url": target_url,
                "review_id": intake.review_id,
                "authorization_id": authorization_id})
            source_receipt = _digest({
                "review_id": intake.review_id,
                "inventory_context_sha256": intake.inventory_context_sha256,
                "scope_rules_sha256": intake.scope_rules_sha256,
                "selected_scope_id": intake.selected_scope_id,
                "platform_program_handle": opportunity.platform_program_handle,
                "policy_sha256": intake.policy_sha256,
                "target_url": target_url, "http_method": intake.http_method,
                "scope_binding_sha256": intake.scope_binding_sha256,
                "grant_binding_sha256": intake.grant_binding_sha256,
                "observed_at": opportunity.observed_at,
                "expires_at": intake.expires_at})
            origin = PlatformJobOrigin(owner_id=owner_id,
                program_id=program_id, authorization_id=authorization_id,
                policy_sha256=intake.policy_sha256,
                scope_binding_sha256=intake.scope_binding_sha256,
                job_id=job_id,
                platform="hackerone", platform_program_id=program_id,
                platform_program_handle=opportunity.platform_program_handle,
                platform_scope_id=opportunity.selected_scope_id,
                source_receipt_sha256=source_receipt,
                observed_at=datetime.fromtimestamp(opportunity.observed_at,
                    timezone.utc),
                expires_at=datetime.fromtimestamp(intake.expires_at,
                    timezone.utc), origin_sha256="")
            origin = replace(origin, origin_sha256=origin_commitment(origin))
            if not origin.observed_at <= current < origin.expires_at:
                raise JobOriginStoreHeld("Current originating job expired")
            return origin
        except JobOriginStoreHeld:
            raise
        except Exception as exc:
            raise JobOriginStoreHeld("Current platform source unavailable") from exc

    def _read(self, job_id: str) -> dict:
        if type(job_id) is not str or _SHA.fullmatch(job_id) is None:
            raise JobOriginStoreHeld("Exact job identity required")
        directory = self._directory()
        try:
            try:
                descriptor = os.open(job_id + ".json", os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
            except OSError as exc:
                raise JobOriginStoreHeld("Saved job origin unavailable") from exc
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                        or before.st_nlink != 1 or before.st_mode & 0o077
                        or not 1 <= before.st_size <= MAX_RECORD_BYTES):
                    raise JobOriginStoreHeld("Saved job origin is not private")
                raw = os.read(descriptor, MAX_RECORD_BYTES + 1)
                after = os.fstat(descriptor)
                if (len(raw) != before.st_size
                        or (before.st_dev, before.st_ino, before.st_size,
                            before.st_mtime_ns, before.st_ctime_ns) !=
                           (after.st_dev, after.st_ino, after.st_size,
                            after.st_mtime_ns, after.st_ctime_ns)):
                    raise JobOriginStoreHeld("Saved job origin changed during read")
            except OSError as exc:
                raise JobOriginStoreHeld("Saved job origin read failed") from exc
            finally:
                os.close(descriptor)
        finally:
            os.close(directory)
        try:
            record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
            if (type(record) is not dict or set(record) != _RECORD_KEYS
                    or _canonical(record) != raw
                    or record["profile"] != PROFILE
                    or record["job_id"] != job_id
                    or type(record["target_url"]) is not str
                    or type(record["recorded_at"]) is not int
                    or type(record["origin"]) is not dict
                    or set(record["origin"]) != _ORIGIN_KEYS
                    or type(record["mac_sha256"]) is not str
                    or _SHA.fullmatch(record["mac_sha256"]) is None
                    or not hmac.compare_digest(record["mac_sha256"],
                        self._mac({name: value for name, value in record.items()
                                   if name != "mac_sha256"}))):
                raise JobOriginStoreHeld("Saved job origin authentication failed")
            return record
        except JobOriginStoreHeld:
            raise
        except (UnicodeError, ValueError, TypeError, KeyError,
                RecursionError) as exc:
            raise JobOriginStoreHeld("Saved job origin malformed") from exc

    def save(self, owner_id: str, program_id: str, target_url: str, *,
             now: datetime | None = None) -> JobOriginPin:
        pin, _source = self.save_with_source(owner_id, program_id, target_url, now=now)
        return pin

    def save_with_source(self, owner_id: str, program_id: str, target_url: str, *,
                         now: datetime | None = None) -> tuple[JobOriginPin, OriginSource]:
        """Return the pin and full authenticated source checked during save.

        No retained cache: every call performs the same current-source reads,
        protected write/read authentication and final origin equality fence.
        """
        current = _now(now)
        origin = self._current(owner_id, program_id, target_url, current)
        body = {"profile": PROFILE, "job_id": origin.job_id,
            "target_url": target_url, "origin": _serialized(origin),
            "recorded_at": int(current.timestamp())}
        raw = _canonical({**body, "mac_sha256": self._mac(body)})
        if len(raw) > MAX_RECORD_BYTES:
            raise JobOriginStoreHeld("Bounded origin record required")
        directory = self._directory()
        existing = False
        try:
            try:
                descriptor = os.open(origin.job_id + ".json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory)
            except FileExistsError:
                existing = True
            if not existing:
                with os.fdopen(descriptor, "wb") as output:
                    output.write(raw)
                    output.flush()
                    os.fsync(output.fileno())
                os.fsync(directory)
        except OSError as exc:
            raise JobOriginStoreHeld("Private job-origin write failed") from exc
        finally:
            os.close(directory)
        trusted = self.load(origin.job_id, owner_id=owner_id,
                            program_id=program_id, now=current)
        if trusted.origin != origin:
            raise JobOriginStoreHeld("Saved job origin changed")
        # Authenticate the file again after the current-source rebuild. This
        # retains a late tamper/clock fence without repeating authority reads.
        latest = self._read(origin.job_id)
        if (latest["target_url"] != target_url
                or latest["origin"] != _serialized(origin)
                or latest["recorded_at"] > int(current.timestamp())):
            raise JobOriginStoreHeld("Saved job origin changed after source read")
        return JobOriginPin(origin.job_id, origin.origin_sha256), trusted

    def read_target_locator(self, job_id: str, *, owner_id: str,
                            program_id: str) -> str:
        """Return a protected lookup coordinate, NEVER current authority.

        Callers must independently rebuild and compare the exact current job.
        This avoids enumerating unrelated grants just to locate a known job.
        Expired/revoked origins may still locate a target; current admission
        remains the responsibility of the full fresh job reader.
        """
        record = self._read(job_id)
        if (record["origin"]["owner_id"] != owner_id
                or record["origin"]["program_id"] != program_id
                or record["origin"]["job_id"] != job_id):
            raise JobOriginStoreHeld("Saved target locator owner or job differs")
        return record["target_url"]

    def load(self, job_id: str, *, owner_id: str, program_id: str,
             now: datetime | None = None) -> OriginSource:
        current = _now(now)
        record = self._read(job_id)
        if (record["recorded_at"] > int(current.timestamp())
                or record["origin"]["owner_id"] != owner_id
                or record["origin"]["program_id"] != program_id):
            raise JobOriginStoreHeld("Saved job origin owner or clock differs")
        current_origin = self._current(owner_id, program_id,
            record["target_url"], current)
        if (current_origin.job_id != job_id
                or _serialized(current_origin) != record["origin"]):
            raise JobOriginStoreHeld("Current job origin differs from saved source")
        return OriginSource(current_origin,
                            frozenset({current_origin.origin_sha256}))

    def read_route_origin(self, lookup: RouteLookup, *,
                          now: datetime | None = None) -> OriginSource:
        """Adapter for ``OfflinePlatformRouteStore.read_origin``."""
        if type(lookup) is not RouteLookup:
            raise JobOriginStoreHeld("Exact route lookup required")
        return self.load(lookup.job_id, owner_id=lookup.owner_id,
                         program_id=lookup.program_id, now=now)
