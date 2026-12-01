"""Status-only credential check for the owner-approved AmCyberWorld proof route.

This is a one-shot verifier, not a scanner or submission path. The caller must
establish the owner's approval and bind the candidate to the exact reviewed Git
file before constructing the grant. No credential, response body, response
header, or low-entropy credential digest is returned or persisted here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import ipaddress
import re
import socket
import ssl
import time
from typing import Callable

from .policy import PolicyDenied, require_public_addresses
from .resolution import ResolutionFailed, resolve_public_addresses


EXACT_ORIGIN = "https://amcyberworld.com"
EXACT_HOST = "amcyberworld.com"
EXACT_PATH = "/api/agent/proof?intakeReference=invalid"
EXACT_METHOD = "GET"
EXACT_HEADER = "x-agent-code"
EXACT_PROGRAM = "owned-amcyberworld-source-review"
EXACT_SOURCE_PATH = ".env.local"
MAX_GRANT_AGE = timedelta(minutes=10)
MAX_REQUESTS = 2
MAX_SECONDS_PER_REQUEST = 5.0
MAX_RESPONSE_HEADERS = 8192
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [^\r\n]*)?\Z")


class OwnedAuthDenied(ValueError):
    """The exact grant or bounded request was rejected before further use."""


def _current_utc(value: datetime) -> bool:
    return (isinstance(value, datetime) and value.tzinfo is not None
            and value.utcoffset() == timedelta(0))


@dataclass(frozen=True)
class OwnedCredentialGrant:
    """Exact owner authorization and source identity, supplied by a trusted caller.

    Its construction is not an approval ceremony. The calling receipt runner
    must verify the owner approval, reviewed source bytes, candidate identity,
    and current source before passing candidate bytes to this module.
    """

    owner_id: str
    program_id: str
    authorization_id: str
    approved_by: str
    source_commit: str
    source_path: str
    source_file_sha256: str
    candidate_id: str
    exact_origin: str
    exact_path: str
    method: str
    header_name: str
    issued_at: datetime
    expires_at: datetime

    def require_current(self, now: datetime) -> None:
        if (not isinstance(self.owner_id, str) or not _ID.fullmatch(self.owner_id)
                or self.approved_by != self.owner_id
                or self.program_id != EXACT_PROGRAM
                or not isinstance(self.authorization_id, str)
                or not _ID.fullmatch(self.authorization_id)
                or not isinstance(self.source_commit, str)
                or not _HEX40.fullmatch(self.source_commit)
                or self.source_path != EXACT_SOURCE_PATH
                or not isinstance(self.source_file_sha256, str)
                or not _HEX64.fullmatch(self.source_file_sha256)
                or not isinstance(self.candidate_id, str)
                or not _HEX64.fullmatch(self.candidate_id)
                or self.exact_origin != EXACT_ORIGIN
                or self.exact_path != EXACT_PATH
                or self.method != EXACT_METHOD
                or self.header_name != EXACT_HEADER
                or not _current_utc(self.issued_at)
                or not _current_utc(self.expires_at)
                or not _current_utc(now)
                or not timedelta(0) < self.expires_at - self.issued_at <= MAX_GRANT_AGE
                or not self.issued_at <= now < self.expires_at):
            raise OwnedAuthDenied("Exact current owner authorization required")


@dataclass(frozen=True)
class ExactRequest:
    """Fixed route request; the candidate header is deliberately hidden in repr."""

    host: str
    path: str
    method: str
    header_name: str | None
    header_value: bytes | None = field(default=None, repr=False, compare=False)

    def require_exact(self) -> None:
        if (self.host != EXACT_HOST or self.path != EXACT_PATH
                or self.method != EXACT_METHOD):
            raise OwnedAuthDenied("Unsupported proof request")
        if self.header_name is None and self.header_value is None:
            return
        if (self.header_name != EXACT_HEADER
                or not _valid_candidate(self.header_value)):
            raise OwnedAuthDenied("Unsupported proof request")


@dataclass(frozen=True)
class CredentialStatusReceipt:
    owner_id: str
    program_id: str
    authorization_id: str
    source_commit: str
    source_path: str
    source_file_sha256: str
    candidate_id: str
    exact_origin: str
    exact_path: str
    method: str
    header_name: str
    control_status: int | None
    candidate_status: int | None
    attempted_requests: int
    credential_status: str
    broader_validity: str
    verified_bug: bool = False
    report_eligible: bool = False
    submission_authorized: bool = False


def _valid_candidate(value: object) -> bool:
    return (type(value) is bytes and 1 <= len(value) <= 256
            and all(33 <= byte <= 126 for byte in value))


def _receipt(grant: OwnedCredentialGrant, control: int | None,
             candidate: int | None, attempts: int, status: str) -> CredentialStatusReceipt:
    return CredentialStatusReceipt(
        owner_id=grant.owner_id, program_id=grant.program_id,
        authorization_id=grant.authorization_id, source_commit=grant.source_commit,
        source_path=grant.source_path, source_file_sha256=grant.source_file_sha256,
        candidate_id=grant.candidate_id, exact_origin=grant.exact_origin,
        exact_path=grant.exact_path, method=grant.method,
        header_name=grant.header_name, control_status=control,
        candidate_status=candidate, attempted_requests=attempts,
        credential_status=status, broader_validity="not_established")


def _bounded_status(raw: bytes) -> int:
    """Parse just the status and header boundary; never expose response bytes."""
    if (type(raw) is not bytes or not 12 <= len(raw) <= MAX_RESPONSE_HEADERS
            or not raw.endswith(b"\r\n\r\n")):
        raise OwnedAuthDenied("Invalid status-only response")
    lines = raw[:-4].split(b"\r\n")
    match = _STATUS_LINE.fullmatch(lines[0])
    if match is None or len(lines) > 65:
        raise OwnedAuthDenied("Unsupported HTTP response")
    for line in lines[1:]:
        if (b":" not in line or line.startswith((b" ", b"\t"))
                or any(byte < 32 and byte != 9 or byte == 127 for byte in line)):
            raise OwnedAuthDenied("Malformed HTTP response headers")
    return int(match.group(1))


def verified_https_status_transport(request: ExactRequest) -> int:
    """Resolve public DNS, verify TLS hostname, read HTTP headers one byte at a time.

    A fresh numeric connection is made for one fixed GET. Redirects, proxies,
    cookies, request bodies, HTTP response bodies, and retry/failover are absent.
    """
    if not isinstance(request, ExactRequest):
        raise OwnedAuthDenied("Exact proof request required")
    request.require_exact()
    deadline = time.monotonic() + MAX_SECONDS_PER_REQUEST

    def remaining() -> float:
        value = deadline - time.monotonic()
        if value <= 0:
            raise OwnedAuthDenied("Proof request deadline exceeded")
        return value

    try:
        answers = resolve_public_addresses(
            EXACT_HOST, 443, timeout=remaining(), cancellation_check=remaining)
        if not isinstance(answers, (list, tuple)) or not answers:
            raise OwnedAuthDenied("Public DNS answer required")
        addresses = require_public_addresses(list(answers))
        address = ipaddress.ip_address(addresses[0])
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        sockaddr = (str(address), 443, 0, 0) if address.version == 6 else (str(address), 443)
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(remaining())
            raw.connect(sockaddr)
            if ipaddress.ip_address(raw.getpeername()[0]) != address:
                raise OwnedAuthDenied("Pinned public peer required")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.verify_mode = ssl.CERT_REQUIRED
            context.check_hostname = True
            context.keylog_filename = None
            context.load_default_certs(ssl.Purpose.SERVER_AUTH)
            context.set_alpn_protocols(["http/1.1"])
            raw.settimeout(remaining())
            with context.wrap_socket(raw, server_hostname=EXACT_HOST) as secured:
                if secured.selected_alpn_protocol() not in (None, "http/1.1"):
                    raise OwnedAuthDenied("HTTP/1.1 proof route required")
                lines = [
                    f"GET {EXACT_PATH} HTTP/1.1\r\n".encode("ascii"),
                    f"Host: {EXACT_HOST}\r\n".encode("ascii"),
                    b"Accept: */*\r\nAccept-Encoding: identity\r\n",
                    b"Cache-Control: no-store\r\nConnection: close\r\n",
                ]
                if request.header_name is not None:
                    lines.append(b"x-agent-code: " + request.header_value + b"\r\n")
                lines.append(b"\r\n")
                secured.settimeout(remaining())
                secured.sendall(b"".join(lines))
                response = bytearray()
                while not response.endswith(b"\r\n\r\n"):
                    secured.settimeout(remaining())
                    byte = secured.recv(1)  # Cannot over-read a private body.
                    if not byte or len(response) >= MAX_RESPONSE_HEADERS:
                        raise OwnedAuthDenied("Incomplete or oversized response headers")
                    response.extend(byte)
                return _bounded_status(bytes(response))
    except (OSError, ssl.SSLError, PolicyDenied, ResolutionFailed, ValueError):
        raise OwnedAuthDenied("Verified exact HTTPS status check failed") from None


def verify_owned_credential(
    *, grant: OwnedCredentialGrant, candidate: bytes,
    transport: Callable[[ExactRequest], int] = verified_https_status_transport,
    now: datetime | None = None,
    clock: Callable[[], datetime] | None = None,
) -> CredentialStatusReceipt:
    """Run at most two status-only GETs: no-header control, then candidate.

    The safe proof route returns 401 when denied and 400 for an authenticated
    request with the deliberately invalid reference. A 400 here confirms only
    that this exact route accepted the candidate; it is not a verified bug.
    """
    if not isinstance(grant, OwnedCredentialGrant):
        raise OwnedAuthDenied("Reviewed owner grant required")
    if now is not None and clock is not None:
        raise OwnedAuthDenied("Use one proof clock")
    read_clock = ((lambda: now) if now is not None else
                  clock if clock is not None else
                  lambda: datetime.now(timezone.utc))
    if not callable(read_clock):
        raise OwnedAuthDenied("Valid proof clock required")
    grant.require_current(read_clock())
    if not _valid_candidate(candidate) or not callable(transport):
        raise OwnedAuthDenied("Private candidate and bounded transport required")
    control = ExactRequest(EXACT_HOST, EXACT_PATH, EXACT_METHOD, None)
    control.require_exact()
    try:
        control_status = transport(control)
    except Exception:
        return _receipt(grant, None, None, 1, "held_transport_failure")
    if type(control_status) is not int or control_status != 401:
        safe_status = control_status if type(control_status) is int and 100 <= control_status <= 599 else None
        return _receipt(grant, safe_status, None, 1, "held_unexpected_control")
    grant.require_current(read_clock())
    attempted = ExactRequest(EXACT_HOST, EXACT_PATH, EXACT_METHOD,
                             EXACT_HEADER, candidate)
    attempted.require_exact()
    try:
        candidate_status = transport(attempted)
    except Exception:
        return _receipt(grant, 401, None, 2, "held_transport_failure")
    grant.require_current(read_clock())
    if type(candidate_status) is not int or not 100 <= candidate_status <= 599:
        return _receipt(grant, 401, None, 2, "held_unexpected_candidate")
    if candidate_status == 400:
        return _receipt(grant, 401, 400, 2, "accepted_credential_at_this_route")
    if candidate_status == 401:
        return _receipt(grant, 401, 401, 2, "inactive_here")
    return _receipt(grant, 401, candidate_status, 2,
                    "held_unexpected_candidate")
