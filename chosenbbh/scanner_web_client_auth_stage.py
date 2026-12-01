"""One exact-scope, bounded public-page client-side-auth review stage.

The stage reads only the exact HTTPS URL in a current reviewed scanner grant.
It uses the shared pinned-address, TLS-verified reader with no cookies,
credentials, redirects, proxy, or retries. Static matches remain suspected;
this module does not test credentials or establish protected-resource impact.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from .network import (AuthorizedReader, CONTROLLED_READ_METHOD, ReadResult,
                      TransportFailed)
from .owned_client_side_auth import (
    ClientSideAuthHeld, MAX_HTML_BYTES, detect_client_side_auth_html,
)
from .policy import PolicyDenied, require_public_addresses
from .scanner_campaign_execution import PrivateToolReportStore, StageResult
from .scanner_campaign_plan import (
    PlannedStage, ReviewedAuthorization, ReviewedScope, _scope_binding,
)


TOOL_ID = "client_side_auth_review"
OPERATION = "HTTP_GET"
PROFILE = "chosenbbh_scoped_client_side_auth_v1"
MAX_BODY_BYTES = MAX_HTML_BYTES
MAX_REPORT_BYTES = 32 * 1024
_HEADER_NAMES = frozenset({"content-type", "content-security-policy",
    "strict-transport-security", "x-content-type-options", "x-frame-options",
    "referrer-policy", "permissions-policy"})


class WebClientAuthStageHeld(ValueError):
    """The current exact web permission or bounded page review is unavailable."""


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _json(value: object) -> bytes:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise WebClientAuthStageHeld("Canonical bounded scanner report required") from exc
    if len(raw) > MAX_REPORT_BYTES:
        raise WebClientAuthStageHeld("Scanner report exceeds its byte bound")
    return raw


def _now(clock: Callable[[], datetime]) -> datetime:
    value = clock()
    if (type(value) is not datetime or value.tzinfo is None
            or value.utcoffset() is None or value.utcoffset().total_seconds() != 0):
        raise WebClientAuthStageHeld("Current UTC scanner clock required")
    return value


def client_auth_stage_attestation_sha256() -> str:
    """Hash the stage adapter and its parser/transport implementation."""
    from . import network
    from . import owned_client_side_auth

    rows = {}
    for module in (__import__(__name__, fromlist=["unused"]), network,
                   owned_client_side_auth):
        path = Path(module.__file__)
        try:
            before = path.lstat()
            if path.is_symlink() or not path.is_file() or not 1 <= before.st_size <= 1_000_000:
                raise WebClientAuthStageHeld("Pinned web scanner source unavailable")
            raw = path.read_bytes()
            after = path.lstat()
            if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                    or len(raw) != before.st_size):
                raise WebClientAuthStageHeld("Web scanner source changed during attestation")
            rows[path.name] = _sha(raw)
        except OSError as exc:
            raise WebClientAuthStageHeld("Pinned web scanner source unavailable") from exc
    return _sha(_json(rows))


def _check_scope(stage, authorization: ReviewedAuthorization,
                 scope: ReviewedScope, now: datetime) -> tuple[str, str]:
    target = stage.target
    if (type(stage) is not PlannedStage
            or not stage.runnable or stage.kind != "web"
            or stage.tool_id != TOOL_ID or stage.operations != (OPERATION,)
            or stage.estimated_requests != 1
            or type(authorization) is not ReviewedAuthorization
            or type(scope) is not ReviewedScope
            or scope.kind != "web" or scope.target != target
            or TOOL_ID not in scope.allowed_tools
            or OPERATION not in scope.allowed_operations
            or scope.max_requests < 1
            or authorization.active is not True
            or authorization.owner_id != stage.owner_id
            or authorization.authorization_id != stage.authorization_id
            or authorization.policy_sha256 != stage.policy_sha256
            or stage.expires_at != int(authorization.expires_at.timestamp())
            or not authorization.reviewed_at <= now < authorization.expires_at
            or authorization.max_total_requests < 1
            or stage.scope_binding_sha256 != _scope_binding(scope)
            or stage.tool_attestation_sha256 != client_auth_stage_attestation_sha256()):
        raise WebClientAuthStageHeld("Exact current reviewed web stage required")
    try:
        parsed = urlsplit(target)
        if (parsed.scheme != "https" or parsed.hostname is None
                or parsed.username is not None or parsed.password is not None
                or parsed.port is not None or parsed.query or parsed.fragment
                or parsed.netloc != parsed.hostname or parsed.geturl() != target
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in target)):
            raise ValueError
        # The static parser accepts canonical HTTPS origins without an
        # explicit default port. The transport still connects to port 443.
        origin = f"https://{parsed.hostname}"
        path = parsed.path or "/"
    except (ValueError, PolicyDenied) as exc:
        raise WebClientAuthStageHeld("Exact canonical in-scope HTTPS URL required") from exc
    return origin, path


class _StageReadAuthorization:
    """Adapt the exact campaign grant to the shared read-only HTTPS transport."""

    def __init__(self, stage, authorization, scope, owner_id, program_id,
                 checkpoint, clock):
        self.stage = stage
        self.authorization = authorization
        self.scope = scope
        self.owner_id = owner_id
        self.program_id = program_id
        self.checkpoint = checkpoint
        self.clock = clock

    def require(self, *, owner_id: str, program_id: str, url: str, method: str) -> str:
        self.checkpoint()
        now = _now(self.clock)
        origin, _ = _check_scope(self.stage, self.authorization, self.scope, now)
        if (owner_id != self.owner_id or program_id != self.program_id
                or url != self.stage.target
                or method != CONTROLLED_READ_METHOD):
            raise WebClientAuthStageHeld("Reader request differs from exact scanner grant")
        return origin


def run_hackerone_client_side_auth_stage(
    stage, *, authorization: ReviewedAuthorization, reviewed_scope: ReviewedScope,
    owner_id: str, program_id: str, checkpoint: Callable[[], None],
    report_store: PrivateToolReportStore,
    clock: Callable[[], datetime] | None = None, reader_factory=None,
    native_evidence_sink: Callable[[PlannedStage, str, str, bytes], object] | None = None,
) -> StageResult:
    """GET one explicitly authorized page and save a redacted suspected lead.

    The transport's response body is held only in memory for static analysis.
    Reports contain response and parser hashes/counts, never credential text or
    the page body. A match is always unverified and cannot enter submission as
    a bug without a separate independent proof adapter.
    """
    if (not callable(checkpoint) or type(report_store) is not PrivateToolReportStore
            or type(owner_id) is not str or owner_id != stage.owner_id
            or type(program_id) is not str
            or reader_factory is not None and not callable(reader_factory)
            or native_evidence_sink is not None and not callable(native_evidence_sink)):
        raise WebClientAuthStageHeld("Trusted campaign checkpoint required")
    current_clock = clock or (lambda: datetime.now(timezone.utc))

    def recheck() -> None:
        checkpoint()
        _check_scope(stage, authorization, reviewed_scope, _now(current_clock))

    recheck()
    adapter = _StageReadAuthorization(stage, authorization, reviewed_scope,
                                      owner_id, program_id, recheck, current_clock)
    make_reader = AuthorizedReader if reader_factory is None else reader_factory
    try:
        reader = make_reader(adapter, owner_id, program_id,
            exact_urls=(stage.target,), method=CONTROLLED_READ_METHOD,
            cancellation_check=recheck, request_limit=1, timeout=5,
            max_bytes=MAX_BODY_BYTES, minimum_interval=1,
            before_request=recheck)
        observed = reader.get(stage.target)
    except (PolicyDenied, TransportFailed, OSError, ValueError) as exc:
        raise WebClientAuthStageHeld("Exact scoped HTTPS observation failed") from exc
    recheck()
    if (type(observed) is not ReadResult or type(observed.status) is not int
            or not 200 <= observed.status <= 599
            or 300 <= observed.status <= 399
            or type(observed.body) is not bytes
            or len(observed.body) > MAX_BODY_BYTES
            or _sha(observed.body) != observed.sha256
            or type(observed.peer_address) is not str
            or type(observed.selected_headers) is not tuple
            or len(observed.selected_headers) > 16
            or any(type(row) is not tuple or len(row) != 2
                   or type(row[0]) is not str or type(row[1]) is not str
                   or row[0] not in _HEADER_NAMES or len(row[1]) > 2048
                   or any(ord(char) < 32 and char != "\t" or ord(char) == 127
                          for char in row[1])
                   for row in observed.selected_headers)):
        raise WebClientAuthStageHeld("Bounded exact HTTPS response required")
    try:
        peer = str(ipaddress.ip_address(observed.peer_address))
        require_public_addresses([peer])
    except (ValueError, PolicyDenied) as exc:
        raise WebClientAuthStageHeld("Public pinned response peer required") from exc
    if peer != observed.peer_address:
        raise WebClientAuthStageHeld("Canonical pinned response peer required")
    headers = dict(observed.selected_headers)
    if len(headers) != len(observed.selected_headers):
        raise WebClientAuthStageHeld("Ambiguous selected response headers")
    content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    detector = None
    candidate_ids: tuple[str, ...] = ()
    if (observed.status == 200 and content_type in {"text/html", "application/xhtml+xml"}
            and observed.body):
        try:
            origin, document_path = _check_scope(stage, authorization,
                reviewed_scope, _now(current_clock))
            detector = detect_client_side_auth_html(observed.body,
                document_path=document_path, origin=origin)
        except ClientSideAuthHeld as exc:
            raise WebClientAuthStageHeld("Complete HTML static review unavailable") from exc
        if detector["status"] == "suspected_client_side_auth":
            candidate_ids = (_sha((stage.report_id + ":" +
                detector["html_sha256"] + ":client-side-auth").encode("ascii")),)
    safe_headers = {key: _sha(value.encode("utf-8"))
        for key, value in headers.items()}
    value = {
        "profile": PROFILE,
        "stage_report_id": stage.report_id,
        "scope_binding_sha256": stage.scope_binding_sha256,
        "authorization_id": stage.authorization_id,
        "owner_id": stage.owner_id,
        "program_id": program_id,
        "policy_sha256": stage.policy_sha256,
        "target_sha256": _sha(stage.target.encode("ascii")),
        "request_method": "GET",
        "requests_used": 1,
        "response_status": observed.status,
        "response_body_sha256": observed.sha256,
        "response_body_bytes": len(observed.body),
        "response_peer_sha256": _sha(peer.encode("ascii")),
        "selected_response_header_value_sha256s": safe_headers,
        "detector_report_sha256": None if detector is None else _sha(_json(detector)),
        "detector_status": "not_html" if detector is None else detector["status"],
        "inline_script_count": 0 if detector is None else detector["inline_script_count"],
        "pattern_count": 0 if detector is None else detector["candidate_count"],
        "candidate_ids": list(candidate_ids),
        "native_evidence_capture_requested": bool(candidate_ids and
                                                    native_evidence_sink is not None),
        "verification": "unverified_static_pattern",
        "verified_bug": False,
        "report_eligible": False,
        "submission_authorized": False,
    }
    encoded = _json(value)
    recheck()
    if candidate_ids and native_evidence_sink is not None:
        native_evidence = json.dumps({
            "profile": PROFILE,
            "stage_report_id": stage.report_id,
            "target": stage.target,
            "request_method": "GET",
            "response_status": observed.status,
            "response_peer": peer,
            "selected_headers": headers,
            "response_body_base64": base64.b64encode(observed.body).decode("ascii"),
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
           allow_nan=False).encode("ascii")
        if len(native_evidence) > 256 * 1024:
            raise WebClientAuthStageHeld("Native evidence exceeds its bound")
        try:
            native_evidence_sink(stage, _sha(encoded), candidate_ids[0],
                                 native_evidence)
        except Exception as exc:
            raise WebClientAuthStageHeld(
                "Encrypted candidate evidence could not be retained") from exc
        recheck()
    report_store.save_redacted_native_report(stage, encoded)
    if report_store.load_redacted_native_report(stage, _sha(encoded)) != encoded:
        raise WebClientAuthStageHeld("Saved native scanner report changed")
    recheck()
    return StageResult(_sha(encoded), candidate_ids, 1, True,
                       redacted_native_report=encoded)
