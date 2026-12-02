"""Exact, read-only intake for the one simulated AmCyberWorld source program.

The board is data, never scan authorization. This reader cannot select a new
repository, target host, executable, or report destination from remote text.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import urllib.error
import urllib.request


BOARD_URL = "https://sirunchat.com/bounty-lab/program.json"
SCHEMA = "chosenbbh-simulated-bounty-program-v1"
REPOSITORY = "https://github.com/theprology/amcyberworld"
ORIGIN = REPOSITORY + ".git"
CHECKOUT = ".local/amcyberworld-readonly-audit"
MAX_MANIFEST_BYTES = 8192
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")


class DemoFeedDenied(ValueError):
    """The simulated listing or pinned local checkout is unavailable."""


@dataclass(frozen=True)
class DemoProgram:
    program_id: str
    policy_sha256: str
    checkout: Path
    commit_sha: str
    expires_at: datetime
    retained_until: datetime
    max_runtime_seconds: int
    max_result_bytes: int
    max_source_files: int
    max_source_bytes: int


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise DemoFeedDenied("Duplicate program field")
        value[key] = item
    return value


def _utc(value):
    if type(value) is not str or not value.endswith("Z"):
        raise DemoFeedDenied("UTC program deadline required")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DemoFeedDenied("UTC program deadline required") from exc
    if parsed.tzinfo != timezone.utc:
        raise DemoFeedDenied("UTC program deadline required")
    return parsed


def load_program(data: bytes, *, expected_sha256: str, workspace: Path,
                 now: datetime | None = None) -> DemoProgram:
    """Bind one small listing to the exact locally reviewed board bytes."""
    if (type(data) is not bytes or len(data) > MAX_MANIFEST_BYTES
            or type(expected_sha256) is not str or not _HEX64.fullmatch(expected_sha256)):
        raise DemoFeedDenied("Exact bounded board manifest required")
    digest = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(digest, expected_sha256):
        raise DemoFeedDenied("Board manifest changed after review")
    try:
        item = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise DemoFeedDenied("Board manifest is invalid") from exc
    if type(item) is not dict:
        raise DemoFeedDenied("Board program must be an object")
    source = item.get("source_repository")
    limits = item.get("limits")
    retention = item.get("evidence_retention")
    live = item.get("live_domain")
    permissions = item.get("permissions")
    if (item.get("schema") != SCHEMA or item.get("program_id") != "amcyberworld-source-demo"
            or item.get("simulation") is not True or item.get("status") != "local_source_demo"
            or item.get("repository_url") != REPOSITORY
            or item.get("policy_reference") != "lab://amcyberworld/source-demo-v1"
            or type(source) is not dict or type(limits) is not dict
            or type(retention) is not dict or type(live) is not dict
            or type(permissions) is not dict):
        raise DemoFeedDenied("Only the reviewed simulated source program is allowed")
    commit = source.get("commit_sha")
    if (source.get("scope_kind") != "pinned_local_checkout"
            or source.get("workspace_relative_path") != CHECKOUT
            or source.get("origin_url") != ORIGIN
            or type(commit) is not str or not _HEX40.fullmatch(commit)
            or source.get("require_clean_checkout") is not True
            or source.get("network_fetch_allowed") is not False
            or source.get("source_modification_allowed") is not False):
        raise DemoFeedDenied("Board source binding differs from reviewed checkout")
    allowed = item.get("allowed_test_types")
    if (type(allowed) is not list or len(allowed) != 3
            or any(type(name) is not str for name in allowed) or set(allowed) != {
            "read_only_static_code_analysis", "read_only_dependency_manifest_review",
            "redacted_secret_pattern_review"}):
        raise DemoFeedDenied("Board test types differ from offline source checks")
    desired = item.get("desired_finding_classes")
    expected_classes = {
        "broken_access_control_pii_exposure", "unsafe_uploads_storage", "injection",
        "review_application_state_integrity", "exposed_secrets",
        "outdated_dependencies", "deployment_misconfiguration",
    }
    if (type(desired) is not list or len(desired) != len(expected_classes)
            or any(type(row) is not dict or set(row) != {"id", "label", "status"}
                   or type(row["id"]) is not str or type(row["label"]) is not str
                   or not 1 <= len(row["label"]) <= 100
                   or row["status"] != "hypothesis" for row in desired)
            or {row["id"] for row in desired} != expected_classes):
        raise DemoFeedDenied("Board finding categories must remain hypotheses")
    if (type(limits.get("external_network_requests")) is not int
            or limits["external_network_requests"] != 0
            or type(limits.get("max_new_spend_usd")) is not int
            or limits["max_new_spend_usd"] != 0
            or type(limits.get("max_source_files")) is not int
            or not 1 <= limits["max_source_files"] <= 100
            or type(limits.get("max_source_bytes")) is not int
            or not 1 <= limits["max_source_bytes"] <= 10_000_000
            or type(limits.get("max_runtime_seconds_per_check")) is not int
            or not 1 <= limits["max_runtime_seconds_per_check"] <= 120
            or type(limits.get("max_result_bytes")) is not int
            or not 1 <= limits["max_result_bytes"] <= 65_536):
        raise DemoFeedDenied("Board resource limits are not bounded")
    if (live.get("hostname") != "amcyberworld.com"
            or live.get("active") is not False
            or live.get("network_testing_allowed") is not False
            or permissions.get("requires_separate_scanner_approval") is not True
            or permissions.get("live_target_testing") is not False
            or permissions.get("report_submission") is not False
            or permissions.get("payment_collection") is not False
            or retention.get("raw_source_copy_retained") is not False
            or retention.get("raw_secret_values_retained") is not False):
        raise DemoFeedDenied("Board cannot authorize live scans or submissions")
    start = _utc(item.get("valid_from_utc"))
    expiry = _utc(item.get("expires_at_utc"))
    retained = _utc(retention.get("expires_at_utc"))
    current = now if now is not None else datetime.now(timezone.utc)
    if (not isinstance(current, datetime) or current.tzinfo is None
            or not start <= current < retained <= expiry):
        raise DemoFeedDenied("Board program is not current")
    root = Path(workspace)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise DemoFeedDenied("Exact workspace directory required")
    root = root.resolve(strict=True)
    return DemoProgram(item["program_id"], digest, root / CHECKOUT, commit,
                       expiry, retained, limits["max_runtime_seconds_per_check"],
                       limits["max_result_bytes"], limits["max_source_files"],
                       limits["max_source_bytes"])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, _request, _file, _code, _message, _headers, _url):
        return None


def fetch_hosted_manifest(url: str = BOARD_URL) -> bytes:
    """One verified-TLS read from the exact hosted board, with no redirect."""
    if url != BOARD_URL:
        raise DemoFeedDenied("Exact hosted board URL required")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    request = urllib.request.Request(url, headers={"Accept": "application/json"},
                                     method="GET")
    try:
        with opener.open(request, timeout=5) as response:
            if response.status != 200:
                raise DemoFeedDenied("Hosted board did not return its manifest")
            data = response.read(MAX_MANIFEST_BYTES + 1)
    except (OSError, urllib.error.URLError) as exc:
        raise DemoFeedDenied("Hosted board manifest is unavailable") from exc
    if len(data) > MAX_MANIFEST_BYTES:
        raise DemoFeedDenied("Hosted board manifest exceeds limit")
    return data


def verify_checkout(program: DemoProgram) -> tuple[int, int]:
    """Accept only a clean, exact local Git revision; never fetch or execute it."""
    root = program.checkout
    if (not root.is_dir() or root.is_symlink() or root.parent.is_symlink()
            or root.resolve() != root):
        raise DemoFeedDenied("Pinned local checkout unavailable")

    def git(*args):
        environment = {"PATH": "/usr/bin:/bin", "HOME": "/dev/null",
                       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                       "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
        try:
            return subprocess.run(["git", "-c", "core.fsmonitor=false",
                "-c", "core.hooksPath=/dev/null",
                "-c", "core.untrackedCache=false", "-C", str(root), *args],
                env=environment, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=5, check=True).stdout
        except (OSError, subprocess.CalledProcessError,
                subprocess.TimeoutExpired) as exc:
            raise DemoFeedDenied("Pinned local Git checkout unavailable") from exc

    if (git("rev-parse", "HEAD").decode("ascii").strip() != program.commit_sha
            or git("remote", "get-url", "origin").decode("utf-8").strip() != ORIGIN
            or git("status", "--porcelain=v1", "--untracked-files=all")):
        raise DemoFeedDenied("Checkout origin, commit, or clean state changed")
    names = git("ls-files", "-z").split(b"\x00")
    if names and names[-1] == b"":
        names.pop()
    if not names or len(names) > program.max_source_files:
        raise DemoFeedDenied("Checkout exceeds file limit")
    total = 0
    for raw in names:
        try:
            name = raw.decode("utf-8")
        except UnicodeError as exc:
            raise DemoFeedDenied("Checkout path is invalid") from exc
        relative = PurePosixPath(name)
        if (relative.is_absolute() or not relative.parts
                or any(part in {".", ".."} for part in relative.parts)):
            raise DemoFeedDenied("Checkout path is invalid")
        current = root
        for part in relative.parts:
            current = current / part
            try:
                info = current.lstat()
            except OSError as exc:
                raise DemoFeedDenied("Checkout file disappeared") from exc
            if stat.S_ISLNK(info.st_mode):
                raise DemoFeedDenied("Checkout contains tracked link")
        if not stat.S_ISREG(info.st_mode):
            raise DemoFeedDenied("Checkout contains non-file entry")
        total += info.st_size
        if total > program.max_source_bytes:
            raise DemoFeedDenied("Checkout exceeds byte limit")
    return len(names), total
