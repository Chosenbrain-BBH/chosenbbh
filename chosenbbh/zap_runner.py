"""Bounded ZAP active-scan proof for an approved, disposable loopback fixture.

The caller supplies a checked scanner approval and a lease checker. This
module deliberately has no target URL argument or production worker wiring.
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import tempfile
from threading import Thread
import time
from typing import Callable, Mapping

from scripts.install_zap_local import (
    DEST, VERSION, _java, _private_dest, _sandbox, _tree_identity, _verify_install,
    load_manifest,
)


FIXTURE_NAME = "owned-zap-fixture.html"
FIXTURE_BYTES = (b"<!doctype html><html><body>chosenbbh-owned-zap-fixture</body></html>\n")
FIXTURE_SHA256 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
JAR_SHA256 = "015dda4709b5ef79736086bb41e8e2a4e95b04cf6625f14d6bcc02b197c99c0c"
LAUNCHER_SHA256 = "14cbae7c389e1b9fdbfe43dab82163f44e486a391792f1fc74e77e7092f38999"
MAX_RUNTIME_SECONDS = 55
MAX_REQUESTS = 12
HEX = re.compile(r"[0-9a-f]{64}\Z")


class ZapRunDenied(RuntimeError):
    """The pinned fixture, approval, lease, runtime, or receipt was invalid."""


def _pinned_fixture(approval: Mapping) -> Path:
    raw = approval.get("source_path")
    if type(raw) is not str:
        raise ZapRunDenied("Exact owned ZAP fixture path required")
    path = Path(raw)
    if (not path.is_absolute() or path.name != FIXTURE_NAME
            or path.resolve() != path):
        raise ZapRunDenied("Only canonical owned ZAP fixture file is supported")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or info.st_size != len(FIXTURE_BYTES)):
        raise ZapRunDenied("Owned ZAP fixture must be bounded and private")
    with path.open("rb") as source:
        opened = os.fstat(source.fileno())
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ZapRunDenied("Owned ZAP fixture changed while opening")
        body = source.read(len(FIXTURE_BYTES) + 1)
    if (body != FIXTURE_BYTES or approval.get("source_sha256") != FIXTURE_SHA256
            or path.lstat().st_mtime_ns != info.st_mtime_ns):
        raise ZapRunDenied("Owned ZAP fixture differs from approved bytes")
    return path


def _approval(approval: Mapping, root: Path) -> Path:
    if not isinstance(approval, Mapping):
        raise ZapRunDenied("Checked ZAP approval required")
    now = int(time.time())
    moments = ("policy_collected_at", "policy_expires_at", "expires_at", "retained_until")
    if any(type(approval.get(key)) is not int for key in moments):
        raise ZapRunDenied("Finite approved ZAP policy dates required")
    if not (approval["policy_collected_at"] <= now < approval["retained_until"]
            <= approval["expires_at"] <= approval["policy_expires_at"]):
        raise ZapRunDenied("ZAP approval or policy has expired")
    for key, maximum in (("id", 64), ("owner_id", 64), ("program_id", 200),
                         ("policy_reference", 2000)):
        value = approval.get(key)
        if type(value) is not str or not 1 <= len(value) <= maximum or "\x00" in value:
            raise ZapRunDenied("Bounded ZAP approval provenance required")
    if (approval.get("active") is not True or approval.get("tool") != "zap"
            or approval.get("expected_version") != VERSION
            or approval.get("profile") != {"kind": "owned_loopback_fixture",
                                           "max_requests": MAX_REQUESTS}
            or approval.get("expected_executable_path") != str(root / "zap.sh")
            or approval.get("expected_executable_sha256") != LAUNCHER_SHA256
            or type(approval.get("policy_sha256")) is not str
            or HEX.fullmatch(approval["policy_sha256"]) is None):
        raise ZapRunDenied("ZAP approval differs from fixed local profile")
    return _pinned_fixture(approval)


def _check_lease(approval: Mapping, check: Callable[[], Mapping], root: Path) -> None:
    checked = check()
    if not isinstance(checked, Mapping):
        raise ZapRunDenied("ZAP lease checker returned no approval")
    keys = ("id", "owner_id", "program_id", "policy_reference", "policy_sha256",
            "source_path", "source_sha256", "expected_executable_path",
            "expected_executable_sha256", "expires_at", "retained_until", "profile")
    if any(checked.get(key) != approval.get(key) for key in keys):
        raise ZapRunDenied("ZAP lease approval changed")
    _approval(checked, root)


def _plan(fixture_port: int, report_dir: Path) -> str:
    if type(fixture_port) is not int or not 1 <= fixture_port <= 65535:
        raise ZapRunDenied("Owned ZAP fixture port required")
    url = f"http://127.0.0.1:{fixture_port}/{FIXTURE_NAME}"
    return ("env:\n"
            "  contexts:\n"
            "    - name: owned-localhost\n"
            f"      urls: ['{url}']\n"
            "  parameters:\n"
            "    failOnError: true\n"
            "    failOnWarning: true\n"
            "jobs:\n"
            "  - type: requestor\n"
            "    requests:\n"
            f"      - url: '{url}'\n"
            "        method: GET\n"
            "        responseCode: 200\n"
            "  - type: activeScan\n"
            "    parameters:\n"
            "      context: owned-localhost\n"
            f"      url: '{url}'\n"
            "      maxRuleDurationInMins: 1\n"
            "      maxScanDurationInMins: 1\n"
            "      threadPerHost: 1\n"
            "      delayInMs: 100\n"
            "      maxAlertsPerRule: 1\n"
            "    policyDefinition:\n"
            "      defaultStrength: Low\n"
            "      defaultThreshold: 'Off'\n"
            "      rules:\n"
            "        - id: 0\n"
            "          strength: Low\n"
            "          threshold: Low\n"
            "  - type: passiveScan-wait\n"
            "    parameters:\n"
            "      maxDuration: 1\n"
            "  - type: report\n"
            "    parameters:\n"
            "      template: traditional-json\n"
            f"      reportDir: '{report_dir}'\n"
            "      reportFile: owned-zap-report.json\n"
            "      displayReport: false\n")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _json_report(path: Path, expected_site: str) -> tuple[int, str]:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or not 0 < info.st_size <= 2_000_000):
        raise ZapRunDenied("Bounded private ZAP report required")
    body = path.read_bytes()
    try:
        doc = json.loads(body)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ZapRunDenied("ZAP report is malformed") from exc
    sites = doc.get("site", [])
    if type(sites) is dict:
        sites = [sites]
    if (type(sites) is not list or len(sites) != 1 or type(sites[0]) is not dict
            or sites[0].get("@name") != expected_site
            or str(doc.get("@version", "")) != VERSION):
        raise ZapRunDenied("ZAP report does not match owned loopback fixture")
    return len(body), hashlib.sha256(body).hexdigest()


def _terminate(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


def _tail(path: Path, size: int = 600) -> str:
    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        stream.seek(max(0, stream.tell() - size))
        return stream.read(size).decode("utf-8", "replace")


def run_owned_zap_fixture(approval: Mapping, *, job_id: str,
                          lease_check: Callable[[], Mapping], dest: Path = DEST) -> dict:
    """Run exactly one approved fixture with rule 0 and return scanner-safe metadata.

    `lease_check` must revalidate and extend the durable job lease. It is
    checked before, during, and after execution; no target URL is accepted.
    """
    if type(job_id) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", job_id):
        raise ZapRunDenied("Bounded scanner job identity required")
    if not callable(lease_check):
        raise ZapRunDenied("Live scanner lease checker required")
    dest = _private_dest(dest)
    spec = load_manifest()
    if spec["required_components"].get(f"zap-{VERSION}.jar") != JAR_SHA256:
        raise ZapRunDenied("Pinned ZAP core differs from reviewed release")
    root = _verify_install(spec, dest)
    source = _approval(approval, root)
    _check_lease(approval, lease_check, root)
    java = _java()
    request_paths: list[str] = []
    overflow = False

    class Handler(BaseHTTPRequestHandler):
        def parse_request(self):
            nonlocal overflow
            valid = super().parse_request()
            if valid:
                if len(request_paths) >= MAX_REQUESTS:
                    overflow = True
                    self.send_error(429)
                    return False
                request_paths.append(f"{self.command} {self.path}")
            return valid

        def _respond(self):
            if self.path != f"/{FIXTURE_NAME}":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(FIXTURE_BYTES)))
            self.end_headers()
            self.wfile.write(FIXTURE_BYTES)

        def do_GET(self):
            self._respond()

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    url_site = f"http://127.0.0.1:{port}"
    start = time.monotonic()
    proc = None
    try:
        with tempfile.TemporaryDirectory(prefix="run-", dir=dest) as raw:
            run_dir = Path(raw)
            plan = run_dir / "owned-plan.yaml"
            plan.write_text(_plan(port, run_dir), encoding="utf-8")
            plan.chmod(0o600)
            outpath, errpath = run_dir / "stdout.log", run_dir / "stderr.log"
            env = {"HOME": str(run_dir), "TMPDIR": str(run_dir),
                   "XDG_CONFIG_HOME": str(run_dir), "XDG_CACHE_HOME": str(run_dir),
                   "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                   "JAVA_TOOL_OPTIONS": "-XX:-UsePerfData -Djava.awt.headless=true -Djava.net.preferIPv4Stack=true"}
            command = [java, "-Xmx512m", "-jar", str(root / f"zap-{VERSION}.jar"),
                       "-cmd", "-silent", "-dir", str(run_dir), "-host", "127.0.0.1",
                       "-port", str(_free_port()), "-autorun", str(plan)]
            with outpath.open("wb") as stdout, errpath.open("wb") as stderr:
                proc = subprocess.Popen(_sandbox(command, run_dir, loopback=True),
                    cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                    stderr=stderr, start_new_session=True, umask=0o077)
                last_check = 0.0
                while proc.poll() is None:
                    elapsed = time.monotonic() - start
                    if overflow:
                        raise ZapRunDenied("ZAP fixture request cap exceeded")
                    if elapsed >= MAX_RUNTIME_SECONDS:
                        raise ZapRunDenied("ZAP fixture exceeded hard runtime limit")
                    if outpath.stat().st_size > 128_000 or errpath.stat().st_size > 128_000:
                        raise ZapRunDenied("ZAP diagnostic output exceeds bound")
                    if elapsed - last_check >= 2:
                        _check_lease(approval, lease_check, root)
                        if _pinned_fixture(approval) != source:
                            raise ZapRunDenied("Owned fixture path changed")
                        last_check = elapsed
                    time.sleep(0.1)
            if outpath.stat().st_size > 128_000 or errpath.stat().st_size > 128_000:
                raise ZapRunDenied("ZAP diagnostic output exceeds bound")
            if proc.returncode != 0 or overflow:
                detail = _tail(outpath) + _tail(errpath)
                raise ZapRunDenied("ZAP active fixture did not complete cleanly: " + detail)
            if (not 2 <= len(request_paths) <= MAX_REQUESTS
                    or any(line not in {f"GET /{FIXTURE_NAME}",
                                             f"GET /{FIXTURE_NAME}/"}
                           for line in request_paths)
                    or f"GET /{FIXTURE_NAME}" not in request_paths
                    or f"GET /{FIXTURE_NAME}/" not in request_paths):
                raise ZapRunDenied("ZAP active fixture request envelope differs")
            output = outpath.read_bytes().decode("utf-8", "replace")
            if ("Job activeScan started" not in output
                    or "Job activeScan finished" not in output
                    or "Automation plan warnings:" in output):
                raise ZapRunDenied("ZAP active scan completion was not proven")
            report_size, report_sha = _json_report(
                run_dir / "owned-zap-report.json", url_site)
            _check_lease(approval, lease_check, root)
            if _tree_identity(root) != (spec["installed_files"], spec["installed_tree_sha256"]):
                raise ZapRunDenied("Pinned ZAP distribution changed during execution")
            result = {"tool": "zap", "owner_id": approval["owner_id"],
                      "program_id": approval["program_id"],
                      "policy_reference": approval["policy_reference"],
                      "policy_sha256": approval["policy_sha256"],
                      "asset_id": hashlib.sha256(str(source).encode()).hexdigest(),
                      "tool_version": VERSION, "source_sha256": FIXTURE_SHA256,
                      "installed_tree_sha256": spec["installed_tree_sha256"],
                      "report_sha256": report_sha, "report_bytes": report_size,
                      "request_count": len(request_paths), "observations": [],
                      "scanner_execution_performed": True, "active_scan_performed": True,
                      "loopback_only": True, "real_target_scanned": False,
                      "validation_performed": False, "report_eligible": False,
                      "submission_authorized": False}
            return result
    finally:
        if proc is not None:
            _terminate(proc)
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
