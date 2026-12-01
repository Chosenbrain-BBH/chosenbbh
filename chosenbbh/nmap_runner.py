"""Run pinned Nmap only against two generated, owned 127.0.0.1 TCP ports.

This is an execution component for a separately authorized scanner queue, not
target discovery or a finding validator. Its approval source is a fixed local
file; no caller can provide a host, port, Nmap flag, or program target.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import signal
import socket
import subprocess  # nosec B404
import tempfile
import time
from typing import Callable, Mapping
import uuid
import xml.etree.ElementTree as ET  # nosec B405

from chosenbbh.policy import PolicyDenied
from chosenbbh.tool_adapters import config_cloud
from scripts import install_discovery_tools as discovery


FIXTURE_NAME = "owned-nmap-fixture.txt"
FIXTURE_BYTES = b"chosenbbh owned nmap loopback fixture v1\n"
FIXTURE_SHA256 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
PROFILE = {"kind": "owned_loopback_fixture", "max_ports": 2}
FIXED_BINARY = discovery.DEST / f"nmap-v{discovery.NMAP_VERSION}" / "bin/nmap"
MAX_REPORT_BYTES = 64_000
MAX_STDERR_BYTES = 16_000
MAX_SECONDS = 20
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class NmapRunDenied(RuntimeError):
    """An exact owned source, pinned binary, or bounded local run failed."""


def _uuid(value: object) -> bool:
    if type(value) is not str:
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _approval(approval: Mapping, job_id: str, lease_check: Callable[[], None]):
    if not isinstance(approval, Mapping) or not _uuid(job_id) or not callable(lease_check):
        raise PolicyDenied("Exact leased owned Nmap job required")
    required = ("owner_id", "program_id", "policy_reference", "policy_sha256",
                "policy_collected_at", "policy_expires_at", "source_path",
                "source_sha256", "tool", "expected_version", "expected_executable_path",
                "expected_executable_sha256", "expires_at", "retained_until", "profile")
    if any(key not in approval for key in required):
        raise PolicyDenied("Current exact owned Nmap approval required")
    now = int(time.time())
    dates = tuple(approval[key] for key in (
        "policy_collected_at", "retained_until", "expires_at", "policy_expires_at"))
    if (not _uuid(approval["owner_id"])
            or any(type(approval[key]) is not str or not 1 <= len(approval[key]) <= limit
                   or not approval[key].strip() or "\x00" in approval[key]
                   for key, limit in (
                       ("program_id", 200), ("policy_reference", 2000)))
            or type(approval["policy_sha256"]) is not str
            or _SHA256.fullmatch(approval["policy_sha256"]) is None
            or type(approval["source_sha256"]) is not str
            or approval["source_sha256"] != FIXTURE_SHA256
            or type(approval["expected_executable_sha256"]) is not str
            or _SHA256.fullmatch(approval["expected_executable_sha256"]) is None
            or approval["tool"] != "nmap"
            or approval["expected_version"] != discovery.NMAP_VERSION
            or approval["expected_executable_path"] != str(FIXED_BINARY)
            or type(approval["profile"]) is not dict or approval["profile"] != PROFILE
            or type(approval["profile"].get("max_ports")) is not int
            or any(type(date) is not int for date in dates)
            or not dates[0] <= now < dates[1] <= dates[2] <= dates[3]):
        raise PolicyDenied("Fixed, current, bounded owned Nmap approval required")
    if type(approval["source_path"]) is not str:
        raise PolicyDenied("Fixed owned Nmap fixture file required")
    path = Path(approval["source_path"])
    if (not path.is_absolute() or path.name != FIXTURE_NAME
            or ".." in path.parts or str(path) != approval["source_path"]):
        raise PolicyDenied("Fixed owned Nmap fixture file required")
    lease_check()
    content, metadata = config_cloud._read_exact(path, FIXTURE_SHA256,
                                                  len(FIXTURE_BYTES), private=True)
    if content != FIXTURE_BYTES:
        raise PolicyDenied("Owned Nmap fixture bytes differ from fixed profile")
    lease_check()
    try:
        installed = discovery.verify_nmap(discovery.load_manifest()["tools"]["nmap"])
    except (OSError, discovery.InstallError) as exc:
        raise NmapRunDenied("Pinned local Nmap installation is unavailable") from exc
    if (installed["path"] != str(FIXED_BINARY)
            or installed["binary_sha256"] != approval["expected_executable_sha256"]
            or installed["version"] != discovery.NMAP_VERSION):
        raise PolicyDenied("Nmap executable differs from exact approval")
    lease_check()
    return path, metadata


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired as exc:
        raise NmapRunDenied("Nmap process did not terminate") from exc


def _run(binary: Path, arguments: list[str], workspace: Path,
         lease_check: Callable[[], None], timeout_seconds: int) -> bytes:
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS:
        raise NmapRunDenied("Finite Nmap fixture deadline required")
    environment = {"HOME": str(workspace), "TMPDIR": str(workspace),
                   "XDG_CONFIG_HOME": str(workspace), "XDG_CACHE_HOME": str(workspace),
                   "CLANG_MODULE_CACHE_PATH": str(workspace / "clang-cache"),
                   "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    output_path, error_path = workspace / "nmap.xml", workspace / "nmap.stderr"
    try:
        command = discovery._sandbox_command(
            workspace, [str(binary), *arguments], loopback=True)
        with output_path.open("xb") as output, error_path.open("xb") as errors:
            process = subprocess.Popen(
                command, cwd=workspace, env=environment, stdin=subprocess.DEVNULL,
                stdout=output, stderr=errors, close_fds=True, start_new_session=True)
            deadline = time.monotonic() + timeout_seconds
            try:
                while process.poll() is None:
                    lease_check()
                    if time.monotonic() >= deadline:
                        raise NmapRunDenied("Nmap owned fixture exceeded deadline")
                    if (output_path.stat().st_size > MAX_REPORT_BYTES
                            or error_path.stat().st_size > MAX_STDERR_BYTES):
                        raise NmapRunDenied("Nmap owned fixture output exceeded limit")
                    time.sleep(0.025)
            except BaseException:
                _stop(process)
                raise
            lease_check()
            if (process.returncode != 0 or output_path.stat().st_size > MAX_REPORT_BYTES
                    or error_path.stat().st_size > MAX_STDERR_BYTES):
                raise NmapRunDenied("Nmap owned fixture failed or exceeded output limit")
        report = output_path.read_bytes()
        if not report or len(report) > MAX_REPORT_BYTES:
            raise NmapRunDenied("Nmap owned fixture report is empty or oversized")
        return report
    except (OSError, discovery.InstallError) as exc:
        raise NmapRunDenied("Sandboxed Nmap owned fixture unavailable") from exc


def _states(report: bytes, open_port: int, closed_port: int) -> None:
    # The pinned Nmap binary emits this exact empty DTD. Strip only that line
    # before XML parsing; any additional entity/DTD content fails closed.
    if b"<!DOCTYPE nmaprun>\n" not in report:
        raise NmapRunDenied("Nmap fixture report lacks fixed declaration")
    safe = report.replace(b"<!DOCTYPE nmaprun>\n", b"", 1)
    if b"<!DOCTYPE" in safe or b"<!ENTITY" in safe:
        raise NmapRunDenied("Nmap fixture report contains unexpected declarations")
    try:
        root = ET.fromstring(safe)  # nosec B314
        hosts = root.findall("host")
        if (root.tag != "nmaprun" or root.attrib.get("scanner") != "nmap"
                or len(hosts) != 1 or hosts[0].find(".//script") is not None):
            raise NmapRunDenied("Nmap fixture report differs from bounded scan")
        addresses = hosts[0].findall("address")
        ports = hosts[0].findall("ports/port")
        if (len(addresses) != 1 or addresses[0].attrib.get("addr") != "127.0.0.1"
                or addresses[0].attrib.get("addrtype") != "ipv4" or len(ports) != 2):
            raise NmapRunDenied("Nmap fixture report includes unexpected asset or ports")
        states = {int(port.attrib["portid"]): port.find("state").attrib["state"]
                  for port in ports if port.attrib.get("protocol") == "tcp"}
    except (ET.ParseError, AttributeError, KeyError, TypeError, ValueError) as exc:
        raise NmapRunDenied("Nmap fixture report is malformed") from exc
    if states != {open_port: "open", closed_port: "closed"}:
        raise NmapRunDenied("Nmap fixture port states differ from owned sockets")


def run_owned_nmap_fixture(approval: Mapping, *, job_id: str,
                           lease_check: Callable[[], None], timeout_seconds: int = 20) -> dict:
    """Check exactly two generated 127.0.0.1 ports and return a redacted receipt."""
    path, metadata = _approval(approval, job_id, lease_check)
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS:
        raise NmapRunDenied("Finite Nmap fixture deadline required")
    try:
        with (socket.socket(socket.AF_INET, socket.SOCK_STREAM) as opened,
              socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed):
            opened.bind(("127.0.0.1", 0))
            opened.listen(1)
            closed.bind(("127.0.0.1", 0))
            open_port, closed_port = opened.getsockname()[1], closed.getsockname()[1]
            closed.close()
            arguments = discovery._nmap_arguments(open_port, closed_port)
            if arguments[-1] != "127.0.0.1" or open_port == closed_port:
                raise NmapRunDenied("Nmap fixture target differs from owned loopback")
            lease_check()
            with tempfile.TemporaryDirectory(prefix="chosenbbh-owned-nmap-") as temporary:
                workspace = Path(temporary).resolve()
                workspace.chmod(0o700)
                report = _run(FIXED_BINARY, arguments, workspace, lease_check, timeout_seconds)
            lease_check()
            _states(report, open_port, closed_port)
    except OSError as exc:
        raise NmapRunDenied("Owned loopback TCP sockets unavailable") from exc
    config_cloud._assert_same(path, metadata)
    try:
        verified = discovery.verify_nmap(discovery.load_manifest()["tools"]["nmap"])
    except (OSError, discovery.InstallError) as exc:
        raise NmapRunDenied("Pinned Nmap changed after owned fixture") from exc
    if verified["binary_sha256"] != approval["expected_executable_sha256"]:
        raise NmapRunDenied("Pinned Nmap changed after owned fixture")
    lease_check()
    source_path = approval["source_path"]
    return {"tool": "nmap", "tool_version": discovery.NMAP_VERSION,
            "owner_id": approval["owner_id"], "program_id": approval["program_id"],
            "policy_reference": approval["policy_reference"],
            "policy_sha256": approval["policy_sha256"],
            "asset_id": hashlib.sha256(source_path.encode()).hexdigest(),
            "source_sha256": FIXTURE_SHA256,
            "executable_sha256": approval["expected_executable_sha256"],
            "report_sha256": hashlib.sha256(report).hexdigest(),
            "execution_mode": "bounded_owned_loopback_nmap",
            "native_execution": True, "scanner_execution_performed": True,
            "loopback_only": True, "real_target_scanned": False,
            "ports_checked": 2, "suspected_count": 0, "observations": [],
            "validation_performed": False, "report_eligible": False,
            "submission_authorized": False}
