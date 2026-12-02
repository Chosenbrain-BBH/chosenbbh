"""Pinned Nuclei execution for the configured private website fixture."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess  # nosec B404
import tempfile
import time
from urllib.parse import urlsplit


VERSION = "3.11.1"
BINARY_BYTES = 143_294_626
BINARY_SHA256 = "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251"
PROFILE = "owned-web-nuclei-v1"
TEMPLATE_ID = "chosenbbh-owned-status-debug-v1"
MAX_OUTPUT_BYTES = 64_000
TEMPLATE = f"""id: {TEMPLATE_ID}

info:
  name: Owned fixture debug status
  author: chosenbbh
  severity: info

http:
  - method: GET
    path:
      - \"{{{{BaseURL}}}}/status\"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        part: body
        words:
          - '\"debug\": true'
          - '\"internal_note\"'
        condition: and
"""
TEMPLATE_SHA256 = hashlib.sha256(TEMPLATE.encode("utf-8")).hexdigest()


class OwnedWebNucleiDenied(ValueError):
    """The configured executable, target, run, or output failed verification."""


def enabled() -> bool:
    value = os.environ.get("CHOSENBBH_OWNED_WEB_NUCLEI_ENABLED", "false").strip().lower()
    if value not in {"true", "false"}:
        raise OwnedWebNucleiDenied("Nuclei enablement must be true or false")
    return value == "true"


def _origin(value: str) -> str:
    if type(value) is not str:
        raise OwnedWebNucleiDenied("Exact private fixture origin required")
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise OwnedWebNucleiDenied("Exact private fixture origin required")
    return value.rstrip("/")


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _binary() -> Path:
    value = os.environ.get("CHOSENBBH_NUCLEI_BINARY", "").strip()
    path = Path(value)
    if not value or not path.is_absolute():
        raise OwnedWebNucleiDenied("Exact Nuclei executable path required")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise OwnedWebNucleiDenied("Pinned Nuclei executable is unavailable") from exc
    if (not stat.S_ISREG(metadata.st_mode) or path.is_symlink()
            or metadata.st_size != BINARY_BYTES or _digest(path) != BINARY_SHA256
            or metadata.st_mode & 0o111 == 0):
        raise OwnedWebNucleiDenied("Pinned Nuclei executable differs")
    return path


def _environment(root: Path) -> dict[str, str]:
    return {
        "HOME": str(root),
        "TMPDIR": str(root),
        "XDG_CONFIG_HOME": str(root),
        "XDG_CACHE_HOME": str(root),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "NO_PROXY": "*",
    }


def _run(argv: list[str], root: Path, *, timeout: int,
         authorization_check=None) -> subprocess.CompletedProcess:
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        try:
            if (authorization_check is not None
                    and not authorization_check()):
                raise OwnedWebNucleiDenied("Target authorization was revoked")
            process = subprocess.Popen(  # nosec B603
                argv, cwd=root, env=_environment(root),
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
            deadline = time.monotonic() + timeout
            while process.poll() is None:
                if (authorization_check is not None
                        and not authorization_check()):
                    process.kill()
                    process.wait()
                    raise OwnedWebNucleiDenied("Target authorization was revoked")
                if time.monotonic() >= deadline:
                    process.kill()
                    process.wait()
                    raise OwnedWebNucleiDenied("Pinned Nuclei process timed out")
                time.sleep(0.1)
        except OSError as exc:
            raise OwnedWebNucleiDenied("Pinned Nuclei process failed") from exc
        if stdout.tell() > MAX_OUTPUT_BYTES or stderr.tell() > MAX_OUTPUT_BYTES:
            raise OwnedWebNucleiDenied("Nuclei output exceeded its limit")
        stdout.seek(0); stderr.seek(0)
        return subprocess.CompletedProcess(
            argv, process.returncode, stdout.read(), stderr.read())


def _observations(raw: bytes, origin: str) -> list[dict]:
    try:
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise OwnedWebNucleiDenied("Nuclei returned malformed JSONL") from exc
    if len(rows) != 1:
        raise OwnedWebNucleiDenied("Nuclei fixture result differed from its contract")
    row = rows[0]
    matched = row.get("matched-at")
    if (type(row) is not dict or row.get("template-id") != TEMPLATE_ID
            or type(matched) is not str or matched.rstrip("/") != origin + "/status"):
        raise OwnedWebNucleiDenied("Nuclei fixture result differed from its contract")
    evidence = json.dumps(row, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return [{
        "kind": "possible_information_disclosure",
        "path": "/status",
        "status": "suspected",
        "evidence": "Pinned Nuclei template matched debug and internal status fields",
        "evidence_sha256": hashlib.sha256(evidence).hexdigest(),
    }]


def scan(origin: str, *, allowed_origin: str, authorization_check=None) -> dict:
    target = _origin(origin)
    if target != _origin(allowed_origin):
        raise OwnedWebNucleiDenied("Nuclei target differs from the configured private fixture")
    if authorization_check is not None and not authorization_check():
        raise OwnedWebNucleiDenied("Target authorization was revoked")
    binary = _binary()
    with tempfile.TemporaryDirectory(prefix="chosenbbh-owned-nuclei-") as temporary:
        root = Path(temporary).resolve()
        root.chmod(0o700)
        version = _run([str(binary), "-version", "-duc", "-ni"], root,
                       timeout=10, authorization_check=authorization_check)
        version_output = version.stdout + version.stderr
        if version.returncode != 0 or b"3.11.1" not in version_output:
            raise OwnedWebNucleiDenied("Pinned Nuclei version check failed")
        template = root / "owned-status.yaml"
        template.write_text(TEMPLATE, encoding="utf-8")
        template.chmod(0o600)
        if authorization_check is not None and not authorization_check():
            raise OwnedWebNucleiDenied("Target authorization was revoked")
        result = _run([
            str(binary), "-u", target, "-t", str(template),
            "-duc", "-ni", "-nc", "-silent", "-jsonl", "-omit-raw",
            "-rl", "2", "-c", "1", "-timeout", "2", "-retries", "0",
            "-max-host-error", "1",
        ], root, timeout=30, authorization_check=authorization_check)
        if (result.returncode != 0
                or template.read_text(encoding="utf-8") != TEMPLATE):
            raise OwnedWebNucleiDenied("Pinned Nuclei fixture scan failed")
        observations = _observations(result.stdout, target)
    if _digest(binary) != BINARY_SHA256:
        raise OwnedWebNucleiDenied("Pinned Nuclei executable changed during execution")
    return {
        "profile": PROFILE,
        "tool": "nuclei",
        "tool_version": VERSION,
        "binary_sha256": BINARY_SHA256,
        "template_sha256": TEMPLATE_SHA256,
        "origin": target,
        "request_count": 1,
        "status": "succeeded",
        "observations": observations,
        "validation_performed": False,
        "report_eligible": False,
        "submission_authorized": False,
    }
