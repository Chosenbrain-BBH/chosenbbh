"""Bounded, offline source security checks for one authorized server folder.

Only redacted finding metadata and digests leave this module. Source bytes are
captured from regular files, scanned in a private temporary directory, and then
discarded. The worker container supplies the stronger isolation boundary: a
read-only source mount, read-only root filesystem, dropped capabilities and no
Internet-facing network.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata


MAX_FILES = 20_000
MAX_ENTRIES = 100_000
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 512_000_000
MAX_FINDINGS = 2_000
MAX_BANDIT_OUTPUT = 20_000_000
EXCLUDED_DIRECTORIES = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "vendor",
    "dist", "build", "coverage", ".next", "target", ".terraform",
    ".gradle", ".idea", "Pods", ".build", "__pycache__",
})
TEXT_SUFFIXES = frozenset({
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".php",
    ".go", ".java", ".rb", ".c", ".h", ".cpp", ".cc", ".cxx",
    ".cs", ".kt", ".kts", ".rs", ".swift", ".sol", ".sh", ".bash",
    ".dart", ".html", ".htm", ".scala", ".lua", ".sql", ".yaml",
    ".yml", ".json", ".toml", ".tf", ".tfvars", ".ini", ".conf",
    ".env", ".xml", ".properties", ".gradle",
})
TEXT_NAMES = frozenset({
    "Dockerfile", "Containerfile", "Makefile", "requirements.txt",
    "Pipfile", "Gemfile", "go.mod", "Cargo.toml", "composer.json",
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
})
_SECRET_NAME = re.compile(
    r"(?i)(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|"
    r"private[_-]?key|client[_-]?secret|database[_-]?url)")
_ASSIGNMENT = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]{1,100})\s*[:=]\s*[\"']?([^\"'#\s][^#]{5,})")
_PLACEHOLDERS = frozenset({
    "changeme", "change_me", "replace_me", "placeholder", "example",
    "sample", "your_secret", "your_password", "your_token", "not_set",
    "none", "null",
})


class SourceSecurityFailed(RuntimeError):
    pass


def _require_authorized(authorization_check) -> None:
    if authorization_check is not None and not authorization_check():
        raise PermissionError("Source project authorization was revoked or the run ended")


def normalize_relative_path(value: str) -> str:
    if type(value) is not str or not 1 <= len(value) <= 500 or "\x00" in value:
        raise ValueError("A bounded source folder is required")
    normalized = value.strip().replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError("Use a folder path relative to the ChosenBBH research directory")
    return path.as_posix()


def _open_project(research_root: Path, relative_path: str) -> int:
    if not isinstance(research_root, Path) or not research_root.is_absolute():
        raise SourceSecurityFailed("Absolute research root required")
    relative = normalize_relative_path(relative_path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = None
    try:
        descriptor = os.open(research_root, flags)
        root_info = os.fstat(descriptor)
        if not stat.S_ISDIR(root_info.st_mode):
            raise SourceSecurityFailed("Research root is unavailable")
        for part in PurePosixPath(relative).parts:
            child = os.open(part, flags, dir_fd=descriptor)
            info = os.fstat(child)
            if not stat.S_ISDIR(info.st_mode):
                os.close(child)
                raise SourceSecurityFailed("Source folder is unavailable")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except OSError as error:
        if descriptor is not None:
            os.close(descriptor)
        raise SourceSecurityFailed("Source folder is unavailable") from error


def _read_regular(directory: int, name: str, before: os.stat_result) -> bytes:
    try:
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size < 0 or before.st_size > MAX_FILE_BYTES):
            raise SourceSecurityFailed("Source file type or size is unsupported")
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                             | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            marker = (before.st_dev, before.st_ino, before.st_size,
                      before.st_mtime_ns, before.st_ctime_ns)
            if marker != (opened.st_dev, opened.st_ino, opened.st_size,
                          opened.st_mtime_ns, opened.st_ctime_ns):
                raise SourceSecurityFailed("Source file changed during capture")
            data = stream.read(MAX_FILE_BYTES + 1)
            after = os.fstat(stream.fileno())
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (len(data) > MAX_FILE_BYTES or len(data) != before.st_size
                or any(marker != (item.st_dev, item.st_ino, item.st_size,
                                  item.st_mtime_ns, item.st_ctime_ns)
                       for item in (after, current))):
            raise SourceSecurityFailed("Source file changed during capture")
        return data
    except OSError as error:
        raise SourceSecurityFailed("Source file became unavailable") from error


def _capture(project: int, authorization_check=None) -> tuple[dict[str, bytes], dict]:
    captured: dict[str, bytes] = {}
    skipped = {"generated_directory": 0, "unsupported_type": 0,
               "oversized_or_linked": 0, "non_utf8": 0}
    total = 0
    entries_seen = 0
    _require_authorized(authorization_check)

    def walk(directory: int, prefix: tuple[str, ...]) -> None:
        nonlocal total, entries_seen
        if len(prefix) > 30:
            raise SourceSecurityFailed("Source directory depth exceeded")
        try:
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    entries_seen += 1
                    if entries_seen % 128 == 0:
                        _require_authorized(authorization_check)
                    if entries_seen > MAX_ENTRIES:
                        raise SourceSecurityFailed(
                            "Source directory entry limit exceeded")
                    capture_entry(directory, prefix, entry)
        except OSError as error:
            raise SourceSecurityFailed("Source directory changed during capture") from error

    def capture_entry(directory: int, prefix: tuple[str, ...], entry) -> None:
        nonlocal total
        name = entry.name
        if (not name or name in {".", ".."} or len(name) > 240
                or any(ord(character) < 32
                       or 0x7f <= ord(character) <= 0x9f
                       or unicodedata.category(character) == "Cf"
                       for character in name)):
            raise SourceSecurityFailed("Unsafe source path encountered")
        relative = "/".join((*prefix, name))
        if len(relative) > 1000:
            raise SourceSecurityFailed("Source path length exceeded")
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError as error:
            raise SourceSecurityFailed("Source entry changed during capture") from error
        if stat.S_ISDIR(info.st_mode):
            if name in EXCLUDED_DIRECTORIES:
                skipped["generated_directory"] += 1
            else:
                try:
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY
                        | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
                    opened = os.fstat(child)
                    if ((opened.st_dev, opened.st_ino, opened.st_mode)
                            != (info.st_dev, info.st_ino, info.st_mode)):
                        raise SourceSecurityFailed(
                            "Source directory changed during capture")
                    walk(child, (*prefix, name))
                except OSError as error:
                    raise SourceSecurityFailed(
                        "Source directory changed during capture") from error
                finally:
                    if 'child' in locals():
                        os.close(child)
                        del child
            return
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            skipped["oversized_or_linked"] += 1
            return
        suffix = Path(name).suffix.lower()
        if not (suffix in TEXT_SUFFIXES or name in TEXT_NAMES
                or name.startswith(".env")):
            skipped["unsupported_type"] += 1
            return
        if info.st_size > MAX_FILE_BYTES:
            skipped["oversized_or_linked"] += 1
            return
        data = _read_regular(directory, name, info)
        total += len(data)
        if total > MAX_TOTAL_BYTES or len(captured) >= MAX_FILES:
            raise SourceSecurityFailed("Source capture resource limit exceeded")
        try:
            data.decode("utf-8")
        except UnicodeError:
            skipped["non_utf8"] += 1
            return
        captured[relative] = data

    walk(project, ())
    _require_authorized(authorization_check)
    if not captured:
        raise SourceSecurityFailed("No supported source files were found")
    return captured, {"captured_files": len(captured),
                      "captured_bytes": total, "skipped": skipped}


def _manifest_authenticator(captured: dict[str, bytes], manifest_key: str) -> str:
    if type(manifest_key) is not str or len(manifest_key.encode("utf-8")) < 32:
        raise SourceSecurityFailed("Source manifest authentication key is missing")
    digest = hmac.new(manifest_key.encode("utf-8"), digestmod=hashlib.sha256)
    for name, data in sorted(captured.items()):
        digest.update(name.encode("utf-8")); digest.update(b"\0")
        digest.update(hashlib.sha256(data).digest()); digest.update(b"\0")
    return digest.hexdigest()


def _finding(rule: str, category: str, path: str, line: int,
             message: str, evidence: bytes, *, tool: str = "chosenbbh-fixed") -> dict:
    # Keep identifiers stable for the independent rerun without exposing an
    # offline-verifiable digest of a potentially secret source line.
    evidence_sha = hashlib.sha256(
        f"{tool}\0{rule}\0{path}\0{line}".encode()).hexdigest()
    identity = hashlib.sha256(
        f"{tool}\0{rule}\0{path}\0{line}\0{evidence_sha}".encode()).hexdigest()
    return {"id": identity, "tool": tool, "category": category,
            "rule_id": rule, "path": path, "line": line,
            "message": message, "status": "candidate_signal",
            "evidence_sha256": evidence_sha}


def _add(findings: list[dict], item: dict) -> None:
    if len(findings) < MAX_FINDINGS and not any(
            existing["id"] == item["id"] for existing in findings):
        findings.append(item)


def _fixed_checks(captured: dict[str, bytes], authorization_check=None) -> list[dict]:
    findings: list[dict] = []
    for index, (path, data) in enumerate(sorted(captured.items())):
        if index % 128 == 0:
            _require_authorized(authorization_check)
        text = data.decode("utf-8")
        lines = text.splitlines()
        lower_name = path.split("/")[-1].lower()
        for number, line in enumerate(lines, 1):
            raw = line.encode("utf-8")
            patterns = []
            if path.endswith(".py"):
                patterns = [
                    (r"\beval\s*\(", "source.python.dynamic_eval", "Review dynamic evaluation and input provenance."),
                    (r"\bexec\s*\(", "source.python.dynamic_exec", "Review dynamic code execution and input provenance."),
                    (r"shell\s*=\s*True", "source.python.shell_true", "Review shell execution and command input provenance."),
                    (r"\bpickle\.loads?\s*\(", "source.python.pickle_load", "Review deserialization of untrusted data."),
                ]
            elif Path(path).suffix.lower() in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
                patterns = [
                    (r"\beval\s*\(", "source.javascript.dynamic_eval", "Review dynamic evaluation and input provenance."),
                    (r"\b(?:child_process\.)?exec\s*\(", "source.javascript.process_exec", "Review process execution and input provenance."),
                ]
            for expression, rule, message in patterns:
                if re.search(expression, line):
                    _add(findings, _finding(rule, "source", path, number,
                                            message, raw))

            assignment = _ASSIGNMENT.match(line)
            if assignment and _SECRET_NAME.search(assignment.group(1)):
                value = assignment.group(2).strip().strip("\"'")
                if (len(value) >= 8 and value.lower() not in _PLACEHOLDERS
                        and not value.startswith(("${", "{{", "<"))):
                    _add(findings, _finding("secret.credential_assignment", "secret",
                        path, number, "Possible committed credential assignment; rotate and remove it if genuine.", raw))
            if "-----BEGIN " in line and "PRIVATE KEY-----" in line:
                _add(findings, _finding("secret.private_key", "secret", path,
                    number, "Possible private key material is present in source.", raw))

            if re.search(r"(?i)privileged\s*:\s*true", line):
                _add(findings, _finding("container.privileged", "container", path,
                    number, "Container configuration enables privileged mode.", raw))
            if re.search(r"(?i)(?:network_mode\s*:\s*host|hostNetwork\s*:\s*true)", line):
                _add(findings, _finding("container.host_network", "container", path,
                    number, "Container or workload uses the host network.", raw))
            if re.search(r"(?i)allowPrivilegeEscalation\s*:\s*true", line):
                _add(findings, _finding("container.privilege_escalation", "container", path,
                    number, "Workload explicitly permits privilege escalation.", raw))
            if "/var/run/docker.sock" in line:
                _add(findings, _finding("container.docker_socket", "container", path,
                    number, "Container mounts the host Docker control socket.", raw))

            if "0.0.0.0/0" in line or "::/0" in line:
                _add(findings, _finding("cloud.public_network_range", "cloud", path,
                    number, "Cloud or network configuration includes a public address range.", raw))
            if re.search(r"(?i)(?:acl\s*=\s*[\"']public|public-read|allUsers)", line):
                _add(findings, _finding("cloud.public_storage", "cloud", path,
                    number, "Cloud storage configuration may permit public access.", raw))
            if re.search(r"(?i)(?:Action|Resource)\s*[:=]\s*[\"']\*[\"']", line):
                _add(findings, _finding("cloud.wildcard_iam", "cloud", path,
                    number, "Cloud identity policy contains a wildcard permission or resource.", raw))
            if re.search(r"(?i)\bdebug\s*[:=]\s*true\b", line):
                _add(findings, _finding("configuration.debug_enabled", "configuration", path,
                    number, "Application configuration enables debug mode.", raw))
            if re.search(r"(?i)\b(?:verify|tls_verify|ssl_verify)\s*[:=]\s*false\b", line):
                _add(findings, _finding("configuration.tls_verification_disabled", "configuration", path,
                    number, "Configuration disables TLS certificate verification.", raw))
            if re.search(r"(?i)\b(?:allow_origins|allowed_origins|cors_origins)\s*[:=]\s*\[?\s*[\"']\*", line):
                _add(findings, _finding("configuration.cors_wildcard", "configuration", path,
                    number, "Cross-origin configuration permits every origin.", raw))

        if lower_name in {"dockerfile", "containerfile"}:
            noncomment = [line.strip() for line in lines
                          if line.strip() and not line.lstrip().startswith("#")]
            if not any(line.upper().startswith("USER ") for line in noncomment):
                _add(findings, _finding("container.missing_user", "container", path,
                    1, "Container image does not declare a non-root runtime user.", data))
            for number, line in enumerate(lines, 1):
                match = re.match(r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line)
                image = match.group(1) if match else None
                if image and image.lower() != "scratch" and "@sha256:" not in image.lower():
                    _add(findings, _finding("dependency.unpinned_container_base",
                        "dependency", path, number,
                        "Container base image is not pinned by digest.", line.encode()))

        if lower_name.startswith("requirements") and lower_name.endswith(".txt"):
            for number, line in enumerate(lines, 1):
                value = line.strip()
                if (value and not value.startswith(("#", "-", "http://", "https://"))
                        and not re.search(r"===|==", value)):
                    _add(findings, _finding("dependency.python_unpinned",
                        "dependency", path, number,
                        "Python dependency is not pinned to an exact version.", line.encode()))

        if lower_name == "package.json":
            try:
                package = json.loads(text)
            except (ValueError, RecursionError):
                _add(findings, _finding("configuration.invalid_package_json",
                    "configuration", path, 1,
                    "package.json could not be parsed as JSON.", data))
            else:
                if isinstance(package, dict):
                    for group in ("dependencies", "devDependencies", "optionalDependencies"):
                        values = package.get(group)
                        if not isinstance(values, dict):
                            continue
                        for name, version in values.items():
                            if (isinstance(name, str) and isinstance(version, str)
                                    and (version in {"*", "latest"}
                                         or version.startswith(("^", "~", ">", "<", "git+", "http:")))):
                                _add(findings, _finding("dependency.javascript_unpinned",
                                    "dependency", path, 1,
                                    "A JavaScript dependency is not pinned exactly.", b""))
    findings.sort(key=lambda item: (item["category"], item["path"],
                                    item["line"], item["rule_id"]))
    return findings


def _run_bandit(workspace: Path, authorization_check=None) -> tuple[int, bytes]:
    """Run Bandit with output on bounded container storage, never in RAM pipes."""
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(
            [sys.executable, "-I", "-m", "bandit", "-r", ".", "-f", "json", "-q"],
            cwd=workspace, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                                "PYTHONDONTWRITEBYTECODE": "1"},
            stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            start_new_session=True)
        deadline = time.monotonic() + 120
        try:
            while process.poll() is None:
                _require_authorized(authorization_check)
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(process.args, 120)
                time.sleep(0.1)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
        stdout_size = stdout.tell()
        stderr_size = stderr.tell()
        if stdout_size > MAX_BANDIT_OUTPUT or stderr_size > MAX_BANDIT_OUTPUT:
            raise SourceSecurityFailed("Bandit output exceeded its storage limit")
        stdout.seek(0)
        return process.returncode, stdout.read(MAX_BANDIT_OUTPUT + 1)


def _bandit(captured: dict[str, bytes], authorization_check=None) -> tuple[list[dict], dict]:
    python_files = {name: data for name, data in captured.items()
                    if name.endswith(".py")}
    if not python_files:
        return [], {"status": "not_applicable", "files": 0}
    with tempfile.TemporaryDirectory(prefix="chosenbbh-source-") as directory:
        workspace = Path(directory)
        for index, (name, data) in enumerate(python_files.items()):
            if index % 128 == 0:
                _require_authorized(authorization_check)
            destination = workspace / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        try:
            returncode, output = _run_bandit(workspace, authorization_check)
        except PermissionError:
            raise
        except (OSError, subprocess.TimeoutExpired, SourceSecurityFailed):
            return [], {"status": "failed", "files": len(python_files)}
        if returncode not in {0, 1} or len(output) > MAX_BANDIT_OUTPUT:
            return [], {"status": "failed", "files": len(python_files)}
        try:
            report = json.loads(output.decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError):
            return [], {"status": "failed", "files": len(python_files)}
        rows = report.get("results") if isinstance(report, dict) else None
        errors = report.get("errors") if isinstance(report, dict) else None
        metrics = report.get("metrics") if isinstance(report, dict) else None
        if (not isinstance(rows, list) or errors != []
                or not isinstance(metrics, dict)):
            return [], {"status": "failed", "files": len(python_files)}
        covered = set()
        for filename in metrics:
            if filename == "_totals":
                continue
            try:
                candidate = Path(filename)
                if not candidate.is_absolute():
                    candidate = workspace / candidate
                covered.add(candidate.resolve().relative_to(
                    workspace.resolve()).as_posix())
            except (TypeError, ValueError, OSError):
                return [], {"status": "failed", "files": len(python_files)}
        if covered != set(python_files):
            return [], {"status": "failed", "files": len(python_files)}
        findings = []
        for row in rows[:MAX_FINDINGS]:
            if not isinstance(row, dict):
                continue
            filename = row.get("filename")
            try:
                candidate = Path(filename)
                if not candidate.is_absolute():
                    candidate = workspace / candidate
                relative = candidate.resolve().relative_to(
                    workspace.resolve()).as_posix()
            except (TypeError, ValueError, OSError):
                continue
            line = row.get("line_number")
            rule = row.get("test_id")
            message = row.get("issue_text")
            if (type(line) is not int or type(rule) is not str or type(message) is not str):
                continue
            evidence = f"{rule}\0{relative}\0{line}".encode()
            severity = str(row.get("issue_severity", "unknown")).lower()
            redacted_message = (
                f"Bandit {rule} reported a {severity}-severity source-code signal."
            )
            item = _finding("bandit." + rule.lower(), "source", relative,
                            line, redacted_message, evidence, tool="bandit")
            item["severity"] = severity
            item["confidence"] = str(row.get("issue_confidence", "unknown")).lower()
            findings.append(item)
        return findings, {"status": "completed", "files": len(python_files),
                          "findings": len(findings)}


def scan(research_root: Path, relative_path: str, authorization_check=None,
         *, manifest_key: str) -> dict:
    _require_authorized(authorization_check)
    project = _open_project(research_root, relative_path)
    try:
        captured, coverage = _capture(project, authorization_check)
    finally:
        os.close(project)
    manifest = _manifest_authenticator(captured, manifest_key)
    findings = _fixed_checks(captured, authorization_check)
    bandit_findings, bandit = _bandit(captured, authorization_check)
    for item in bandit_findings:
        _add(findings, item)
    findings.sort(key=lambda item: (item["category"], item["path"],
                                    item["line"], item["rule_id"]))
    categories = {name: sum(1 for item in findings if item["category"] == name)
                  for name in ("source", "dependency", "secret", "configuration",
                               "cloud", "container")}
    _require_authorized(authorization_check)
    return {
        "profile": "offline_source_security_v1",
        "source_manifest_hmac_sha256": manifest,
        "coverage": coverage,
        "tools": {"chosenbbh_fixed_checks": {"status": "completed"},
                  "bandit": bandit},
        "categories": categories,
        "findings": findings,
        "findings_truncated": len(findings) >= MAX_FINDINGS,
        "scanner_execution_performed": True,
        "network_access_required": False,
        "validation_performed": False,
        "submission_authorized": False,
    }
