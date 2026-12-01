"""Bounded, read-only attestation of a local Semgrep Python installation.

The launcher SHA alone does not bind its importable packages, native helper,
or interpreter. This module hashes both complete installed trees without
following directory symlinks. The returned digest is an installation identity,
not proof that the files came from a trusted publisher; callers must pin it
out of band and check it again after scanner execution.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat


DEFAULT_LAUNCHER = Path(
    "/Users/chosenbrain/.cache/uv/archive-v0/roqeQUM4_KrdEDcR/bin/semgrep"
)
SEMGREP_VERSION = "1.181.0"
PYTHON_VERSION = "3.12.13"
MAX_NODES = 10_000
MAX_DEPTH = 32
MAX_FILE_BYTES = 256_000_000
MAX_TOTAL_BYTES = 512_000_000
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class PythonToolEnvironmentDenied(ValueError):
    """An installed tool tree is ambiguous, changed, or over its bound."""


def _marker(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _safe_info(info: os.stat_result) -> None:
    if info.st_uid != os.getuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PythonToolEnvironmentDenied("Tool tree owner or write permissions denied")


def _safe_name(name: str) -> None:
    if (not name or len(name) > 200 or name in {".", ".."}
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or "/" in name or "\\" in name):
        raise PythonToolEnvironmentDenied("Tool tree entry name denied")


def _canonical_directory(path: Path) -> Path:
    if not isinstance(path, Path) or not path.is_absolute():
        raise PythonToolEnvironmentDenied("Absolute tool tree required")
    try:
        if path.is_symlink() or path.resolve(strict=True) != path or not path.is_dir():
            raise PythonToolEnvironmentDenied("Canonical tool tree required")
    except (OSError, RuntimeError) as exc:
        raise PythonToolEnvironmentDenied("Tool tree unavailable") from exc
    return path


def _small_file(path: Path, limit: int) -> bytes:
    """Read a small regular file with no final symlink or concurrent drift."""
    try:
        before = path.lstat()
        _safe_info(before)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not 0 <= before.st_size <= limit):
            raise PythonToolEnvironmentDenied("Tool metadata file denied")
        fd = os.open(path, _OPEN_FILE)
        try:
            if _marker(os.fstat(fd)) != _marker(before):
                raise PythonToolEnvironmentDenied("Tool metadata changed")
            data = os.read(fd, limit + 1)
            if (len(data) != before.st_size or len(data) > limit
                    or _marker(os.fstat(fd)) != _marker(before)):
                raise PythonToolEnvironmentDenied("Tool metadata changed")
        finally:
            os.close(fd)
        if _marker(path.lstat()) != _marker(before):
            raise PythonToolEnvironmentDenied("Tool metadata changed")
        return data
    except (OSError, RuntimeError) as exc:
        raise PythonToolEnvironmentDenied("Tool metadata unavailable") from exc


def _config(root: Path) -> tuple[Path, str]:
    try:
        body = _small_file(root / "pyvenv.cfg", 4096).decode("utf-8")
    except UnicodeError as exc:
        raise PythonToolEnvironmentDenied("Python environment metadata invalid") from exc
    fields: dict[str, str] = {}
    for line in body.splitlines():
        if not line.strip():
            continue
        if "=" not in line:
            raise PythonToolEnvironmentDenied("Python environment metadata invalid")
        key, value = (part.strip() for part in line.split("=", 1))
        if key in fields or not key or not value:
            raise PythonToolEnvironmentDenied("Python environment metadata ambiguous")
        fields[key] = value
    if (fields.get("implementation") != "CPython"
            or fields.get("version_info") != PYTHON_VERSION
            or fields.get("include-system-site-packages") != "false"):
        raise PythonToolEnvironmentDenied("Python environment differs from pin")
    home = Path(fields.get("home", ""))
    if (not home.is_absolute() or home.name != "bin"
            or any(part in {".", ".."} for part in home.parts)):
        raise PythonToolEnvironmentDenied("Python interpreter home invalid")
    return home, body


def _interpreter(root: Path, home: Path) -> tuple[Path, str, Path, tuple[int, ...]]:
    """Allow only the uv interpreter alias that this venv explicitly names."""
    alias = home.parent
    try:
        if not alias.is_symlink():
            raise PythonToolEnvironmentDenied("Versioned interpreter alias required")
        alias_marker = _marker(alias.lstat())
        raw = os.readlink(alias)
        target = Path(raw) if os.path.isabs(raw) else alias.parent / raw
        if target.parent != alias.parent or target.is_symlink():
            raise PythonToolEnvironmentDenied("Interpreter alias escapes version store")
        distribution = _canonical_directory(target)
        if not distribution.name.startswith(f"cpython-{PYTHON_VERSION}-"):
            raise PythonToolEnvironmentDenied("Interpreter distribution differs from pin")
        executable = distribution / "bin" / "python3.12"
        if (not executable.is_file() or executable.is_symlink()
                or not os.access(executable, os.X_OK)
                or (root / "bin" / "python").resolve(strict=True) != executable
                or (home / "python3.12").resolve(strict=True) != executable):
            raise PythonToolEnvironmentDenied("Launcher interpreter binding invalid")
        if _marker(alias.lstat()) != alias_marker or os.readlink(alias) != raw:
            raise PythonToolEnvironmentDenied("Interpreter alias changed")
    except (OSError, RuntimeError) as exc:
        raise PythonToolEnvironmentDenied("Interpreter distribution unavailable") from exc
    return distribution, raw, executable, alias_marker


class _Budget:
    def __init__(self) -> None:
        self.nodes = 0
        self.files = 0
        self.symlinks = 0
        self.bytes = 0

    def node(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise PythonToolEnvironmentDenied("Tool tree entry limit exceeded")


def _record(hasher, value: tuple) -> None:
    hasher.update(json.dumps(value, ensure_ascii=True,
                             separators=(",", ":")).encode("utf-8") + b"\n")


def _hash_at(directory_fd: int, name: str, before: os.stat_result,
             budget: _Budget) -> str:
    _safe_info(before)
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 <= before.st_size <= MAX_FILE_BYTES
            or budget.bytes + before.st_size > MAX_TOTAL_BYTES):
        raise PythonToolEnvironmentDenied("Tool file alias or size limit denied")
    digest = hashlib.sha256()
    fd = os.open(name, _OPEN_FILE, dir_fd=directory_fd)
    try:
        if _marker(os.fstat(fd)) != _marker(before):
            raise PythonToolEnvironmentDenied("Tool file changed during attestation")
        count = 0
        while True:
            chunk = os.read(fd, min(1024 * 1024, before.st_size - count + 1))
            if not chunk:
                break
            count += len(chunk)
            if count > before.st_size:
                raise PythonToolEnvironmentDenied("Tool file grew during attestation")
            digest.update(chunk)
        if count != before.st_size or _marker(os.fstat(fd)) != _marker(before):
            raise PythonToolEnvironmentDenied("Tool file changed during attestation")
    finally:
        os.close(fd)
    if _marker(os.stat(name, dir_fd=directory_fd, follow_symlinks=False)) != _marker(before):
        raise PythonToolEnvironmentDenied("Tool file changed during attestation")
    budget.files += 1
    budget.bytes += count
    return digest.hexdigest()


def _tree(root: Path, budget: _Budget, *, external_executable: Path | None = None,
          wanted: frozenset[str] = frozenset()) -> tuple[str, dict[str, str]]:
    root = _canonical_directory(root)
    hasher = hashlib.sha256()
    selected: dict[str, str] = {}
    root_before = root.lstat()
    _safe_info(root_before)
    fd = os.open(root, _OPEN_DIR)
    try:
        if _marker(os.fstat(fd)) != _marker(root_before):
            raise PythonToolEnvironmentDenied("Tool tree changed during attestation")

        def walk(directory_fd: int, prefix: str, depth: int) -> None:
            if depth > MAX_DEPTH:
                raise PythonToolEnvironmentDenied("Tool tree depth limit exceeded")
            with os.scandir(directory_fd) as entries:
                names = sorted(entry.name for entry in entries)
            for name in names:
                _safe_name(name)
                relative = f"{prefix}/{name}" if prefix else name
                before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                _safe_info(before)
                budget.node()
                mode = stat.S_IMODE(before.st_mode)
                if stat.S_ISDIR(before.st_mode):
                    _record(hasher, ("directory", relative, mode))
                    child_fd = os.open(name, _OPEN_DIR, dir_fd=directory_fd)
                    try:
                        if _marker(os.fstat(child_fd)) != _marker(before):
                            raise PythonToolEnvironmentDenied("Tool directory changed")
                        walk(child_fd, relative, depth + 1)
                        if _marker(os.fstat(child_fd)) != _marker(before):
                            raise PythonToolEnvironmentDenied("Tool directory changed")
                    finally:
                        os.close(child_fd)
                elif stat.S_ISREG(before.st_mode):
                    digest = _hash_at(directory_fd, name, before, budget)
                    _record(hasher, ("file", relative, mode, before.st_size, digest))
                    if relative in wanted:
                        selected[relative] = digest
                elif stat.S_ISLNK(before.st_mode):
                    raw = os.readlink(name, dir_fd=directory_fd)
                    if (not raw or len(raw) > 512
                            or any(ord(char) < 32 or ord(char) == 127 for char in raw)):
                        raise PythonToolEnvironmentDenied("Tool symlink target invalid")
                    resolved = (root / relative).resolve(strict=True)
                    if not resolved.is_file():
                        raise PythonToolEnvironmentDenied("Tool symlink is not a file")
                    if not resolved.is_relative_to(root):
                        if (external_executable is None or resolved != external_executable
                                or relative not in {"bin/python", "bin/python3",
                                                    "bin/python3.12"}):
                            raise PythonToolEnvironmentDenied("Tool symlink escapes tree")
                    budget.symlinks += 1
                    _record(hasher, ("symlink", relative, mode, raw,
                                     str(resolved.relative_to(root)) if resolved.is_relative_to(root)
                                     else "approved_interpreter"))
                else:
                    raise PythonToolEnvironmentDenied("Special tool file denied")
                if _marker(os.stat(name, dir_fd=directory_fd,
                                   follow_symlinks=False)) != _marker(before):
                    raise PythonToolEnvironmentDenied("Tool tree changed during attestation")

        walk(fd, "", 0)
        if (_marker(os.fstat(fd)) != _marker(root_before)
                or _marker(root.lstat()) != _marker(root_before)):
            raise PythonToolEnvironmentDenied("Tool tree changed during attestation")
    except (OSError, RuntimeError) as exc:
        raise PythonToolEnvironmentDenied("Tool tree unavailable or changed") from exc
    finally:
        os.close(fd)
    if not wanted <= selected.keys():
        raise PythonToolEnvironmentDenied("Required tool files are missing")
    return hasher.hexdigest(), selected


def attest_semgrep_environment(
    launcher: Path = DEFAULT_LAUNCHER, *, expected_sha256: str | None = None,
) -> dict:
    """Hash the full installed venv and resolved interpreter tree, without execution.

    ``expected_sha256`` is the previously reviewed *closure* digest. The
    caller should save the returned receipt before a scan, then call
    :func:`verify_semgrep_environment_unchanged` afterwards.
    """
    if not isinstance(launcher, Path) or not launcher.is_absolute() or launcher.name != "semgrep":
        raise PythonToolEnvironmentDenied("Absolute Semgrep launcher required")
    root = _canonical_directory(launcher.parent.parent)
    if launcher != root / "bin" / "semgrep":
        raise PythonToolEnvironmentDenied("Adjacent Semgrep launcher required")
    home, config_body = _config(root)
    distribution, alias_link, executable, alias_marker = _interpreter(root, home)
    metadata = root / "lib" / "python3.12" / "site-packages" / f"semgrep-{SEMGREP_VERSION}.dist-info" / "METADATA"
    metadata_bytes = _small_file(metadata, 128_000)
    try:
        text = metadata_bytes.decode("utf-8")
    except UnicodeError as exc:
        raise PythonToolEnvironmentDenied("Semgrep package metadata invalid") from exc
    headers: dict[str, str] = {}
    for line in text.split("\n\n", 1)[0].splitlines():
        if line.startswith((" ", "\t")) or ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key in {"Name", "Version"}:
            if key in headers:
                raise PythonToolEnvironmentDenied("Semgrep package metadata ambiguous")
            headers[key] = value.strip()
    if (headers.get("Name") != "semgrep"
            or headers.get("Version") != SEMGREP_VERSION
            or not (root / "lib" / "python3.12" / "site-packages" / "semgrep").is_dir()):
        raise PythonToolEnvironmentDenied("Semgrep package version is unbound")
    budget = _Budget()
    tool_digest, tool_files = _tree(root, budget, external_executable=executable,
                                   wanted=frozenset({"bin/semgrep"}))
    interpreter_digest, interpreter_files = _tree(
        distribution, budget, wanted=frozenset({"bin/python3.12"}))
    if (config_body.encode("utf-8") != _small_file(root / "pyvenv.cfg", 4096)
            or metadata_bytes != _small_file(metadata, 128_000)
            or _marker(home.parent.lstat()) != alias_marker
            or os.readlink(home.parent) != alias_link
            or home.parent.resolve(strict=True) != distribution
            or not os.access(launcher, os.X_OK)):
        raise PythonToolEnvironmentDenied("Semgrep environment changed during attestation")
    identity = {
        "profile": "semgrep-python-tool-environment-v1",
        "launcher": str(launcher), "semgrep_version": SEMGREP_VERSION,
        "python_version": PYTHON_VERSION,
        "launcher_sha256": tool_files["bin/semgrep"],
        "tool_tree_sha256": tool_digest,
        "interpreter_alias": str(home.parent),
        "interpreter_alias_target": alias_link,
        "interpreter_distribution": str(distribution),
        "interpreter_sha256": interpreter_files["bin/python3.12"],
        "interpreter_tree_sha256": interpreter_digest,
        "file_count": budget.files, "symlink_count": budget.symlinks,
        "entry_count": budget.nodes, "total_file_bytes": budget.bytes,
    }
    closure = hashlib.sha256(json.dumps(identity, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()
    if expected_sha256 is not None and (
            type(expected_sha256) is not str
            or _SHA256.fullmatch(expected_sha256) is None
            or closure != expected_sha256):
        raise PythonToolEnvironmentDenied("Semgrep Python closure differs from pin")
    return {**identity, "closure_sha256": closure}


def verify_semgrep_environment_unchanged(before: dict, *,
                                          launcher: Path = DEFAULT_LAUNCHER) -> dict:
    """Rescan after execution and reject even metadata/link/permission drift."""
    if (type(before) is not dict or before.get("launcher") != str(launcher)
            or type(before.get("closure_sha256")) is not str
            or _SHA256.fullmatch(before["closure_sha256"]) is None):
        raise PythonToolEnvironmentDenied("Previous environment receipt invalid")
    after = attest_semgrep_environment(launcher,
                                       expected_sha256=before["closure_sha256"])
    if after != before:
        raise PythonToolEnvironmentDenied("Semgrep Python environment changed")
    return after
