"""Read-only, bounded inventory of a local Git checkout's tracked files.

This module classifies source languages and records file identities. It does
not parse for vulnerabilities, execute source, fetch dependencies, contact a
target, or elevate a file to an analyzed result. ``analyzed_supported`` is a
reserved status that only a separate, verified analyzer may later assert.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile


MAX_TRACKED_FILES = 1000
MAX_READ_BYTES = 10_000_000
MAX_FILE_BYTES = 2_000_000
MAX_INDEX_BYTES = 1_000_000
_GIT = Path("/usr/bin/git")
_EXCLUDED_DIRECTORIES = frozenset({
    ".git", ".next", ".local", "node_modules", "vendor", "dist", "build",
    "coverage", "target", ".venv", "venv", "__pycache__", "out",
})
_LANGUAGES = {
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript",
    ".cts": "typescript", ".js": "javascript", ".jsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".php": "php",
    ".phtml": "php", ".py": "python", ".pyi": "python", ".go": "go",
    ".rs": "rust", ".java": "java", ".c": "c", ".h": "c_cpp_header",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".hh": "cpp", ".hxx": "cpp", ".cs": "csharp", ".rb": "ruby",
    ".rake": "ruby", ".swift": "swift", ".kt": "kotlin",
    ".kts": "kotlin", ".sol": "solidity", ".sql": "sql",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".fish": "shell",
}
_BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".zip", ".gz", ".xz", ".7z", ".jar", ".class", ".exe",
    ".dll", ".dylib", ".so", ".woff", ".woff2", ".ttf", ".otf",
    ".mp3", ".mp4", ".mov", ".webm", ".db", ".sqlite",
})
_MODE_AND_OID = re.compile(rb"(100644|100755|120000|160000) ([0-9a-f]{40}|[0-9a-f]{64}) ([0-3])\Z")
_SHEBANG = re.compile(r"(?:^|[/\s])(?:env(?:\s+-S)?\s+)?"
                      r"(python(?:\d+(?:\.\d+)?)?|node|nodejs|php|ruby|bash|sh|zsh|fish|"
                      r"swift|kotlin|go|rust-script)(?:\s|$)", re.IGNORECASE)


class SourceInventoryDenied(RuntimeError):
    """The checkout or bounded file inventory could not be read exactly."""


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _git_output(root: Path, *arguments: str) -> bytes:
    if not _GIT.is_file():
        raise SourceInventoryDenied("Local Git executable unavailable")
    with tempfile.TemporaryFile() as output:
        try:
            completed = subprocess.run([str(_GIT), "-C", str(root), *arguments],
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                timeout=5, check=False,
                env={"PATH": "/usr/bin:/bin", "HOME": "/dev/null",
                     "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                     "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"})
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SourceInventoryDenied("Local Git index unavailable") from exc
        if completed.returncode != 0 or output.tell() > MAX_INDEX_BYTES:
            raise SourceInventoryDenied("Local Git index unavailable or too large")
        output.seek(0)
        return output.read()


def _tracked_entries(root: Path) -> list[tuple[str, str, str]]:
    try:
        top = _git_output(root, "rev-parse", "--show-toplevel").decode("utf-8").strip()
        head = _git_output(root, "rev-parse", "--verify", "HEAD").decode("ascii").strip()
    except UnicodeError as exc:
        raise SourceInventoryDenied("Git checkout identity is invalid") from exc
    if top != str(root) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head):
        raise SourceInventoryDenied("Exact checked Git root required")
    raw = _git_output(root, "ls-files", "--cached", "--stage", "-z")
    entries = []
    seen = set()
    for record in raw.split(b"\0"):
        if not record:
            continue
        try:
            header, encoded_path = record.split(b"\t", 1)
            path = encoded_path.decode("utf-8")
        except (ValueError, UnicodeError) as exc:
            raise SourceInventoryDenied("Tracked path is invalid") from exc
        match = _MODE_AND_OID.fullmatch(header)
        if match is None or match.group(3) != b"0":
            raise SourceInventoryDenied("Unmerged or invalid Git entry")
        parts = path.split("/")
        if (not path or path.startswith("/") or len(path) > 240 or len(parts) > 21
                or any(part in {"", ".", ".."} for part in parts)
                or "\\" in path or any(ord(char) < 32 or ord(char) == 127 for char in path)
                or path in seen):
            raise SourceInventoryDenied("Tracked path is aliased or unsafe")
        seen.add(path)
        entries.append((path, match.group(1).decode(), match.group(2).decode()))
        if len(entries) > MAX_TRACKED_FILES:
            raise SourceInventoryDenied("Tracked file count exceeds bound")
    if not entries:
        raise SourceInventoryDenied("No tracked files available")
    return sorted(entries)


def _language(path: str, text: bytes) -> str:
    suffix = Path(path).suffix.lower()
    if suffix in _LANGUAGES:
        return _LANGUAGES[suffix]
    first_line = text.split(b"\n", 1)[0][:256].decode("utf-8", errors="replace")
    if first_line.startswith("#!"):
        match = _SHEBANG.search(first_line[2:])
        if match:
            interpreter = match.group(1).lower()
            if interpreter.startswith("python"):
                return "python"
            if interpreter in {"node", "nodejs"}:
                return "javascript"
            if interpreter in {"bash", "sh", "zsh", "fish"}:
                return "shell"
            if interpreter == "rust-script":
                return "rust"
            return interpreter
    return "unknown_text"


def _read_exact(path: Path, before: os.stat_result, remaining: int) -> bytes:
    marker = (before.st_dev, before.st_ino, before.st_mode, before.st_size,
              before.st_mtime_ns, before.st_ctime_ns)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                             | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if marker != (opened.st_dev, opened.st_ino, opened.st_mode,
                          opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns):
                raise SourceInventoryDenied("Tracked file changed while opening")
            data = stream.read(remaining + 1)
            after = os.fstat(stream.fileno())
        current = path.lstat()
    except OSError as exc:
        raise SourceInventoryDenied("Tracked file became unreadable") from exc
    for info in (after, current):
        if marker != (info.st_dev, info.st_ino, info.st_mode,
                      info.st_size, info.st_mtime_ns, info.st_ctime_ns):
            raise SourceInventoryDenied("Tracked file changed during inventory")
    if len(data) != before.st_size or len(data) > remaining:
        raise SourceInventoryDenied("Tracked file exceeded read bound")
    return data


def inventory_git_source(source_root: Path, *, max_files: int = MAX_TRACKED_FILES,
                         max_bytes: int = MAX_READ_BYTES) -> dict:
    """Classify every tracked entry; all readable source remains unscanned."""
    if (not isinstance(source_root, Path) or not source_root.is_absolute()
            or type(max_files) is not int or not 1 <= max_files <= MAX_TRACKED_FILES
            or type(max_bytes) is not int or not 1 <= max_bytes <= MAX_READ_BYTES):
        raise SourceInventoryDenied("Absolute root and finite inventory limits required")
    try:
        if (source_root.is_symlink() or source_root.resolve(strict=True) != source_root
                or not source_root.is_dir()):
            raise SourceInventoryDenied("Unaliased Git root required")
    except OSError as exc:
        raise SourceInventoryDenied("Git root unavailable") from exc
    entries = _tracked_entries(source_root)
    if len(entries) > max_files:
        raise SourceInventoryDenied("Tracked file count exceeds requested bound")
    head = _git_output(source_root, "rev-parse", "--verify", "HEAD").decode("ascii").strip()
    rows = []
    read_bytes = 0
    for relative, mode, oid in entries:
        path = source_root.joinpath(*relative.split("/"))
        path_sha256 = _sha256(relative.encode("utf-8"))
        base = {"path": relative, "path_sha256": path_sha256, "git_object_id": oid,
                "git_mode": mode, "content_sha256": None, "language": None,
                "size_bytes": None}
        if mode == "120000":
            raise SourceInventoryDenied("Tracked symlink is forbidden")
        if mode == "160000":
            if path.is_symlink():
                raise SourceInventoryDenied("Tracked submodule path is aliased")
            rows.append({**base, "status": "excluded", "reason": "submodule_gitlink"})
            continue
        try:
            if path.resolve(strict=True) != path:
                raise SourceInventoryDenied("Tracked path contains a filesystem alias")
            info = path.lstat()
        except OSError as exc:
            raise SourceInventoryDenied("Tracked file is missing") from exc
        if not stat.S_ISREG(info.st_mode) or path.is_symlink():
            raise SourceInventoryDenied("Tracked file is not regular")
        base["size_bytes"] = info.st_size
        if any(part in _EXCLUDED_DIRECTORIES for part in relative.split("/")[:-1]):
            rows.append({**base, "status": "excluded", "reason": "generated_or_dependency_path"})
            continue
        if info.st_size > MAX_FILE_BYTES:
            rows.append({**base, "status": "excluded", "reason": "per_file_byte_limit"})
            continue
        if info.st_size > max_bytes - read_bytes:
            rows.append({**base, "status": "excluded", "reason": "total_read_byte_limit"})
            continue
        content = _read_exact(path, info, max_bytes - read_bytes)
        read_bytes += len(content)
        base["content_sha256"] = _sha256(content)
        if Path(relative).suffix.lower() in _BINARY_EXTENSIONS or b"\x00" in content:
            rows.append({**base, "status": "nontext", "reason": "binary_content"})
            continue
        try:
            content.decode("utf-8")
        except UnicodeError:
            rows.append({**base, "status": "nontext", "reason": "non_utf8_content"})
            continue
        rows.append({**base, "status": "readable_unscanned",
                     "language": _language(relative, content)})
    counts = {status: sum(row["status"] == status for row in rows) for status in
              ("analyzed_supported", "readable_unscanned", "nontext", "excluded")}
    language_counts = {language: sum(row["language"] == language for row in rows)
                       for language in sorted({row["language"] for row in rows
                                               if row["language"] is not None})}
    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return {"profile": "tracked-source-language-inventory-v1",
            "git_head": head, "scope": "git_tracked_local_files_only",
            "tracked_count": len(entries), "counts": counts,
            "language_counts": language_counts, "read_bytes": read_bytes,
            "manifest_sha256": _sha256(canonical), "files": rows,
            "analysis_performed": False, "vulnerability_detection_performed": False,
            "source_executed": False, "target_requests_performed": False}
