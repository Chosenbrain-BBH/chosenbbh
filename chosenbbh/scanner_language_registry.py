"""Describe source-language coverage from trusted, exact per-tool receipts.

Filename and shebang recognition are inventory hints, not vulnerability tests.
This module neither reads source bytes nor executes scanners. Its caller must
first verify and persist each scanner receipt through the durable queue; the
``queue_verified`` argument makes that trust boundary explicit. A scanner's
self-asserted path is insufficient: it must match the pinned file hash and a
code-owned profile selector, and complete profiles must account for all
eligible files. Suspected observations are deliberately ignored here.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import PurePosixPath
import re
from typing import Mapping, Sequence


MAX_FILES = 1000
MAX_RECEIPTS = 16
MAX_RESULT_BYTES = 1_000_000
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,39}\Z")
_STATUS = ("analyzed", "failed", "unsupported", "not_run", "excluded")
_TRACKED_STATUS = frozenset({"readable_unscanned", "nontext", "excluded"})
_GENERAL_EXCLUDED_DIRECTORIES = frozenset({
    ".git", ".hg", ".svn", ".local", ".venv", "venv", "node_modules",
    "vendor", "dist", "build", "coverage", ".next", "__pycache__",
    "target", ".terraform", ".gradle", ".idea", "Pods", ".build",
})
_DEMO_EXCLUDED_DIRECTORIES = frozenset({
    ".git", ".next", ".local", "node_modules", "vendor", "dist", "build",
    "coverage", "php-package", "deployment-package",
})

_EXTENSIONS = {
    ".py": "python", ".pyi": "python", ".js": "javascript",
    ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript",
    ".cts": "typescript", ".php": "php", ".phtml": "php",
    ".go": "go", ".rs": "rust", ".java": "java", ".kt": "kotlin",
    ".kts": "kotlin", ".scala": "scala", ".swift": "swift",
    ".c": "c", ".h": "c_cpp_header", ".cc": "cpp", ".cpp": "cpp",
    ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".cs": "csharp",
    ".rb": "ruby", ".rake": "ruby", ".sol": "solidity",
    ".vy": "vyper", ".move": "move", ".sh": "shell",
    ".bash": "shell", ".zsh": "shell", ".fish": "shell",
    ".sql": "sql", ".html": "html", ".htm": "html",
    ".css": "css", ".scss": "scss", ".sass": "sass",
    ".vue": "vue", ".svelte": "svelte", ".dart": "dart",
    ".json": "json", ".jsonc": "json", ".yaml": "yaml",
    ".yml": "yaml", ".toml": "toml", ".xml": "xml",
    ".tf": "terraform", ".hcl": "hcl", ".md": "markdown",
    ".ipynb": "notebook", ".lua": "lua", ".r": "r",
    ".jl": "julia", ".ex": "elixir", ".exs": "elixir",
    ".erl": "erlang", ".hrl": "erlang", ".pl": "perl_or_prolog",
    ".pm": "perl", ".gradle": "gradle", ".groovy": "groovy",
    ".ps1": "powershell", ".bat": "batch", ".cmd": "batch",
}
_EXACT_NAMES = {
    "dockerfile": "dockerfile", "containerfile": "dockerfile",
    "makefile": "make", "gnumakefile": "make", "rakefile": "ruby",
    "gemfile": "ruby_manifest", "gemfile.lock": "ruby_manifest",
    "package.json": "npm_manifest", "package-lock.json": "npm_manifest",
    "npm-shrinkwrap.json": "npm_manifest", "requirements.txt": "pip_manifest",
    "pipfile": "pip_manifest", "pipfile.lock": "pip_manifest",
    "poetry.lock": "pip_manifest", "pyproject.toml": "python_manifest",
    "cargo.toml": "rust_manifest", "cargo.lock": "rust_manifest",
    "go.mod": "go_manifest", "go.sum": "go_manifest",
    "composer.json": "php_manifest", "composer.lock": "php_manifest",
    ".bashrc": "shell", ".zshrc": "shell", ".profile": "shell",
    ".env": "environment_config", ".env.example": "environment_config",
}
_SCRIPT_INTERPRETERS = {
    "python": "python", "python3": "python", "node": "javascript",
    "nodejs": "javascript", "bash": "shell", "sh": "shell",
    "zsh": "shell", "fish": "shell", "ruby": "ruby", "php": "php",
    "perl": "perl", "lua": "lua", "rscript": "r",
    "pwsh": "powershell", "powershell": "powershell",
}
_TRIVY_ECOSYSTEMS = {
    "requirements.txt": "pip", "package-lock.json": "npm",
    "Cargo.lock": "cargo", "go.mod": "gomod",
    "composer.lock": "composer", "Gemfile.lock": "bundler",
    "gradle.lockfile": "gradle", "packages.lock.json": "nuget",
    "pom.xml": "pom",
}


class ScannerLanguageDenied(ValueError):
    """The inventory, fixed profile, or queue-verified receipt did not bind."""


@dataclass(frozen=True)
class _Profile:
    tool: str
    version: str
    kind: str
    suffixes: frozenset[str] = frozenset()
    basenames: frozenset[str] = frozenset()
    unsupported_basenames: frozenset[str] = frozenset()
    rule_sha256: str | None = None
    excluded_directories: frozenset[str] = frozenset()


# These are execution claims supported by fixed local runners, not a list of
# languages Semgrep or Trivy could theoretically parse in another product.
_PROFILES = {
    "semgrep_ts_php": _Profile("semgrep", "1.181.0", "semgrep",
        frozenset({".ts", ".tsx", ".php"}),
        rule_sha256="3a1cdeb116f611bd74d0c2ae217b7b5f6b49a18d965bb3e38cfe2d5eb5fa4844",
        excluded_directories=_DEMO_EXCLUDED_DIRECTORIES),
    "semgrep_js": _Profile("semgrep", "1.181.0", "semgrep",
        frozenset({".js", ".jsx", ".mjs", ".cjs"}),
        rule_sha256="a99dea99027f30ea785b4ded071d94fcce5fef7b063e622816c006ac1185addf",
        excluded_directories=_DEMO_EXCLUDED_DIRECTORIES | frozenset({".venv", "out"})),
    "trivy_npm": _Profile("trivy", "0.76.0", "trivy",
        basenames=frozenset({"package.json", "package-lock.json"})),
    "fixed_semgrep_ce_multilang_v1": _Profile("semgrep", "1.181.0", "semgrep",
        frozenset({".py", ".js", ".jsx", ".mjs", ".cjs",
                   ".ts", ".tsx", ".php", ".go", ".java", ".rb",
                   ".c", ".cc", ".cpp", ".cxx", ".cs",
                   ".kt", ".kts", ".rs", ".swift", ".sol",
                   ".sh", ".bash", ".dart", ".html", ".htm",
                   ".scala", ".lua"}),
        rule_sha256="8dd44b9c8dfc06158a2b283448fd29f77c956056ffe1bdd9e32254ece34b3494",
        excluded_directories=_GENERAL_EXCLUDED_DIRECTORIES),
    "fixed_trivy_offline_multi_ecosystem_v1": _Profile("trivy", "0.76.0", "trivy",
        basenames=frozenset(_TRIVY_ECOSYSTEMS),
        unsupported_basenames=frozenset({
            "package.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
            "Pipfile.lock", "build.gradle", "build.gradle.kts", "mix.lock",
            "pubspec.lock", "Podfile.lock",
        })),
}


def _path(value: object) -> str:
    if (type(value) is not str or not 1 <= len(value) <= 240
            or value.startswith("/") or "\\" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(part in {"", ".", ".."} for part in value.split("/"))):
        raise ScannerLanguageDenied("Bounded relative source path required")
    return value


def _hex(value: object) -> bool:
    return type(value) is str and _HEX.fullmatch(value) is not None


def _manifest_sha256(manifest: Mapping[str, str]) -> str:
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _shebang_language(first_line: str | None) -> str | None:
    if first_line is None:
        return None
    if type(first_line) is not str or len(first_line) > 160:
        raise ScannerLanguageDenied("Bounded script shebang required")
    if not first_line.startswith("#!"):
        return None
    words = first_line[2:].strip().split()
    if not words or not words[0].startswith("/"):
        return None
    binary = words[0].rsplit("/", 1)[-1].lower()
    if binary == "env":
        rest = words[1:]
        if rest and rest[0] == "-S":
            rest = rest[1:]
        if not rest or rest[0].startswith("-"):
            return None
        binary = rest[0].rsplit("/", 1)[-1].lower()
    if binary.startswith("python3."):
        binary = "python3"
    return _SCRIPT_INTERPRETERS.get(binary)


def classify_source_path(path: str, *, shebang: str | None = None) -> str:
    """Return a filename/shebang hint only; never an analysis claim."""
    name = PurePosixPath(_path(path)).name
    lowered = name.lower()
    if lowered in _EXACT_NAMES:
        return _EXACT_NAMES[lowered]
    if lowered.startswith(("dockerfile.", "containerfile.")):
        return "dockerfile"
    if lowered.startswith("requirements-") and lowered.endswith(".txt"):
        return "pip_manifest"
    if lowered.endswith(".tf.json"):
        return "terraform"
    if lowered.endswith(".blade.php"):
        return "php"
    if path.startswith(".github/workflows/") and lowered.endswith((".yml", ".yaml")):
        return "github_actions"
    extension = PurePosixPath(lowered).suffix
    if extension in _EXTENSIONS:
        return _EXTENSIONS[extension]
    return _shebang_language(shebang) or "unknown"


def _eligible(profile: _Profile, path: str) -> bool:
    name = PurePosixPath(path).name
    if profile.kind == "semgrep":
        if any(part in profile.excluded_directories for part in path.split("/")[:-1]):
            return False
        return PurePosixPath(name.lower()).suffix in profile.suffixes
    if profile.kind == "trivy":
        return name in profile.basenames | profile.unsupported_basenames and (
            profile is not _PROFILES["trivy_npm"] or "/" not in path)
    return False


def _git_rows(inventory: dict) -> tuple[list[dict], str, str | None]:
    if (type(inventory) is not dict
            or inventory.get("profile") != "tracked-source-language-inventory-v1"
            or inventory.get("analysis_performed") is not False
            or inventory.get("vulnerability_detection_performed") is not False
            or not _hex(inventory.get("manifest_sha256"))
            or type(inventory.get("git_head")) is not str
            or _COMMIT.fullmatch(inventory["git_head"]) is None):
        raise ScannerLanguageDenied("Original pinned source inventory required")
    rows = inventory.get("files")
    if (type(rows) is not list or not 1 <= len(rows) <= MAX_FILES
            or type(inventory.get("tracked_count")) is not int
            or inventory["tracked_count"] != len(rows)):
        raise ScannerLanguageDenied("Complete bounded source inventory required")
    normalized = []
    seen = set()
    for row in rows:
        if type(row) is not dict:
            raise ScannerLanguageDenied("Source inventory row is malformed")
        path = _path(row.get("path"))
        status = row.get("status")
        digest = row.get("content_sha256")
        if (path in seen or status not in _TRACKED_STATUS
                or status == "readable_unscanned" and not _hex(digest)
                or status != "readable_unscanned" and digest is not None and not _hex(digest)):
            raise ScannerLanguageDenied("Source inventory row is ambiguous")
        seen.add(path)
        language = classify_source_path(path)
        if language == "unknown" and row.get("language") in _SCRIPT_INTERPRETERS.values():
            # The upstream inventory inspects shebangs inside bounded tracked
            # files. This fallback affects inventory labels, not support rules.
            language = row["language"]
        normalized.append({"path": path, "content_sha256": digest,
                           "language": language, "inventory_status": status})
    return normalized, inventory["manifest_sha256"], inventory["git_head"]


def _manifest_rows(manifest: Mapping[str, str]) -> tuple[list[dict], str, None]:
    if not isinstance(manifest, Mapping) or not 1 <= len(manifest) <= MAX_FILES:
        raise ScannerLanguageDenied("Bounded pinned source manifest required")
    normalized = []
    seen = set()
    for path, digest in manifest.items():
        path = _path(path)
        if path in seen or not _hex(digest):
            raise ScannerLanguageDenied("Pinned source manifest is malformed")
        seen.add(path)
        normalized.append({"path": path, "content_sha256": digest,
                           "language": classify_source_path(path),
                           "inventory_status": "readable_unscanned"})
    return normalized, _manifest_sha256(dict(manifest)), None


def _receipt_paths(receipt: dict, selected: dict[str, str], full: dict[str, str],
                   identity: str, profile_name: str, profile: _Profile):
    if (type(receipt) is not dict or receipt.get("profile") != profile_name
            or receipt.get("tool") != profile.tool
            or receipt.get("tool_version") != profile.version
            or receipt.get("source_identity_sha256") != identity
            or receipt.get("status") != "complete"
            or receipt.get("live_target_scanned") is not False
            or receipt.get("validation_performed") is True
            or receipt.get("report_eligible") is not False
            or receipt.get("submission_authorized") is not False):
        raise ScannerLanguageDenied("Complete queue-verified scanner receipt required")
    source = receipt.get("source_manifest")
    if (type(source) is not dict or source not in (selected, full)
            or not _hex(receipt.get("source_manifest_sha256"))
            or receipt["source_manifest_sha256"] != _manifest_sha256(source)):
        raise ScannerLanguageDenied("Scanner paths differ from pinned source")
    if profile.kind == "semgrep":
        if (receipt.get("scanner_execution_performed") is not True
                or not _hex(receipt.get("binary_sha256"))
                or not _hex(receipt.get("report_sha256"))):
            raise ScannerLanguageDenied("Complete Semgrep execution receipt required")
        rule = receipt.get("fixed_rule_sha256", receipt.get("rule_pack_sha256"))
        if (not _hex(rule) or profile.rule_sha256 is not None
                and rule != profile.rule_sha256):
            raise ScannerLanguageDenied("Fixed Semgrep rule identity required")
        paths = receipt.get("scanned_paths")
        if (type(paths) is not list
                or any(type(path) is not str for path in paths)
                or len(set(paths)) != len(paths)
                or not set(paths) <= set(selected)):
            raise ScannerLanguageDenied("Semgrep did not cover every eligible path")
        excluded = set()
        unsupported = set()
        rows = receipt.get("files")
        if profile_name == "fixed_semgrep_ce_multilang_v1" and type(rows) is not list:
            raise ScannerLanguageDenied("Exact per-file Semgrep status required")
        if rows is not None:
            if type(rows) is not list or len(rows) != len(source):
                raise ScannerLanguageDenied("Semgrep file statuses are incomplete")
            seen = set()
            for row in rows:
                if type(row) is not dict or type(row.get("path")) is not str:
                    raise ScannerLanguageDenied("Semgrep file status is malformed")
                path = row["path"]
                status = row.get("status")
                if (path not in source or path in seen
                        or row.get("sha256") != source[path]):
                    raise ScannerLanguageDenied("Semgrep file status differs from source")
                seen.add(path)
                if path in selected:
                    if status != "analyzed" or path not in paths:
                        raise ScannerLanguageDenied("Supported Semgrep path was not analyzed")
                elif status == "excluded":
                    if row.get("reason") not in {"over_review_size", "nontext"}:
                        raise ScannerLanguageDenied("Semgrep exclusion reason is not fixed")
                    excluded.add(path)
                elif status == "unsupported":
                    unsupported.add(path)
                else:
                    raise ScannerLanguageDenied("Unsupported Semgrep path claims analysis")
            if set(paths) != set(selected):
                raise ScannerLanguageDenied("Semgrep scanned path set is incomplete")
        elif set(paths) != set(selected):
            raise ScannerLanguageDenied("Semgrep scanned path set is incomplete")
        return set(paths), set(), unsupported, excluded
    if (not _hex(receipt.get("db_sha256"))
            or not _hex(receipt.get("db_metadata_sha256"))
            or not _hex(receipt.get("tool_sha256", receipt.get("binary_sha256")))):
        raise ScannerLanguageDenied("Pinned offline vulnerability DB required")
    statuses = {}
    for key, state in (("analyzed_manifests", "analyzed"),
                       ("failed_manifests", "failed"),
                       ("unsupported_manifests", "unsupported")):
        items = receipt.get(key)
        if type(items) is not list:
            raise ScannerLanguageDenied("Trivy manifest status list required")
        for item in items:
            if type(item) is not dict or type(item.get("path")) is not str:
                raise ScannerLanguageDenied("Trivy manifest status is malformed")
            path = item["path"]
            digest = item.get("source_sha256", item.get("sha256"))
            if (path not in selected or path in statuses
                    or digest != selected[path]):
                raise ScannerLanguageDenied("Trivy status differs from pinned manifest")
            basename = PurePosixPath(path).name
            if (state == "unsupported" and basename not in profile.unsupported_basenames
                    or state != "unsupported" and basename not in profile.basenames):
                raise ScannerLanguageDenied("Trivy status exceeds fixed format support")
            if (state == "unsupported"
                    and item.get("reason") != "unsupported_manifest"):
                raise ScannerLanguageDenied("Trivy unsupported reason differs from fixed profile")
            if state == "analyzed" and profile_name == "fixed_trivy_offline_multi_ecosystem_v1":
                if (item.get("ecosystem") != _TRIVY_ECOSYSTEMS[basename]
                        or type(item.get("package_count")) is not int
                        or not 0 <= item["package_count"] <= 1_000_000
                        or type(item.get("advisory_count")) is not int
                        or not 0 <= item["advisory_count"] <= 200):
                    raise ScannerLanguageDenied("Trivy ecosystem coverage is unbound")
            if state == "failed" and (type(item.get("reason")) is not str
                                       or _CODE.fullmatch(item["reason"]) is None):
                raise ScannerLanguageDenied("Trivy failure reason is unbounded")
            statuses[path] = state
    if set(statuses) != set(selected):
        raise ScannerLanguageDenied("Trivy did not classify every eligible manifest")
    if any(state == "failed" for state in statuses.values()):
        # The fixed adapter raises on a scanner/parse failure. A complete
        # receipt cannot disguise a partial run as successful coverage.
        raise ScannerLanguageDenied("Partial Trivy failure is not a complete receipt")
    executed = any(state == "analyzed" for state in statuses.values())
    if (receipt.get("scanner_execution_performed") is not executed
            or executed and not _hex(receipt.get("report_sha256"))
            or not executed and receipt.get("report_sha256") is not None):
        raise ScannerLanguageDenied("Trivy execution claim differs from manifests")
    return ({name for name, value in statuses.items() if value == "analyzed"},
            {name for name, value in statuses.items() if value == "failed"},
            {name for name, value in statuses.items() if value == "unsupported"},
            set())


def _reconcile(rows: list[dict], identity: str, commit: str | None,
               receipts: Sequence[dict], *, queue_verified: bool,
               failed_profiles: Mapping[str, str] | None,
               enabled_profiles: Sequence[str] | None) -> dict:
    if queue_verified is not True:
        raise ScannerLanguageDenied("Queue verification is required before coverage")
    if type(receipts) not in (list, tuple) or len(receipts) > MAX_RECEIPTS:
        raise ScannerLanguageDenied("Bounded per-tool receipts required")
    if failed_profiles is None:
        failed_profiles = {}
    if not isinstance(failed_profiles, Mapping) or len(failed_profiles) > MAX_RECEIPTS:
        raise ScannerLanguageDenied("Bounded queue failures required")
    if enabled_profiles is None:
        active = frozenset(_PROFILES)
    else:
        if (type(enabled_profiles) not in (list, tuple, frozenset)
                or not 1 <= len(enabled_profiles) <= len(_PROFILES)
                or any(type(name) is not str or name not in _PROFILES
                       for name in enabled_profiles)
                or len(set(enabled_profiles)) != len(enabled_profiles)):
            raise ScannerLanguageDenied("Fixed enabled scanner profiles required")
        active = frozenset(enabled_profiles)
    full = {row["path"]: row["content_sha256"] for row in rows
            if row["inventory_status"] == "readable_unscanned"}
    profile_files = {
        name: {path: digest for path, digest in full.items() if _eligible(profile, path)}
        for name, profile in _PROFILES.items() if name in active
    }
    states: dict[str, list[tuple[str, str]]] = {path: [] for path in full}
    seen = set()
    used_receipts = []
    for receipt in receipts:
        name = receipt.get("profile") if type(receipt) is dict else None
        if name not in active or name in seen or not profile_files[name]:
            raise ScannerLanguageDenied("Unrecognized, duplicate, or empty scanner profile")
        seen.add(name)
        analyzed, failed, unsupported, excluded = _receipt_paths(receipt,
            profile_files[name], full, identity, name, _PROFILES[name])
        for path in analyzed:
            states[path].append((name, "analyzed"))
        for path in failed:
            states[path].append((name, "failed"))
        for path in unsupported:
            states[path].append((name, "unsupported"))
        for path in excluded:
            states[path].append((name, "excluded"))
        used_receipts.append({"profile": name, "tool": _PROFILES[name].tool,
                              "report_sha256": receipt.get("report_sha256"),
                              "scanner_execution_performed":
                                  receipt["scanner_execution_performed"]})
    for name, code in failed_profiles.items():
        if (name not in active or name in seen or not profile_files[name]
                or type(code) is not str or _CODE.fullmatch(code) is None):
            raise ScannerLanguageDenied("Queue failure profile is unbound")
        seen.add(name)
        for path in profile_files[name]:
            basename = PurePosixPath(path).name
            state = ("unsupported" if basename in _PROFILES[name].unsupported_basenames
                     else "failed")
            states[path].append((name, state))
    output = []
    counts = {status: 0 for status in _STATUS}
    languages: dict[str, dict] = {}
    for row in sorted(rows, key=lambda item: item["path"]):
        path = row["path"]
        eligible = sorted(name for name, mapping in profile_files.items() if path in mapping)
        receipts_for_path = sorted(states.get(path, []))
        eligible_states = [(name, state) for name, state in receipts_for_path
                           if name in eligible]
        if row["inventory_status"] != "readable_unscanned":
            status = "excluded"
        elif any(state == "analyzed" for _, state in eligible_states):
            status = "analyzed"
        elif any(state == "failed" for _, state in eligible_states):
            status = "failed"
        elif ((not eligible and any(state == "excluded"
                                    for _, state in receipts_for_path))
              or (eligible and len(eligible_states) == len(eligible)
                  and any(state == "excluded" for _, state in eligible_states)
                  and all(state in {"excluded", "unsupported"}
                          for _, state in eligible_states))):
            status = "excluded"
        elif not eligible or (eligible_states and
                             all(state == "unsupported" for _, state in eligible_states)
                             and len(eligible_states) == len(eligible)):
            status = "unsupported"
        else:
            status = "not_run"
        counts[status] += 1
        language = row["language"]
        if language not in languages:
            languages[language] = {"total": 0, **{key: 0 for key in _STATUS}}
        languages[language]["total"] += 1
        languages[language][status] += 1
        output.append({"path": path, "content_sha256": row["content_sha256"],
                       "language": language, "status": status,
                       "eligible_profiles": eligible,
                       "profile_statuses": [
                           {"profile": name, "status": state}
                           for name, state in receipts_for_path]})
    result = {"profile": "fixed-source-language-coverage-v1",
            "source_identity_sha256": identity, "git_head": commit,
            "enabled_profiles": sorted(active),
            "tracked_count": len(rows), "counts": counts,
            "languages": dict(sorted(languages.items())), "files": output,
            "receipts": sorted(used_receipts, key=lambda item: item["profile"]),
            "scanner_execution_proven_by_registry": False,
            "vulnerability_validation_performed": False,
            "report_eligible": False, "submission_authorized": False,
            "live_target_scanned": False}
    if len(json.dumps(result, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")) > MAX_RESULT_BYTES:
        raise ScannerLanguageDenied("Coverage registry output exceeds byte limit")
    return result


def reconcile_language_registry(inventory: dict, receipts: Sequence[dict], *,
                                queue_verified: bool,
                                failed_profiles: Mapping[str, str] | None = None,
                                enabled_profiles: Sequence[str] | None = None) -> dict:
    """Reconcile a Git inventory with trusted complete queue receipts."""
    rows, identity, commit = _git_rows(inventory)
    return _reconcile(rows, identity, commit, receipts,
                      queue_verified=queue_verified, failed_profiles=failed_profiles,
                      enabled_profiles=enabled_profiles)


def reconcile_pinned_manifest(source_manifest: Mapping[str, str],
                              receipts: Sequence[dict], *, queue_verified: bool,
                              failed_profiles: Mapping[str, str] | None = None,
                              enabled_profiles: Sequence[str] | None = None) -> dict:
    """Reconcile a pinned local file manifest without requiring a Git checkout."""
    rows, identity, commit = _manifest_rows(source_manifest)
    return _reconcile(rows, identity, commit, receipts,
                      queue_verified=queue_verified, failed_profiles=failed_profiles,
                      enabled_profiles=enabled_profiles)
