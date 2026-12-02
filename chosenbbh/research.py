"""Authorized, bounded local source analysis; never executes research code."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import stat
import ast
import copy
from importlib.metadata import version, PackageNotFoundError
from importlib.util import find_spec

from .policy import PolicyDenied
from .source_imports import inventory as import_inventory
from .source_changes import compare as compare_sources
from .source_bindings import VERSION as BINDING_PROFILE
from .source_parameters import capture as capture_parameters, VERSION as PARAMETER_PROFILE, MAX_SCAN_CHARACTERS as MAX_SCAN_PARAMETER_CHARACTERS
from .finding_changes import attach as attach_finding_changes
from .source_context import RedactedLiterals as _RedactedLiterals, capture as capture_context, MAX_SCAN_CHARACTERS
from .dependency_manifests import inventory as dependency_inventory, validate_paths
from .dependency_changes import compare as compare_dependencies
from .source_call_sites import index as index_calls, capture as capture_calls, MAX_SCAN_CHARACTERS as MAX_SCAN_CALL_CHARACTERS


class AnalyzerUnavailable(RuntimeError):
    """Local installation is unavailable; no research attempt should start."""


MAX_BANDIT_OUTPUT = 20_000_000
_PROCESS_MANIFEST_KEY = secrets.token_bytes(32)


def source_commitment(content: bytes) -> str:
    """Keyed, API-safe identity for private source bytes.

    Production uses the persistent installer-managed key. Development and tests
    use a process-private key so a persisted digest is never an offline oracle
    for a low-entropy source literal.
    """
    configured = os.environ.get("CHOSENBBH_SOURCE_MANIFEST_KEY", "")
    if configured:
        if len(configured) < 32:
            raise AnalyzerUnavailable("Private source commitment key is invalid")
        key = configured.encode("utf-8")
    elif os.environ.get("CHOSENBBH_ENV") == "production":
        raise AnalyzerUnavailable("Private source commitment key is unavailable")
    else:
        key = _PROCESS_MANIFEST_KEY
    return hmac.new(key, b"legacy-source-v1\0" + content,
                    hashlib.sha256).hexdigest()


def redacted_finding_anchor(scopes, statement, rule_id, line):
    redacted = _RedactedLiterals().visit(copy.deepcopy(statement))
    encoded = json.dumps([scopes, ast.dump(redacted, include_attributes=False),
                          rule_id, line], ensure_ascii=True)
    return redacted, hashlib.sha256(encoded.encode()).hexdigest()


def require_source_analyzer():
    try:
        tool_version = version('bandit')
        if find_spec('bandit') is None:
            raise AnalyzerUnavailable('Required source analyzer is unavailable')
        return tool_version
    except (PackageNotFoundError, ImportError, ValueError):
        raise AnalyzerUnavailable('Required source analyzer is unavailable') from None


@dataclass(frozen=True)
class RepositoryGrant:
    owner_id: str
    program_id: str
    root: Path
    policy_reference: str
    expires_at: datetime
    approved: bool = False
    max_bytes: int = 2_000_000
    max_files: int = 200
    dependency_manifests: tuple = ()
    dependency_policy_reference: str = ''
    source_language: str = 'python'

    def __post_init__(self):
        # Resolve OS aliases once, at grant construction, rather than during a scan.
        if self.root.is_absolute() and self.root.exists() and not self.root.is_symlink():
            object.__setattr__(self, "root", self.root.resolve())

    def require(self, owner_id: str, program_id: str):
        if type(self.source_language) is not str or self.source_language not in {'python', 'go'}:
            raise PolicyDenied('Explicit supported repository source language required')
        if not self.approved or not self.policy_reference:
            raise PolicyDenied("Repository analysis requires documented approval")
        if (self.owner_id, self.program_id) != (owner_id, program_id):
            raise PolicyDenied("Repository grant belongs to another owner/program")
        if self.expires_at.tzinfo is None or datetime.now(timezone.utc) >= self.expires_at:
            raise PolicyDenied("Repository grant expired")
        if not self.root.is_absolute() or not self.root.is_dir() or self.root.is_symlink():
            raise PolicyDenied("Repository root must be an absolute, real directory")
        if self.max_files <= 0 or self.max_bytes <= 0:
            raise PolicyDenied("Repository limits must be positive")
        if not isinstance(self.dependency_manifests, tuple):
            raise PolicyDenied('Dependency paths must be immutable')
        if self.dependency_manifests:
            validate_paths(self.dependency_manifests)
            if not isinstance(self.dependency_policy_reference, str) or not 1 <= len(self.dependency_policy_reference.strip()) <= 2000:
                raise PolicyDenied('Dependency manifests require separate approval provenance')


def capture_repository(grant: RepositoryGrant, owner_id: str, program_id: str, *, cancellation_check=None):
    """Descriptor-pinned, drift-checked capture; never executes captured code.

    This detects observed filesystem changes, not an atomic version-control
    snapshot or a promise that files remain unchanged after capture returns.
    """
    grant.require(owner_id, program_id)
    if cancellation_check:
        cancellation_check()
    suffix = '.py' if grant.source_language == 'python' else '.go'
    sources = {}
    manifests = {}
    total_bytes, traversed = 0, 0
    captured_metadata = {}

    def metadata(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def open_root():
        current = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
        try:
            for component in grant.root.parts[1:]:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
                os.close(current)
                current = child
            return current
        except BaseException:
            os.close(current)
            raise

    def walk(descriptor, prefix="", depth=0):
        nonlocal total_bytes, traversed
        if depth > 32:
            raise PolicyDenied("Repository depth limit exceeded")
        before_directory = metadata(os.fstat(descriptor))
        captured_metadata[prefix.rstrip('/')] = before_directory
        with os.scandir(descriptor) as entries:
            for entry in entries:
                if cancellation_check:
                    cancellation_check()
                traversed += 1
                if traversed > grant.max_files * 10:
                    raise PolicyDenied("Repository traversal limit exceeded")
                if entry.is_symlink():
                    raise PolicyDenied("Symlinks are forbidden in the analysis input")
                relative = prefix + entry.name
                if entry.is_dir(follow_symlinks=False):
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                    try:
                        walk(child, relative + "/", depth + 1)
                    finally:
                        os.close(child)
                elif entry.name.endswith(suffix) or relative in grant.dependency_manifests:
                    child = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
                    with os.fdopen(child, "rb") as source:
                        info = os.fstat(source.fileno())
                        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                                or info.st_size > grant.max_bytes - total_bytes):
                            raise PolicyDenied("Repository file type or byte limit is invalid")
                        content = source.read(grant.max_bytes - total_bytes + 1)
                        if len(content) != info.st_size or metadata(info) != metadata(os.fstat(source.fileno())):
                            raise PolicyDenied('Repository file changed during capture')
                        captured_metadata[relative] = metadata(info)
                    total_bytes += len(content)
                    (sources if entry.name.endswith(suffix) else manifests)[relative] = content
                    if len(sources) + len(manifests) > grant.max_files or total_bytes > grant.max_bytes:
                        raise PolicyDenied("Repository resource limit exceeded")
        if metadata(os.fstat(descriptor)) != before_directory:
            raise PolicyDenied('Repository directory changed during capture')

    # Pin every directory component to an open descriptor. Parent-directory
    # replacement cannot redirect reads to a different tree after this point.
    descriptor = None
    try:
        descriptor = open_root()
        walk(descriptor)
        # Reopen the reviewed path and every captured entry without symlink
        # traversal. Detect replacement or changes after an earlier file read.
        current_root = open_root()
        try:
            for relative, expected in captured_metadata.items():
                if cancellation_check:
                    cancellation_check()
                current = os.dup(current_root)
                try:
                    parts = relative.split('/') if relative else []
                    for index, component in enumerate(parts):
                        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                        if index < len(parts)-1 or stat.S_ISDIR(expected[2]):
                            flags |= os.O_DIRECTORY
                        child = os.open(component, flags, dir_fd=current)
                        os.close(current)
                        current = child
                    if metadata(os.fstat(current)) != expected:
                        raise PolicyDenied('Repository entry changed before capture completed')
                finally:
                    os.close(current)
        finally:
            os.close(current_root)
    except OSError as exc:
        raise PolicyDenied("Repository source tree became unavailable or contains a link") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if not sources:
        raise ValueError("No source matching the explicit repository language")
    grant.require(owner_id, program_id)
    return sources, manifests


def scan_repository(grant: RepositoryGrant, owner_id: str, program_id: str, *, cancellation_check=None, prior_result=None) -> dict:
    """Snapshot approved Python source and run the fixed Bandit adapter.

    No git cloning, project installation, project configuration or shell use.
    Findings remain suspected until separate evidence validation.
    """
    if grant.source_language != 'python':
        raise PolicyDenied('Bandit scanner requires the Python repository language')
    sources, manifests = capture_repository(grant, owner_id, program_id, cancellation_check=cancellation_check)
    tool_version = require_source_analyzer()
    base = {"owner_id": owner_id, "program_id": program_id,
            "policy_reference": grant.policy_reference, "tool": "bandit",
            "tool_version": tool_version, "asset_kind": "local_repository",
            "asset_id": hashlib.sha256(str(grant.root).encode()).hexdigest(),
            "analysis_profile": "bandit-default-ignore-nosec-isolated-ast-v2",
            "source_binding_profile": BINDING_PROFILE,
            "source_parameter_profile": PARAMETER_PROFILE,
            "source_manifest": {name: source_commitment(content)
                                for name, content in sources.items()},
            "analyzed_files": len(sources),
            "asset_intelligence": import_inventory(sources, cancellation_check=cancellation_check)}
    base['asset_changes'] = compare_sources(base, prior_result)
    if grant.dependency_manifests:
        base['declared_dependencies'] = dict(dependency_inventory(manifests, grant.dependency_manifests,
            cancellation_check=cancellation_check), policy_reference=grant.dependency_policy_reference)
        base['declared_dependency_changes'] = compare_dependencies(base, prior_result,
            cancellation_check=cancellation_check)
    if prior_result and prior_result.get("scan_outcome") in {"scanned", "unchanged"} and all(
            prior_result.get(field) == base[field] for field in ["owner_id", "program_id", "policy_reference", "asset_id",
                "tool_version", "analysis_profile", "source_binding_profile", "source_parameter_profile", "source_manifest"]):
        if cancellation_check:
            cancellation_check()
        return attach_finding_changes(dict(base, findings=[], scan_outcome="unchanged",
            prior_investigation_id=prior_result["record_id"]), prior_result,
            cancellation_check=cancellation_check)
    with tempfile.TemporaryDirectory(prefix="chosenbbh-source-") as directory:
        snapshot = Path(directory)
        for relative, content in sources.items():
            destination = snapshot / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        # Quiet mode disables Bandit's progress renderer, which otherwise
        # prefixes large scans' JSON with human-readable stdout.
        command = [sys.executable, "-I", "-m", "bandit", "-q", "-r", str(snapshot), "-f", "json", "--ignore-nosec"]
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            process = subprocess.Popen(command, cwd=directory, stdin=subprocess.DEVNULL,
                stdout=stdout_file, stderr=stderr_file, start_new_session=True)
            deadline = time.monotonic() + 60
            try:
                while process.poll() is None:
                    if cancellation_check:
                        cancellation_check()
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(command, 60)
                    if (stdout_file.tell() > MAX_BANDIT_OUTPUT
                            or stderr_file.tell() > MAX_BANDIT_OUTPUT):
                        raise RuntimeError("Bandit output exceeded its storage limit")
                    time.sleep(0.05)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            if (stdout_file.tell() > MAX_BANDIT_OUTPUT
                    or stderr_file.tell() > MAX_BANDIT_OUTPUT):
                raise RuntimeError("Bandit output exceeded its storage limit")
            stdout_file.seek(0)
            stderr_file.seek(0)
            result = subprocess.CompletedProcess(command, process.returncode,
                stdout_file.read(MAX_BANDIT_OUTPUT + 1).decode("utf-8", "strict"),
                stderr_file.read(MAX_BANDIT_OUTPUT + 1).decode("utf-8", "replace"))
        if result.returncode not in {0, 1}:
            raise RuntimeError("Bandit execution failed: " + result.stderr[:1000])
        try:
            output = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Bandit returned invalid structured output") from exc
        if output.get("errors"):
            raise RuntimeError("Bandit could not analyze all source files")
        if len(output.get("results", [])) > 1000:
            raise RuntimeError("Scanner observation limit exceeded")
        findings = []
        syntax_nodes = {}
        call_indexes = {}
        context_characters = 0
        call_characters = 0
        parameter_characters = 0
        for item in output.get("results", []):
            if cancellation_check:
                cancellation_check()
            relative = Path(item["filename"]).relative_to(snapshot).as_posix()
            if relative not in sources:
                raise RuntimeError("Scanner returned a file outside the snapshot")
            # Source evidence retains digests, locations and explicitly redacted AST statements.
            if relative not in syntax_nodes:
                syntax_nodes[relative] = list(ast.walk(ast.parse(sources[relative])))
                if len(syntax_nodes[relative]) > 50_000:
                    raise RuntimeError("Source syntax complexity limit exceeded")
                call_indexes[relative] = index_calls(syntax_nodes[relative], cancellation_check=cancellation_check)
            nodes = syntax_nodes[relative]
            line = item["line_number"]
            statements = [node for node in nodes if isinstance(node, ast.stmt)
                          and node.lineno <= line <= getattr(node, "end_lineno", node.lineno)]
            if not statements:
                raise RuntimeError("Scanner location has no source statement")
            statement = min(statements, key=lambda node: (getattr(node, "end_lineno", node.lineno) - node.lineno,
                                                          -node.col_offset))
            scopes = [node.name for node in nodes
                      if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                      and node.lineno <= line <= getattr(node, "end_lineno", node.lineno)]
            redacted_statement, root_cause_sha256 = redacted_finding_anchor(
                scopes, statement, item["test_id"], item["line_number"])
            parameter_paths = capture_parameters(nodes, statement, base['source_manifest'][relative],
                root_cause_sha256=root_cause_sha256,
                remaining_characters=MAX_SCAN_PARAMETER_CHARACTERS-parameter_characters,
                cancellation_check=cancellation_check)
            parameter_characters += parameter_paths.get('stored_identifier_characters', 0)
            excerpt = ast.unparse(redacted_statement)
            source_context = capture_context(nodes, statement, base['source_manifest'][relative],
                remaining_characters=MAX_SCAN_CHARACTERS - context_characters,
                cancellation_check=cancellation_check)
            context_characters += len(source_context['redacted_ast'] or '')
            call_sites = capture_calls(call_indexes[relative], statement, base['source_manifest'][relative],
                remaining_characters=MAX_SCAN_CALL_CHARACTERS - call_characters,
                cancellation_check=cancellation_check)
            call_characters += sum(len(row['redacted_call'] or '') for row in call_sites['candidates'])
            findings.append({
                "component": relative, "line": item["line_number"],
                "rule_id": item["test_id"], "category": item.get("issue_cwe", {}),
                "severity": item["issue_severity"].lower(),
                "confidence": item["issue_confidence"].lower(),
                # Some Bandit descriptions include literal passwords. Persist the
                # rule identity rather than source-derived prose or code excerpts.
                "observation": f"Bandit reported candidate rule {item['test_id']} ({item['test_name']})",
                "status": "suspected",
                "source_sha256": base["source_manifest"][relative],
                "root_cause_sha256": root_cause_sha256,
                "source_statement_redacted": excerpt[:2000],
                "source_statement_truncated": len(excerpt) > 2000,
                "source_context": source_context,
                "source_call_sites": call_sites,
                "source_parameter_dependencies": parameter_paths,
                "redaction": "all nonboolean literals; AST representation, not executable reproduction",
            })
    return attach_finding_changes(dict(base, findings=findings, scan_outcome="scanned"),
        prior_result, cancellation_check=cancellation_check)
