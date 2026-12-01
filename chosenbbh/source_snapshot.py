"""Bounded, nonexecuting Go archive intake for explicitly selected source updates.

This parses bytes only. It grants no collection, testing, retention or submission
authority, and archive integrity is not proof of publisher authenticity.
"""
import base64
import gzip
import hashlib
import io
import json
from pathlib import PurePosixPath
import re
import tarfile
import zlib

MAX_ARCHIVE_BYTES = 4_000_000
MAX_EXPANDED_BYTES = 16_000_000
MAX_MEMBERS = 20_000
MAX_SOURCE_FILES = 1000
MAX_SOURCE_BYTES = 8_000_000
MAX_SOURCE_FILE_BYTES = 1_000_000
BATCH_FILES = 200
BATCH_BYTES = 2_000_000


def _hash_manifest(manifest):
    return hashlib.sha256(json.dumps(manifest, sort_keys=True,
        separators=(',', ':')).encode()).hexdigest()


def decode_retained_go_sources(payload, *, source_bytes):
    """Bound a retained base64 map before hashing or decoding any source bytes."""
    if (type(source_bytes) is not int or not 0 <= source_bytes <= MAX_SOURCE_BYTES
            or type(payload) is not dict or not 1 <= len(payload) <= MAX_SOURCE_FILES):
        raise ValueError('Bounded retained Go source mapping required')
    encoded_limit=4*((source_bytes+2)//3)+4*len(payload)
    encoded_total=0
    for name,value in payload.items():
        if (type(name) is not str or not 1 <= len(name) <= 500
                or type(value) is not str or not value.isascii()
                or len(value)>4*((MAX_SOURCE_FILE_BYTES+2)//3)):
            raise ValueError('Bounded retained Go source encoding required')
        encoded_total+=len(value)
        if encoded_total>encoded_limit:
            raise ValueError('Retained source encoded byte limit exceeded')
    source={};total=0
    for name,value in payload.items():
        content=base64.b64decode(value,validate=True)
        total+=len(content)
        if len(content)>MAX_SOURCE_FILE_BYTES or total>MAX_SOURCE_BYTES or total>source_bytes:
            raise ValueError('Retained source decoded byte limit exceeded')
        source[name]=content
    if total!=source_bytes:
        raise ValueError('Retained source declared byte count differs')
    return source


def partition_go_sources(sources):
    """Complete deterministic batches, never split a directory/package boundary.

    This retains package-local lexical context. It does not establish compiler,
    cross-package, type or dataflow coverage. Unsupported inputs fail in full.
    """
    if type(sources) is not dict or not 1 <= len(sources) <= MAX_SOURCE_FILES:
        raise ValueError('Bounded complete Go source mapping required')
    groups = {}
    total = 0
    for name, content in sorted(sources.items()):
        if (type(name) is not str or re.fullmatch(r'[A-Za-z0-9_.\-/]{1,500}', name) is None
                or str(PurePosixPath(name)) != name or PurePosixPath(name).is_absolute()
                or any(p in {'.', '..', '.git'} for p in PurePosixPath(name).parts)
                or not name.endswith('.go') or type(content) is not bytes
                or len(content) > MAX_SOURCE_FILE_BYTES):
            raise ValueError('Canonical bounded Go source required')
        total += len(content)
        if total > MAX_SOURCE_BYTES:
            raise ValueError('Snapshot source byte limit exceeded')
        groups.setdefault(str(PurePosixPath(name).parent), {})[name] = content
    batches, batch, batch_bytes = [], {}, 0
    for group in groups.values():
        size = sum(map(len, group.values()))
        if len(group) > BATCH_FILES or size > BATCH_BYTES:
            raise ValueError('Package exceeds complete analysis batch limits')
        if batch and (len(batch) + len(group) > BATCH_FILES or batch_bytes + size > BATCH_BYTES):
            batches.append(batch)
            batch, batch_bytes = {}, 0
        batch.update(group)
        batch_bytes += size
    if batch:
        batches.append(batch)
    if sum(map(len, batches)) != len(sources):
        raise ValueError('Source package partition is incomplete')
    return batches


def decode_go_archive(raw, *, root_name, commit, archive_sha256, checkpoint):
    """Validate an exact gzip/tar artifact and return complete source partitions.

    Caller provides the previously bound commit, root and artifact hash, plus a
    current-authorization/cancellation checkpoint. No extraction or source execution.
    """
    roots = (root_name,) if type(root_name) is str else root_name
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_ARCHIVE_BYTES
            or type(roots) is not tuple or not 1 <= len(roots) <= 2
            or any(type(name) is not str or re.fullmatch(r'[A-Za-z0-9_-]{1,240}', name) is None for name in roots)
            or type(commit) is not str or re.fullmatch('[0-9a-f]{40}', commit) is None
            or type(archive_sha256) is not str
            or re.fullmatch('[0-9a-f]{64}', archive_sha256) is None
            or not callable(checkpoint)):
        raise ValueError('Exact bounded source artifact binding required')
    checkpoint()
    if hashlib.sha256(raw).hexdigest() != archive_sha256:
        raise ValueError('Source artifact hash differs')
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as compressed:
            expanded = compressed.read(MAX_EXPANDED_BYTES + 1)
        if len(expanded) > MAX_EXPANDED_BYTES:
            raise ValueError('Expanded source archive limit exceeded')
        sources, seen, ignored_links = {}, set(), []
        selected_root = None
        source_bytes = 0
        # Streaming iteration avoids getmembers() loading unbounded member lists.
        with tarfile.open(fileobj=io.BytesIO(expanded), mode='r|') as archive:
            for count, member in enumerate(archive, 1):
                checkpoint()
                name = member.name.rstrip('/') if member.isdir() else member.name
                path = PurePosixPath(name)
                if (count > MAX_MEMBERS or len(name) > 700 or str(path) != name
                        or path.is_absolute() or any(p in {'.', '..', '.git'} for p in path.parts)
                        or not path.parts or path.parts[0] not in roots
                        or selected_root is not None and path.parts[0] != selected_root
                        or name in seen or not (member.isfile() or member.isdir() or member.issym())
                        or member.issparse() or member.size < 0
                        or member.size > MAX_EXPANDED_BYTES):
                    raise ValueError('Unsupported source archive member')
                seen.add(name)
                selected_root = path.parts[0]
                if member.isdir():
                    if member.size:
                        raise ValueError('Directory archive payload is unsupported')
                    continue
                if len(path.parts) < 2:
                    raise ValueError('Source archive root is not a directory')
                relative = '/'.join(path.parts[1:])
                if member.issym():
                    # Repository metadata/fixture links are not source bytes.
                    # Never dereference or extract any link, including local ones.
                    if relative.endswith('.go') or member.size:
                        raise ValueError('Go source links are unsupported')
                    ignored_links.append(relative)
                    continue
                if not relative.endswith('.go'):
                    continue
                if (len(sources) >= MAX_SOURCE_FILES or member.size > MAX_SOURCE_FILE_BYTES
                        or source_bytes + member.size > MAX_SOURCE_BYTES):
                    raise ValueError('Source archive analysis limit exceeded')
                stream = archive.extractfile(member)
                with stream:
                    content = stream.read(member.size + 1)
                if len(content) != member.size:
                    raise ValueError('Source archive member truncated')
                sources[relative] = content
                source_bytes += len(content)
        batches = partition_go_sources(sources)
    except (OSError, EOFError, tarfile.TarError, zlib.error):
        raise ValueError('Source archive encoding rejected') from None
    checkpoint()
    manifest = {name: hashlib.sha256(content).hexdigest() for name, content in sorted(sources.items())}
    return {'batches': batches, 'receipt': {
        'version': 'bounded-go-source-archive-v1', 'commit': commit,
        'archive_root_name': selected_root,
        'archive_sha256': archive_sha256, 'source_manifest_sha256': _hash_manifest(manifest),
        'source_manifest': manifest, 'source_files': len(sources), 'source_bytes': source_bytes,
        'non_source_symlinks_not_followed': sorted(ignored_links),
        'batch_sizes': list(map(len, batches)), 'package_directories_split': False,
        'source_code_executed': False, 'publisher_authenticity_verified': False,
        'runtime_validation_performed': False, 'report_eligible': False}}
