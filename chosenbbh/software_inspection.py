"""Actual nonexecuting source inspections of pinned software snapshots."""
from datetime import datetime, timedelta, timezone
import hashlib
from importlib.metadata import version
import os
from pathlib import Path
import stat
import tempfile
import time
from .development import _directory, _git, _inventory, _path, MAX_SOURCE_FILE_BYTES
from .improvements import SoftwareImprovements, REQUIRED_GATES, digest
from .research import RepositoryGrant, scan_repository, source_commitment
from .software_checks import SoftwareChecks, VERSION
from .software_syntax import check as compile_snapshot, MAX_FILE_BYTES, MAX_BATCH_BYTES

PROFILE = 'bandit-default-ignore-nosec-isolated-ast-v2'


def observe_tree(root):
    """Descriptor-pinned regular-file inventory; reject links, special files and drift."""
    files, traversed, total = {}, 0, 0
    def walk(descriptor, prefix='', depth=0):
        nonlocal traversed, total
        if depth > 32:
            raise ValueError('Software workspace depth exceeds inspection limits')
        with os.scandir(descriptor) as entries:
            for entry in entries:
                traversed += 1
                if traversed > 2200 or entry.is_symlink():
                    raise ValueError('Software workspace traversal or link rejected')
                name = prefix + entry.name
                if prefix == '' and entry.name == '.git':
                    if not entry.is_file(follow_symlinks=False):
                        raise ValueError('Expected isolated Git worktree metadata')
                    continue
                _path(name)
                if entry.is_dir(follow_symlinks=False):
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                    try:
                        walk(child, name+'/', depth+1)
                    finally:
                        os.close(child)
                else:
                    child = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
                    with os.fdopen(child, 'rb') as source:
                        info = os.fstat(source.fileno())
                        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SOURCE_FILE_BYTES:
                            raise ValueError('Software workspace file type/size rejected')
                        content = source.read(MAX_SOURCE_FILE_BYTES+1)
                    total += len(content)
                    if len(content) > MAX_SOURCE_FILE_BYTES or total > 20065536 or len(files) >= 1020:
                        raise ValueError('Software workspace content exceeds inspection limits')
                    files[name] = {'content':content, 'mode':stat.S_IMODE(info.st_mode)}
    descriptor = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in root.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        walk(descriptor)
    finally:
        os.close(descriptor)
    return files


def manifest(files):
    return {name:hashlib.sha256(item['content']).hexdigest() for name, item in files.items()}


def private_manifest(files):
    return {name:source_commitment(item['content']) for name, item in files.items()}


def _python_batches(files):
    """Cover the complete staged Python inventory within each scanner allowance."""
    python = {name:item for name,item in sorted(files.items()) if name.endswith('.py')}
    if (not 1 <= len(python) <= 1020
            or sum(len(item['content']) for item in python.values()) > 20000000):
        raise ValueError('Bounded complete Python inspection required')
    batches, batch, size = [], {}, 0
    for name, item in python.items():
        _path(name)
        content = item['content']
        if not isinstance(content, bytes) or len(content) > min(MAX_SOURCE_FILE_BYTES, MAX_FILE_BYTES):
            raise ValueError('Bounded staged Python file required')
        if batch and (len(batch) == 200 or size + len(content) > MAX_BATCH_BYTES):
            batches.append(batch); batch, size = {}, 0
        batch[name] = item; size += len(content)
    if batch:
        batches.append(batch)
    return python, batches


def scan_snapshot(files, actor, program_id, checkpoint, tool_version):
    python, batches = _python_batches(files)
    compilations = []
    for batch in batches:
        checkpoint()
        compilations.append(compile_snapshot(batch, checkpoint))
    syntax = dict(compilations[0])
    if len(batches) > 1:
        metadata_fields = ('version','implementation','python_version','memory_limit',
            'cpu_seconds_per_file','timeout_seconds_per_file','max_source_bytes_per_file',
            'max_batch_bytes','candidate_code_executed',
            'runtime_behavior_verified','release_gate_satisfied')
        if any(any(item[field] != syntax[field] for field in metadata_fields) for item in compilations):
            raise ValueError('Compilation batch interpreter/profile differs')
        syntax.update(version='batched-isolated-python-compilation-v3',
            checked_files=sum(item['checked_files'] for item in compilations),
            all_compiled=all(item['all_compiled'] for item in compilations),
            outcomes=[outcome for item in compilations for outcome in item['outcomes']],
            batch_count=len(batches))
    if (syntax['checked_files'] != len(python) or len(syntax['outcomes']) != len(python)
            or {item['component']:item['source_sha256'] for item in syntax['outcomes']} != manifest(python)):
        raise ValueError('Compilation did not cover the complete snapshot')
    if not syntax['all_compiled']:
        return {'python_manifest':private_manifest(python), 'analyzed_files':0, 'elapsed_ms':None,
            'observations':None, 'static_analysis_status':'not_run_compile_errors',
            'compilation':syntax, 'vulnerability_validation_performed':False}
    observations, observed, elapsed = [], {}, 0
    for batch in batches:
        checkpoint()
        with tempfile.TemporaryDirectory(prefix='chosenbbh-software-inspection-') as directory:
            root = Path(directory).resolve()
            for name, item in batch.items():
                target = root/name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(item['content'])
            grant = RepositoryGrant(actor['id'], program_id, root, VERSION,
                datetime.now(timezone.utc)+timedelta(minutes=5), True, max_bytes=MAX_BATCH_BYTES)
            started = time.monotonic()
            result = scan_repository(grant, actor['id'], program_id, cancellation_check=checkpoint)
            elapsed += int((time.monotonic()-started)*1000)
        if (result['source_manifest'] != private_manifest(batch) or result['tool_version'] != tool_version
                or result['analysis_profile'] != PROFILE or result['scan_outcome'] != 'scanned'):
            raise ValueError('Static inspection batch snapshot/tool provenance differs')
        fields = ('component', 'line', 'rule_id', 'severity', 'confidence', 'source_sha256', 'root_cause_sha256')
        observations.extend({key:finding[key] for key in fields} for finding in result['findings'])
        if set(observed) & set(result['source_manifest']):
            raise ValueError('Repeated inspection batch component')
        observed.update(result['source_manifest'])
    checkpoint()
    if observed != private_manifest(python):
        raise ValueError('Static inspection did not cover the complete snapshot')
    return {'python_manifest':observed, 'analyzed_files':len(python),
        'static_analysis_status':'completed', 'compilation':syntax,
        'elapsed_ms':elapsed, 'observations':observations,
        'vulnerability_validation_performed':False}


def verified_snapshots(engine, actor, proposal_id, repository, workspace_root):
    repository, workspace_root = _directory(repository), _directory(workspace_root, private=True)
    if Path(_git(repository, 'rev-parse', '--show-toplevel').decode().strip()) != repository:
        raise ValueError('Exact inspection repository root required')
    target = _directory(workspace_root/proposal_id, private=True)
    proposals = SoftwareImprovements(engine)
    proposal = proposals.get(actor, proposal_id)
    development = proposal['development']
    if not development or development['state'] != 'development_ready':
        raise ValueError('Ready development required for static inspection')
    artifact = development['payload']['artifact']
    with engine.connect() as conn:
        checks = SoftwareChecks(engine)
        proposals._active(conn, actor)
        _, bound_artifact = checks._development(conn, actor, proposal_id)
        if artifact != bound_artifact:
            raise ValueError('Software development artifact changed')
    if (Path(_git(target, 'rev-parse', '--show-toplevel').decode().strip()) != target
            or _git(target, 'branch', '--show-current').decode().strip() != artifact['branch']
            or _git(target, 'rev-parse', 'HEAD').decode().strip() != artifact['baseline_commit']):
        raise ValueError('Inspection worktree branch/baseline differs')
    baseline = _inventory(repository, artifact['baseline_commit'])
    candidate = observe_tree(target)
    expected = manifest(baseline)
    for item in artifact['files']:
        if expected.get(item['path']) != item['before_sha256']:
            raise ValueError('Inspection baseline preimage differs')
        expected[item['path']] = item['after_sha256']
    if manifest(candidate) != expected or digest(expected) != artifact['workspace_manifest_sha256']:
        raise ValueError('Inspection workspace differs from staged artifact')
    if any(item['mode'] != baseline.get(name, {'mode':0o644})['mode'] for name,item in candidate.items()):
        raise ValueError('Inspection workspace file permissions differ')
    return proposal, artifact, baseline, candidate, target


def inspect(engine, actor, proposal_id, repository, workspace_root, request_key):
    proposal, artifact, baseline, candidate, target = verified_snapshots(
        engine, actor, proposal_id, repository, workspace_root)
    expected = manifest(candidate)
    tool_version = version('bandit')
    binding = {'version':VERSION, 'artifact_sha256':digest(artifact), 'baseline_manifest_sha256':digest(manifest(baseline)),
        'candidate_manifest_sha256':digest(expected), 'tool_version':tool_version, 'analysis_profile':PROFILE}
    checks = SoftwareChecks(engine)
    row, created = checks.begin(actor, proposal_id, request_key, binding)
    if not created:
        return row
    checkpoint = lambda: checks.check(actor, row['id'])
    try:
        checkpoint()
        left = scan_snapshot(baseline, actor, proposal['program_id'], checkpoint, tool_version)
        right = scan_snapshot(candidate, actor, proposal['program_id'], checkpoint, tool_version)
        checkpoint()
        after = observe_tree(target)
        if manifest(after) != expected or any(item['mode'] != baseline.get(name, {'mode':0o644})['mode']
                for name,item in after.items()):
            raise ValueError('Software workspace changed during inspection')
        result = {'version':VERSION, 'checks_executed':['staged_file_integrity', 'baseline_python_compile', 'candidate_python_compile']
            + (['baseline_bandit'] if left['static_analysis_status'] == 'completed' else [])
            + (['candidate_bandit'] if right['static_analysis_status'] == 'completed' else []),
            'baseline':left, 'candidate':right,
            'observation_count_delta': (len(right['observations'])-len(left['observations'])
                if right['observations'] is not None and left['observations'] is not None else None),
            'interpretation_status':'partial_static_evidence_not_security_validation_or_release_approval',
            'baseline_verification':'local_git_commit_not_verified_production_release',
            'release_gates_satisfied':[], 'release_gates_pending':REQUIRED_GATES,
            'measured_software_quality_improvement':None, 'invoice_cost':None,
            'production_change_authorized':False, 'automatic_execution_authorized':False, 'training_truth':False}
        return checks.finish(actor, row['id'], result)
    except Exception:
        checks.fail(actor, row['id'])
        raise
