"""Trusted local staging of exact reviewed changes into isolated Git worktrees.

Reads Git blobs directly: no checkout filters, hooks, target imports, tests,
package installation, model calls, network commands, commits or deployment.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
from .accounts import AccessDenied
from .database import make_engine
from .improvements import SoftwareImprovements, digest
from .migrations import require_current
from .openai_provider import read_private_file
from .reasoning import _no_duplicate_keys

MAX_BUNDLE_BYTES = 65536
MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024


def load_json(path):
    try:
        return json.loads(read_private_file(path, MAX_BUNDLE_BYTES), object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Private software change file unavailable') from None


def _path(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 500 or not value.isascii()
            or not re.fullmatch(r'[A-Za-z0-9_.@\-/]+', value)
            or any(part in {'', '.', '..', '.git'} or part.startswith('-') for part in value.split('/'))
            or str(PurePosixPath(value)) != value):
        raise ValueError('Canonical repository-relative path required')
    return value


def validate_bundle(bundle):
    if (not isinstance(bundle, dict) or set(bundle) != {'version', 'baseline_commit', 'files'}
            or type(bundle['version']) is not int or bundle['version'] != 1
            or not isinstance(bundle['baseline_commit'], str)
            or not re.fullmatch(r'[0-9a-f]{40}', bundle['baseline_commit'])
            or not isinstance(bundle['files'], list) or not 1 <= len(bundle['files']) <= 20
            or len(json.dumps(bundle, sort_keys=True, allow_nan=False).encode()) > MAX_BUNDLE_BYTES):
        raise ValueError('Exact bounded software change bundle required')
    seen = set()
    for item in bundle['files']:
        if not isinstance(item, dict) or set(item) != {'path', 'expected_sha256', 'content'}:
            raise ValueError('Exact replacement file fields required')
        path = _path(item['path'])
        if path in seen:
            raise ValueError('Duplicate replacement file')
        seen.add(path)
        expected = item['expected_sha256']
        if expected is not None and (not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected)):
            raise ValueError('Exact previous file digest required')
        if (not isinstance(item['content'], str) or '\x00' in item['content']
                or len(item['content'].encode()) > 65536):
            raise ValueError('Bounded UTF-8 replacement text required')
    return digest(bundle)


def _git(repository, *args):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
        # Object inspection/staging is local only. Partial clones must fail
        # closed instead of fetching missing objects through repository helpers.
        'GIT_NO_LAZY_FETCH': '1', 'GIT_ALLOW_PROTOCOL': ''}
    result = subprocess.run(['/usr/bin/git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
        '-c', 'submodule.recurse=false', '--no-replace-objects', '--no-pager', '-C', str(repository), *args],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
    if result.returncode:
        raise ValueError('Local Git staging operation unavailable')
    return result.stdout


def _directory(path, *, private=False):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_dir() or path.resolve() != path:
        raise ValueError('Absolute real directory required')
    if private:
        metadata = path.stat()
        if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) & 0o077:
            raise ValueError('Operator-owned private workspace directory required')
    return path


def _inventory(repository, baseline, *, selected_paths=None):
    if selected_paths is not None:
        if (type(selected_paths) is not tuple or not 1<=len(selected_paths)<=20
                or len(set(selected_paths))!=len(selected_paths)):
            raise ValueError('Bounded immutable source selection required')
        selected_paths=set(_path(name) for name in selected_paths)
    raw = _git(repository, 'ls-tree', '-rlz', '--full-tree', baseline)
    if len(raw) > 1000000:
        raise ValueError('Repository inventory exceeds staging limits')
    entries = raw.rstrip(b'\0').split(b'\0') if raw else []
    if len(entries) > 1000:
        raise ValueError('Repository inventory exceeds staging limits')
    files, total, seen = {}, 0, set()
    for entry in entries:
        metadata, path = entry.split(b'\t', 1)
        mode, kind, object_id, size = metadata.split()
        name = _path(path.decode('utf-8'))
        if name in seen:
            raise ValueError('Duplicate path in repository inventory')
        seen.add(name)
        if mode not in {b'100644', b'100755'} or kind != b'blob' or not size.isdigit():
            raise ValueError('Symlinks and submodules are unsupported for software staging')
        total += int(size)
        if int(size) > MAX_SOURCE_FILE_BYTES or total > 20000000:
            raise ValueError('Repository content exceeds staging limits')
        if selected_paths is not None and name not in selected_paths:
            continue
        content = _git(repository, 'cat-file', 'blob', object_id.decode('ascii'))
        if len(content) != int(size):
            raise ValueError('Repository blob integrity differs')
        files[name] = {'content': content, 'mode': 0o755 if mode == b'100755' else 0o644}
    return files


def stage(engine, actor, proposal_id, repository, workspace_root, bundle):
    change_digest = validate_bundle(bundle)
    repository, workspace_root = _directory(repository), _directory(workspace_root, private=True)
    try:
        workspace_root.relative_to(repository)
    except ValueError:
        pass
    else:
        raise ValueError('Software development workspace must be outside the source repository')
    if Path(_git(repository, 'rev-parse', '--show-toplevel').decode().strip()) != repository:
        raise ValueError('Exact repository root required')
    baseline = bundle['baseline_commit']
    if _git(repository, 'rev-parse', '--verify', 'HEAD').decode().strip() != baseline:
        raise ValueError('Proposal baseline differs from current repository HEAD')
    service = SoftwareImprovements(engine)
    proposal = service.get(actor, proposal_id)
    if proposal['payload']['baseline_commit'] != baseline or proposal['payload']['change_sha256'] != change_digest:
        raise AccessDenied('Reviewed software change binding unavailable')
    files = _inventory(repository, baseline)
    changes = []
    for item in bundle['files']:
        previous = files.get(item['path'])
        previous_digest = hashlib.sha256(previous['content']).hexdigest() if previous else None
        if previous_digest != item['expected_sha256']:
            raise ValueError('Replacement preimage differs from approved baseline')
        content = item['content'].encode()
        if previous and previous['content'] == content:
            raise ValueError('Software proposal has no change for a selected file')
        files[item['path']] = {'content': content, 'mode': previous['mode'] if previous else 0o644}
        changes.append({'path': item['path'], 'before_sha256': previous_digest,
            'after_sha256': hashlib.sha256(content).hexdigest()})
    # Reject file/directory collisions before creating a branch or persisting a claim.
    for name in files:
        if any(str(parent) in files for parent in PurePosixPath(name).parents if str(parent) != '.'):
            raise ValueError('Software change paths conflict')
    target = workspace_root / proposal_id
    if target.exists() or target.is_symlink():
        raise ValueError('Isolated development target already exists')
    branch = 'improvement/' + proposal_id
    service.begin_development(actor, proposal_id, change_digest)
    try:
        _git(repository, 'worktree', 'add', '--no-checkout', '-b', branch, str(target), baseline)
        target.chmod(0o700)
        if Path(_git(target, 'rev-parse', '--show-toplevel').decode().strip()) != target:
            raise ValueError('Isolated Git worktree differs')
        # Populate the index without checking out (and hence without smudge filters).
        _git(target, 'read-tree', baseline)
        manifest = {}
        for name, item in files.items():
            destination = target / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open('xb') as output:
                output.write(item['content'])
            destination.chmod(item['mode'])
            observed = destination.read_bytes()
            if observed != item['content']:
                raise ValueError('Development file integrity differs after staging')
            manifest[name] = hashlib.sha256(observed).hexdigest()
        if _git(repository, 'rev-parse', '--verify', 'HEAD').decode().strip() != baseline:
            raise ValueError('Source repository advanced during software staging')
        artifact = {'branch': branch, 'baseline_commit': baseline, 'change_sha256': change_digest,
            'files': changes, 'workspace_manifest_sha256': digest(manifest), 'checks_executed': [], 'production_change_authorized': False}
        service.finish_development(actor, proposal_id, artifact)
        return {'proposal_id': proposal_id, 'workspace': str(target), 'artifact': artifact}
    except Exception:
        # Keep failed artifacts for review, never delete or replay them automatically.
        service.finish_development(actor, proposal_id)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['propose', 'stage', 'inspect', 'review',
        'engineering-request', 'import-engineering'])
    parser.add_argument('--owner-id', required=True)
    parser.add_argument('--specification', type=Path)
    parser.add_argument('--request-key')
    parser.add_argument('--proposal-id')
    parser.add_argument('--repository', type=Path)
    parser.add_argument('--workspace-root', type=Path)
    parser.add_argument('--changes', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--source-record-id')
    parser.add_argument('--paths', nargs='+')
    parser.add_argument('--engineering-request', type=Path)
    parser.add_argument('--engineering-response', type=Path)
    args = parser.parse_args()
    url = os.environ.get('CHOSENBBH_DATABASE_URL')
    if not url or os.environ.get('CHOSENBBH_ENV') != 'development':
        parser.error('Local software staging requires explicit development database configuration')
    engine = make_engine(url)
    try:
        require_current(engine)
        actor = {'id': args.owner_id, 'role': 'owner'}
        if args.command in {'engineering-request', 'import-engineering'}:
            from .engineering import EngineeringDrafts, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES
            if not args.repository or not args.output:
                parser.error('--repository and --output are required')
            if args.command == 'engineering-request' and (not args.source_record_id or not args.paths):
                parser.error('--source-record-id and --paths are required')
            if args.command == 'import-engineering' and not all([
                    args.engineering_request, args.engineering_response, args.request_key]):
                parser.error('--engineering-request, --engineering-response and --request-key are required')
            _directory(args.output.parent, private=True)
            # Reserve a new private artifact before recording a proposal: an
            # existing output must not consume a durable import request key.
            descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'w') as stream:
                service = EngineeringDrafts(engine)
                if args.command == 'engineering-request':
                    result = service.prepare(actor, args.source_record_id, args.repository, args.paths)
                    summary = {'request_sha256':result['request_sha256'], 'external_transfer_authorized':False}
                else:
                    request = json.loads(read_private_file(args.engineering_request, MAX_REQUEST_BYTES),
                        object_pairs_hook=_no_duplicate_keys,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
                    response = read_private_file(args.engineering_response, MAX_RESPONSE_BYTES).decode('utf-8')
                    result = service.accept(actor, args.repository, request, response, args.request_key)
                    summary = {'proposal_id':result['proposal']['id'], 'production_change_authorized':False}
                json.dump(result, stream, sort_keys=True, ensure_ascii=True, allow_nan=False)
            print(json.dumps(summary))
        elif args.command == 'propose':
            if not args.specification or not args.request_key:
                parser.error('--specification and --request-key are required')
            result = SoftwareImprovements(engine).propose(actor, load_json(args.specification), args.request_key)
            print(json.dumps({'proposal_id': result['id'], 'production_change_authorized': False}))
        elif args.command == 'review':
            if not all([args.proposal_id, args.repository, args.workspace_root, args.output]):
                parser.error('--proposal-id, --repository, --workspace-root and --output are required')
            from .software_review import build
            output = args.output
            _directory(output.parent, private=True)
            result = build(engine, actor, args.proposal_id, args.repository, args.workspace_root)
            descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'w') as stream:
                json.dump(result, stream, sort_keys=True, ensure_ascii=True, allow_nan=False)
            print(json.dumps({'proposal_id': args.proposal_id, 'review_sha256': result['review_sha256'],
                'production_change_authorized': False}))
        elif args.command == 'inspect':
            if not all([args.proposal_id, args.repository, args.workspace_root, args.request_key]):
                parser.error('--proposal-id, --repository, --workspace-root and --request-key are required')
            from .software_inspection import inspect
            result = inspect(engine, actor, args.proposal_id, args.repository, args.workspace_root, args.request_key)
            print(json.dumps({'inspection_id':result['id'], 'state':result['state'], 'production_change_authorized':False}))
        else:
            if not all([args.proposal_id, args.repository, args.workspace_root, args.changes]):
                parser.error('--proposal-id, --repository, --workspace-root and --changes are required')
            result = stage(engine, actor, args.proposal_id, args.repository, args.workspace_root, load_json(args.changes))
            print(json.dumps(result))
    except (ValueError, AccessDenied, OSError, RuntimeError, subprocess.SubprocessError):
        parser.error('Software proposal or isolated staging unavailable; inspect private evidence and any retained workspace')
    finally:
        engine.dispose()


if __name__ == '__main__':
    main()
