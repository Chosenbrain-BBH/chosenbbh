"""Reviewed declared requirement specifiers, never installed dependency claims."""
import hashlib
import re
from pathlib import PurePosixPath
from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from .pylock_metadata import is_lock_path
from .npm_lock_metadata import is_lock_path as is_npm_lock_path, VERSION as NPM_LOCK_PROFILE

VERSION = 'declared-requirements-v1'
PROJECT_VERSION = 'declared-python-manifests-v2'
PROJECT_COVERAGE = 'reviewed_static_requirement_and_pyproject_fields_not_build_or_runtime_resolution'
LOCK_VERSION = 'declared-python-lock-manifests-v1'
LOCK_COVERAGE = 'reviewed_static_package_and_lock_entries_not_installation_or_environment_resolution'
MIXED_VERSION = 'declared-python-npm-manifests-v1'
MIXED_COVERAGE = 'reviewed_static_python_and_npm_registry_declarations_not_installation_or_runtime_resolution'
MIXED_LOCK_VERSION = 'declared-python-npm-lock-manifests-v1'
MIXED_LOCK_COVERAGE = 'reviewed_static_python_and_npm_declarations_and_lock_entries_not_installation_or_graph_resolution'
MAX_DECLARATIONS = 1000


def validate_paths(paths):
    if (not isinstance(paths, (tuple, list)) or not 1 <= len(paths) <= 10
            or any(not isinstance(path, str) or not 1 <= len(path) <= 1000
                or str(PurePosixPath(path)) != path or path.startswith('/')
                or '\\' in path or any(ord(char) < 32 or ord(char) == 127 for char in path)
                or any(part in ('.', '..') for part in path.split('/'))
                or len(path.split('/')) > 32
                or (PurePosixPath(path).name not in ('pyproject.toml', 'package.json') and not is_lock_path(path) and not is_npm_lock_path(path) and
                    not re.fullmatch(r'requirements(?:-[A-Za-z0-9_.-]{1,80})?\.txt', PurePosixPath(path).name))
                for path in paths) or len(set(paths)) != len(paths)):
        raise ValueError('Exact bounded supported dependency manifest paths required')
    return tuple(sorted(paths))


def inventory(sources, approved_paths, *, cancellation_check=None):
    locked = any(is_lock_path(path) for path in approved_paths)
    npm_lock = any(is_npm_lock_path(path) for path in approved_paths)
    npm = npm_lock or any(PurePosixPath(path).name == 'package.json' for path in approved_paths)
    modern = npm or locked or any(PurePosixPath(path).name == 'pyproject.toml' for path in approved_paths)
    files, count = [], 0
    for path in approved_paths:
        if cancellation_check:
            cancellation_check()
        data = sources.get(path)
        row = {'component': path, 'source_sha256': hashlib.sha256(data).hexdigest() if data is not None else None,
            'status': 'missing' if data is None else 'parsed', 'declarations': [], 'unsupported_lines': 0}
        files.append(row)
        if data is None:
            continue
        if is_npm_lock_path(path):
            from .npm_lock_metadata import declarations
            count += declarations(data, row, MAX_DECLARATIONS-count, cancellation_check=cancellation_check)
            continue
        if PurePosixPath(path).name == 'package.json':
            from .npm_metadata import declarations
            count += declarations(data, row, MAX_DECLARATIONS-count, cancellation_check=cancellation_check)
            continue
        if is_lock_path(path):
            from .pylock_metadata import declarations
            count += declarations(data, row, MAX_DECLARATIONS-count, cancellation_check=cancellation_check)
            continue
        if PurePosixPath(path).name == 'pyproject.toml':
            from .pyproject_metadata import declarations
            count += declarations(data, row, MAX_DECLARATIONS-count, cancellation_check=cancellation_check)
            continue
        try:
            text = data.decode('utf-8-sig')
        except UnicodeDecodeError:
            row['status'] = 'encoding_unavailable'
            continue
        continued = False
        for line_number, line in enumerate(text.splitlines(), 1):
            if cancellation_check and line_number % 128 == 0:
                cancellation_check()
            comment = line.lstrip().startswith('#')
            if comment and not continued:
                continue
            # pip treats a full comment as ending a continuation group even
            # when its last character is a backslash. Do not consume the next
            # independent declaration or retain comment text.
            continuation = not comment and line.rstrip().endswith('\\')
            if continued or continuation:
                continued = continuation
                row['unsupported_lines'] += 1
                continue
            line = re.sub(r'\s+#.*$', '', line).strip()
            if not line or line.startswith('#'):
                continue
            if (line_number > 10000 or len(line) > 2000 or count >= MAX_DECLARATIONS
                    or line.startswith('-') or '\\' in line or '${' in line):
                row['unsupported_lines'] += 1
                continue
            try:
                requirement = Requirement(line)
            except (InvalidRequirement, RecursionError):
                row['unsupported_lines'] += 1
                continue
            if requirement.url is not None:
                row['unsupported_lines'] += 1
                continue
            specifiers = list(requirement.specifier)
            if any(specifier.operator == '===' for specifier in specifiers):
                row['unsupported_lines'] += 1
                continue
            exact = specifiers[0].version if len(specifiers) == 1 and specifiers[0].operator == '==' and '*' not in specifiers[0].version else None
            row['declarations'].append({'name': canonicalize_name(requirement.name),
                'specifier': str(requirement.specifier), 'extras': sorted(requirement.extras),
                'marker_present': requirement.marker is not None, 'declared_exact_version': exact,
                'line': line_number, 'installed_version': None})
            count += 1
    if cancellation_check:
        cancellation_check()
    if modern:
        for row in files:
            row['format'] = ('npm-lock' if is_npm_lock_path(row['component']) else 'npm' if PurePosixPath(row['component']).name == 'package.json' else 'pylock' if is_lock_path(row['component']) else
                'pyproject' if PurePosixPath(row['component']).name == 'pyproject.toml' else 'requirements')
            if row['format'] == 'pyproject':
                row.setdefault('unsupported_entries', 0)
                row.setdefault('dependency_metadata_state', 'unavailable')
                row.setdefault('build_dependency_metadata_state', 'unavailable')
                row.setdefault('unassessed_tables_present', [])
            elif row['format'] == 'requirements':
                for entry in row['declarations']:
                    entry.update(origin='requirements', optional_group=None)
    complete = all(row['status'] == 'parsed' and row['unsupported_lines'] == 0 and
        (row.get('format') != 'pyproject' or row['unsupported_entries'] == 0 and row['dependency_metadata_state'] == 'static') and
        (row.get('format') != 'pylock' or row.get('unsupported_entries') == 0 and row.get('lock_metadata_state') == 'captured_package_fields') for row in files)
    complete = complete and all(row.get('format') != 'npm' or
        row.get('unsupported_entries') == 0 and row.get('npm_metadata_state') == 'captured_registry_declarations'
        for row in files)
    complete = complete and all(row.get('format') != 'npm-lock' or
        row.get('unsupported_entries') == 0 and row.get('npm_lock_metadata_state') == 'captured_package_entries'
        for row in files)
    from .pyproject_metadata import GROUP_PROFILE
    return {**({'dependency_group_profile': GROUP_PROFILE} if modern else {}),
        **({'npm_parser_profile': 'bounded-static-npm-declarations-v1'} if npm else {}),
        **({'npm_lock_profile': NPM_LOCK_PROFILE} if npm_lock else {}),
        'version': MIXED_LOCK_VERSION if npm_lock else MIXED_VERSION if npm else LOCK_VERSION if locked else PROJECT_VERSION if modern else VERSION,
        'coverage': MIXED_LOCK_COVERAGE if npm_lock else MIXED_COVERAGE if npm else LOCK_COVERAGE if locked else PROJECT_COVERAGE if modern else 'reviewed_requirements_specifiers_not_complete_pip_or_runtime_dependencies',
        'files': files, 'stored_declarations': count,
        'declarations_complete': complete,
        'includes_followed': False, 'marker_resolution': 'not_performed', 'project_code_executed': False,
        'network_requests': 0, 'installed_versions': None, 'advisory_matches': None,
        'vulnerability_status': 'not_assessed'}
