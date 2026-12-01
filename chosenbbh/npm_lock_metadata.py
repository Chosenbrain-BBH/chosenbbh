"""Minimized npm lock entries; no artifact, installation or graph verification."""
import json
from pathlib import PurePosixPath
from .npm_metadata import _unique, name_valid, exact_version

VERSION = 'bounded-static-npm-lock-entries-v1'
ORIGINS = {'npm.lock.packages', 'npm.lock.dependencies'}
MAX_BYTES = 1_000_000


def is_lock_path(path):
    return PurePosixPath(path).name in ('package-lock.json', 'npm-shrinkwrap.json')


def slot_name(slot):
    if not isinstance(slot, str) or len(slot) > 2000 or not slot.startswith('node_modules/'):
        return None
    names = slot[len('node_modules/'):].split('/node_modules/')
    if len(names) > 32 or any(not name_valid(name) for name in names):
        return None
    return names[-1]


def declarations(data, row, allowance, *, cancellation_check=None):
    row.update(unsupported_entries=0, npm_lock_metadata_state='unavailable',
        lockfile_version=None, dependency_graph_resolution='not_performed',
        artifact_verification='not_performed', installation_verification='not_performed',
        root_project_entry_captured=False, package_locations_compared=False)
    if len(data) > MAX_BYTES:
        row['status'] = 'manifest_limit_exceeded'
        return 0
    try:
        value = json.loads(data.decode('utf-8'), object_pairs_hook=_unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Non-JSON number')))
    except UnicodeDecodeError:
        row['status'] = 'encoding_unavailable'
        return 0
    except (ValueError, RecursionError):
        row['status'] = 'json_unavailable'
        return 0
    if cancellation_check:
        cancellation_check()
    if not isinstance(value, dict) or type(value.get('lockfileVersion')) is not int or value['lockfileVersion'] not in (1,2,3):
        row['status'] = 'lock_format_unavailable'
        return 0
    row['lockfile_version'] = value['lockfileVersion']
    count, steps = 0, 0

    def capture(name, descriptor, origin):
        nonlocal count, steps
        steps += 1
        if cancellation_check:
            cancellation_check()
        if steps > 10000 or count >= allowance:
            raise ValueError('Lock capture bound')
        if not isinstance(descriptor, dict):
            row['unsupported_entries'] += 1
            return
        # Explicit names can describe aliases. Preserve the stated name only,
        # never claim that a path basename proves package identity.
        name = descriptor.get('name', name)
        version = descriptor.get('version')
        if (not name_valid(name) or not isinstance(version, str) or len(version) > 1000
                or exact_version(version) is None or descriptor.get('link', False) is not False):
            row['unsupported_entries'] += 1
            return
        row['declarations'].append(dict(name=name, specifier=version, extras=[],
            marker_present=False, declared_exact_version=exact_version(version),
            line=None, installed_version=None, origin=origin, optional_group=None,
            ecosystem='npm'))
        count += 1

    try:
        if value['lockfileVersion'] in (2,3):
            packages = value.get('packages')
            if not isinstance(packages, dict):
                raise ValueError('Package mapping unavailable')
            for index, (slot, descriptor) in enumerate(packages.items()):
                if cancellation_check and index % 128 == 0:
                    cancellation_check()
                if index >= 10000:
                    raise ValueError('Lock entry bound')
                if slot == '':
                    if not isinstance(descriptor, dict):
                        row['unsupported_entries'] += 1
                    continue
                name = slot_name(slot)
                if name is None:
                    row['unsupported_entries'] += 1
                    continue
                capture(name, descriptor, 'npm.lock.packages')
        else:
            def walk(entries, depth=0):
                if depth > 32 or not isinstance(entries, dict):
                    raise ValueError('Legacy lock depth or mapping unavailable')
                for name, descriptor in entries.items():
                    capture(name, descriptor, 'npm.lock.dependencies')
                    if isinstance(descriptor, dict) and 'dependencies' in descriptor:
                        walk(descriptor['dependencies'], depth+1)
            walk(value.get('dependencies', {}))
    except ValueError:
        row['unsupported_entries'] += 1
    row['npm_lock_metadata_state'] = 'captured_package_entries'
    return count
