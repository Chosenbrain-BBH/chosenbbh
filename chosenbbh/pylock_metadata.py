"""Minimized locked package declarations; never install or resolve a lock file."""
import re
import tomli
from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from .pyproject_metadata import MAX_BYTES


def is_lock_path(path):
    from pathlib import PurePosixPath
    return re.fullmatch(r'pylock(?:\.[A-Za-z0-9_-]{1,80})?\.toml', PurePosixPath(path).name) is not None


def declarations(data, row, allowance, *, cancellation_check=None):
    row.update(unsupported_entries=0, lock_metadata_state='unavailable',
        environment_conditions_present=False, artifact_verification='not_performed',
        dependency_graph_resolution='not_performed')
    if len(data) > MAX_BYTES:
        row['status'] = 'manifest_limit_exceeded'
        return 0
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        row['status'] = 'encoding_unavailable'
        return 0
    if len(text.splitlines()) > 10000 or any(len(line) > 2000 for line in text.splitlines()):
        row['status'] = 'manifest_limit_exceeded'
        return 0
    if cancellation_check:
        cancellation_check()
    try:
        value = tomli.loads(text)
    except (tomli.TOMLDecodeError, RecursionError):
        row['status'] = 'toml_unavailable'
        return 0
    if cancellation_check:
        cancellation_check()
    packages = value.get('packages')
    if (value.get('lock-version') != '1.0' or not isinstance(value.get('created-by'), str)
            or not 1 <= len(value['created-by']) <= 2000 or not isinstance(packages, list)):
        row['unsupported_entries'] += 1
        return 0
    row['lock_metadata_state'] = 'captured_package_fields'
    row['environment_conditions_present'] = any(key in value for key in
        ('environments', 'requires-python', 'extras', 'dependency-groups', 'default-groups'))
    count = 0
    for index, item in enumerate(packages):
        if cancellation_check and index % 128 == 0:
            cancellation_check()
        if count >= allowance:
            row['unsupported_entries'] += len(packages) - index
            break
        if (not isinstance(item, dict) or not isinstance(item.get('name'), str)
                or not 1 <= len(item['name']) <= 200 or
                re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?', item['name']) is None
                or ('marker' in item and (not isinstance(item['marker'], str) or not 1 <= len(item['marker']) <= 2000))
                or ('version' in item and (not isinstance(item['version'], str) or not 1 <= len(item['version']) <= 200))
                or ('version' in item and any(key in item for key in ('vcs', 'directory')))):
            row['unsupported_entries'] += 1
            continue
        encoded = item['name'] + ('==' + item['version'] if 'version' in item else '')
        try:
            requirement = Requirement(encoded)
        except (InvalidRequirement, RecursionError):
            row['unsupported_entries'] += 1
            continue
        specs = list(requirement.specifier)
        if ('version' in item and (len(specs) != 1 or specs[0].operator != '==' or '*' in specs[0].version)
                or requirement.marker is not None or requirement.url is not None or requirement.extras):
            row['unsupported_entries'] += 1
            continue
        row['declarations'].append({'name': canonicalize_name(requirement.name),
            'specifier': str(requirement.specifier), 'extras': [], 'marker_present': 'marker' in item,
            'declared_exact_version': specs[0].version if specs else None,
            'line': None, 'installed_version': None, 'origin': 'pylock.packages', 'optional_group': None})
        count += 1
    return count
