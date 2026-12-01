"""Minimized static PyPA dependency fields, never execute packaging backends.

Unrelated TOML values, direct URLs and condition values are never retained.
Dynamic fields can have static entries under the current specification; those
entries are captured, but the inventory remains partial without backend output.
"""
import re
import tomli
from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name

MAX_BYTES = 256_000
MAX_GROUPS = 100
GROUP_PROFILE = 'pep735-bounded-static-groups-v1'
ORIGINS = {'requirements', 'project.dependencies', 'project.optional-dependencies', 'build-system.requires', 'dependency-groups'}


def group_valid(value):
    return (isinstance(value, str) and 1 <= len(value) <= 100 and
        re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*', value) is not None)


def declarations(data, row, allowance, *, cancellation_check=None):
    row.update(unsupported_entries=0, dependency_metadata_state='unavailable',
        build_dependency_metadata_state='unavailable', unassessed_tables_present=[])
    if len(data) > MAX_BYTES:
        row['status'] = 'manifest_limit_exceeded'
        return 0
    try:
        # TOML requires strict UTF-8; a BOM is not silently stripped.
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        row['status'] = 'encoding_unavailable'
        return 0
    if cancellation_check:
        cancellation_check()
    lines = text.splitlines()
    if len(lines) > 10000 or any(len(line) > 2000 for line in lines):
        row['status'] = 'manifest_limit_exceeded'
        return 0
    try:
        value = tomli.loads(text)
    except (tomli.TOMLDecodeError, RecursionError):
        row['status'] = 'toml_unavailable'
        return 0
    if cancellation_check:
        cancellation_check()
    row['unassessed_tables_present'] = [key for key in ('tool', 'dependency-groups') if key in value]
    count = 0

    def capture(values, origin, group=None):
        nonlocal count
        if not isinstance(values, list):
            row['unsupported_entries'] += 1
            return
        for index, item in enumerate(values):
            if cancellation_check and index % 128 == 0:
                cancellation_check()
            if count >= allowance:
                row['unsupported_entries'] += len(values)-index
                break
            if not isinstance(item, str) or not 1 <= len(item) <= 2000 or '\\' in item or '${' in item:
                row['unsupported_entries'] += 1
                continue
            try:
                requirement = Requirement(item)
            except (InvalidRequirement, RecursionError):
                row['unsupported_entries'] += 1
                continue
            specifiers = list(requirement.specifier)
            if requirement.url is not None or any(s.operator == '===' for s in specifiers):
                row['unsupported_entries'] += 1
                continue
            exact = specifiers[0].version if len(specifiers) == 1 and specifiers[0].operator == '==' and '*' not in specifiers[0].version else None
            row['declarations'].append({'name':canonicalize_name(requirement.name),
                'specifier':str(requirement.specifier), 'extras':sorted(requirement.extras),
                'marker_present':requirement.marker is not None, 'declared_exact_version':exact,
                'line':None, 'installed_version':None, 'origin':origin, 'optional_group':group})
            count += 1

    project = value.get('project')
    if isinstance(project, dict):
        dynamic = project.get('dynamic', [])
        if (not isinstance(dynamic, list) or len(dynamic) > 1000 or
                any(not isinstance(item, str) or len(item) > 2000 for item in dynamic)):
            row['unsupported_entries'] += 1
        else:
            row['dependency_metadata_state'] = 'dynamic' if any(key in dynamic for key in
                ('dependencies','optional-dependencies')) else 'static'
        if 'dependencies' in project:
            capture(project['dependencies'], 'project.dependencies')
        optional = project.get('optional-dependencies', {})
        if not isinstance(optional, dict):
            row['unsupported_entries'] += 1
        else:
            seen = set()
            for index, key in enumerate(sorted(optional)):
                if index >= MAX_GROUPS:
                    row['unsupported_entries'] += len(optional)-index
                    break
                normalized = canonicalize_name(key)
                if len(key) > 100 or not group_valid(normalized) or normalized in seen:
                    row['unsupported_entries'] += 1
                    continue
                seen.add(normalized)
                capture(optional[key], 'project.optional-dependencies', normalized)
    elif project is not None:
        row['unsupported_entries'] += 1
    build = value.get('build-system')
    if build is None:
        row['build_dependency_metadata_state'] = 'not_declared'
    elif not isinstance(build, dict) or not isinstance(build.get('requires'), list):
        row['unsupported_entries'] += 1
    else:
        row['build_dependency_metadata_state'] = 'declared'
        capture(build['requires'], 'build-system.requires')
    groups = value.get('dependency-groups')
    if groups is not None:
        normalized = {}
        if not isinstance(groups, dict) or len(groups) > MAX_GROUPS:
            row['unsupported_entries'] += 1
        else:
            valid = True
            for key, values in groups.items():
                name = canonicalize_name(key)
                if len(key) > 100 or not group_valid(name) or name in normalized:
                    valid = False
                    break
                normalized[name] = values
            if not valid:
                row['unsupported_entries'] += 1
            else:
                steps = 0

                def expand(name, trail=()):
                    nonlocal steps
                    if cancellation_check:
                        cancellation_check()
                    if name in trail or name not in normalized or not isinstance(normalized[name], list):
                        raise ValueError('Unavailable group')
                    for item in normalized[name]:
                        steps += 1
                        if steps > 10000 or count >= allowance:
                            raise ValueError('Group expansion bound')
                        if isinstance(item, str):
                            yield item
                        elif (isinstance(item, dict) and set(item) == {'include-group'}
                                and isinstance(item['include-group'], str)
                                and len(item['include-group']) <= 100):
                            yield from expand(canonicalize_name(item['include-group']), trail + (name,))
                        else:
                            raise ValueError('Unsupported group entry')

                for name in sorted(normalized):
                    try:
                        for item in expand(name):
                            capture([item], 'dependency-groups', name)
                    except ValueError:
                        row['unsupported_entries'] += 1
                    if steps > 10000 or count >= allowance:
                        if name != sorted(normalized)[-1]:
                            row['unsupported_entries'] += 1
                        break
                if row['unsupported_entries'] == 0:
                    row['unassessed_tables_present'].remove('dependency-groups')
    return count
