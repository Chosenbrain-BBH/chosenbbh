"""Bounded declared-specifier history; not installed-version or advisory truth."""
from collections import Counter
import hashlib
import json
import re
import uuid
from pathlib import PurePosixPath
from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from .dependency_manifests import (VERSION, PROJECT_VERSION, PROJECT_COVERAGE,
    LOCK_VERSION, LOCK_COVERAGE, MIXED_VERSION, MIXED_COVERAGE, MIXED_LOCK_VERSION, MIXED_LOCK_COVERAGE, MAX_DECLARATIONS, validate_paths)
from . import npm_metadata, npm_lock_metadata
from .pylock_metadata import is_lock_path
from .pyproject_metadata import ORIGINS, group_valid, GROUP_PROFILE
from .policy import PolicyDenied


def _projection(result, cancellation_check=None, *, allow_partial=False):
    value = result['declared_dependencies']
    if type(value.get('declarations_complete')) is not bool:
        raise ValueError('Explicit declaration coverage required')
    partial = allow_partial and value['declarations_complete'] is False
    def omission_count(value):
        return type(value) is int and 0 <= value <= 10_000_000 and (partial or value == 0)
    npm_locked = value['version'] == MIXED_LOCK_VERSION
    mixed = value['version'] in (MIXED_VERSION, MIXED_LOCK_VERSION)
    locked = value['version'] == LOCK_VERSION or mixed
    modern = value['version'] in (PROJECT_VERSION, LOCK_VERSION, MIXED_VERSION, MIXED_LOCK_VERSION)
    if npm_locked and value.get('npm_lock_profile') != npm_lock_metadata.VERSION:
        raise ValueError('Unsupported npm lock parser profile')
    if mixed and value.get('npm_parser_profile') != npm_metadata.VERSION:
        raise ValueError('Unsupported npm parser profile')
    if value.get('dependency_group_profile') not in (None, GROUP_PROFILE):
        raise ValueError('Unsupported dependency group parser profile')
    if (value['version'] not in (VERSION, PROJECT_VERSION, LOCK_VERSION, MIXED_VERSION, MIXED_LOCK_VERSION) or not (value['declarations_complete'] or partial)
            or value['coverage'] != (MIXED_LOCK_COVERAGE if npm_locked else MIXED_COVERAGE if mixed else LOCK_COVERAGE if locked else PROJECT_COVERAGE if modern else 'reviewed_requirements_specifiers_not_complete_pip_or_runtime_dependencies')
            or value['includes_followed'] is not False or value['project_code_executed'] is not False
            or type(value['network_requests']) is not int or value['network_requests'] != 0
            or value['marker_resolution'] != 'not_performed' or value['installed_versions'] is not None
            or value['advisory_matches'] is not None or value['vulnerability_status'] != 'not_assessed'
            or not isinstance(value['files'], list) or not 1 <= len(value['files']) <= 10
            or type(value['stored_declarations']) is not int or not 0 <= value['stored_declarations'] <= MAX_DECLARATIONS):
        raise ValueError('Incomplete declared inventory')
    manifest, signatures, count = {}, Counter(), 0
    for row in value['files']:
        if cancellation_check:
            cancellation_check()
        path = row['component']
        project = isinstance(path,str) and PurePosixPath(path).name == 'pyproject.toml'
        lock = isinstance(path,str) and is_lock_path(path)
        npm = isinstance(path,str) and PurePosixPath(path).name == 'package.json'
        npm_lock = isinstance(path,str) and npm_lock_metadata.is_lock_path(path)
        expected_format = 'npm-lock' if npm_lock else 'npm' if npm else 'pylock' if lock else 'pyproject' if project else 'requirements'
        if (npm_lock and not npm_locked or npm and not mixed or project and not modern or lock and not locked
                or modern and row.get('format') != expected_format):
            raise ValueError('Manifest codec or format differs')
        if partial and row.get('status') in ('missing','encoding_unavailable','manifest_limit_exceeded',
                'json_unavailable','toml_unavailable','lock_format_unavailable'):
            if (path in manifest or row.get('declarations') != [] or not omission_count(row.get('unsupported_lines'))
                    or 'unsupported_entries' in row and not omission_count(row['unsupported_entries'])
                    or modern and row.get('format') != expected_format
                    or (row.get('source_sha256') is not None if row['status']=='missing' else
                        not isinstance(row.get('source_sha256'),str) or re.fullmatch(r'[0-9a-f]{64}',row['source_sha256']) is None)):
                raise ValueError('Invalid unavailable manifest')
            manifest[path] = row['source_sha256']
            continue
        if (npm_lock and not npm_locked or npm and not mixed or project and not modern or lock and not locked
                or modern and row['format'] != ('npm-lock' if npm_lock else 'npm' if npm else 'pylock' if lock else 'pyproject' if project else 'requirements')
                or npm_lock and (not omission_count(row['unsupported_entries'])
                    or row['npm_lock_metadata_state'] != 'captured_package_entries'
                    or type(row['lockfile_version']) is not int or row['lockfile_version'] not in (1,2,3)
                    or any(row[key] != 'not_performed' for key in ('artifact_verification','installation_verification','dependency_graph_resolution'))
                    or row['root_project_entry_captured'] is not False or row['package_locations_compared'] is not False)
                or npm and (not omission_count(row['unsupported_entries'])
                    or row['npm_metadata_state'] != 'captured_registry_declarations'
                    or row['semver_resolution'] != 'not_performed'
                    or not isinstance(row['unassessed_fields_present'], list)
                    or any(field not in ('overrides','workspaces','bundleDependencies','bundledDependencies','peerDependenciesMeta')
                        for field in row['unassessed_fields_present']))
                or lock and (not omission_count(row['unsupported_entries'])
                    or row['lock_metadata_state'] != 'captured_package_fields'
                    or type(row['environment_conditions_present']) is not bool
                    or row['artifact_verification'] != 'not_performed'
                    or row['dependency_graph_resolution'] != 'not_performed')
                or project and (not omission_count(row['unsupported_entries'])
                    or row['dependency_metadata_state'] not in (('static','dynamic','unavailable') if partial else ('static',))
                    or row['build_dependency_metadata_state'] not in (('declared','not_declared','unavailable') if partial else ('declared','not_declared'))
                    or not isinstance(row['unassessed_tables_present'],list)
                    or row['unassessed_tables_present'] not in ([],['tool'],['dependency-groups'],['tool','dependency-groups']))):
            raise ValueError('Unsupported manifest projection')
        if (path in manifest or row['status'] != 'parsed' or not omission_count(row['unsupported_lines'])
                or not isinstance(row['source_sha256'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', row['source_sha256'])
                or not isinstance(row['declarations'], list) or len(row['declarations']) > MAX_DECLARATIONS):
            raise ValueError('Incomplete declared file')
        manifest[path] = row['source_sha256']
        for entry in row['declarations']:
            count += 1
            if cancellation_check and count % 128 == 0:
                cancellation_check()
            if count > MAX_DECLARATIONS:
                raise ValueError('Declaration comparison bound exceeded')
            name, extras, specifier = entry['name'], entry['extras'], entry['specifier']
            if (not isinstance(name, str) or not isinstance(specifier, str) or not isinstance(extras, list)
                    or len(extras) > 1000 or any(not isinstance(extra, str) for extra in extras)
                    or extras != sorted(set(extras)) or type(entry['marker_present']) is not bool
                    or (entry['line'] is not None if project or lock or npm or npm_lock else type(entry['line']) is not int or not 1 <= entry['line'] <= 10000)
                    or entry['installed_version'] is not None):
                raise ValueError('Invalid declaration')
            if npm or npm_lock:
                if (not npm_metadata.name_valid(name) or not npm_metadata.range_valid(specifier)
                        or entry.get('ecosystem') != 'npm' or extras or entry['marker_present']
                        or entry.get('origin') not in (npm_lock_metadata.ORIGINS if npm_lock else npm_metadata.ORIGINS)
                        or entry.get('optional_group') is not None
                        or entry['declared_exact_version'] != npm_metadata.exact_version(specifier)):
                    raise ValueError('Inconsistent npm declaration')
                if npm_lock and (npm_metadata.exact_version(specifier) is None
                        or entry['origin'] != ('npm.lock.dependencies' if row['lockfile_version']==1 else 'npm.lock.packages')):
                    raise ValueError('Inconsistent npm lock entry')
                signatures[(path, entry['origin'], None, name, (), specifier, False)] += 1
                continue
            encoded = name + ('[' + ','.join(extras) + ']' if extras else '') + specifier
            if not 1 <= len(encoded) <= 2000:
                raise ValueError('Declaration bound exceeded')
            requirement = Requirement(encoded)
            specs = list(requirement.specifier)
            exact = specs[0].version if len(specs) == 1 and specs[0].operator == '==' and '*' not in specs[0].version else None
            if (requirement.url is not None or requirement.marker is not None
                    or name != canonicalize_name(requirement.name) or extras != sorted(requirement.extras)
                    or specifier != str(requirement.specifier) or any(s.operator == '===' for s in specs)
                    or entry['declared_exact_version'] != exact):
                raise ValueError('Inconsistent declaration')
            origin, group = (entry.get('origin'), entry.get('optional_group')) if modern else (None, None)
            if origin == 'dependency-groups' and value.get('dependency_group_profile') != GROUP_PROFILE:
                raise ValueError('Dependency group parser provenance unavailable')
            if lock and (origin != 'pylock.packages' or group is not None or extras
                    or specifier and exact is None):
                raise ValueError('Locked package identity differs')
            if modern and not lock and (origin not in ORIGINS or (not project and origin != 'requirements')
                    or (project and origin == 'requirements') or
                    (not group_valid(group) if origin in ('project.optional-dependencies', 'dependency-groups') else group is not None)):
                raise ValueError('Dependency origin/group differs')
            signatures[(path, origin, group, name, tuple(extras), specifier, entry['marker_present'])] += 1
    validate_paths(list(manifest))
    if npm_locked and not any(npm_lock_metadata.is_lock_path(path) for path in manifest):
        raise ValueError('npm lock identity absent')
    if mixed and not npm_locked and not any(PurePosixPath(path).name == 'package.json' for path in manifest):
        raise ValueError('npm manifest identity absent')
    if locked and not mixed and not any(is_lock_path(path) for path in manifest):
        raise ValueError('Lock manifest identity absent')
    if modern and not locked and not any(PurePosixPath(path).name == 'pyproject.toml' for path in manifest):
        raise ValueError('Modern manifest identity absent')
    if sum(signatures.values()) != value['stored_declarations']:
        raise ValueError('Inconsistent declaration count')
    return manifest, signatures


def compare(current, prior, *, cancellation_check=None):
    codec = current.get('declared_dependencies', {}).get('version') if isinstance(current.get('declared_dependencies'), dict) else None
    modern = codec in (PROJECT_VERSION, LOCK_VERSION, MIXED_VERSION, MIXED_LOCK_VERSION)
    empty = {'version': 'declared-python-npm-lock-manifest-changes-v1' if codec == MIXED_LOCK_VERSION else 'declared-python-npm-manifest-changes-v1' if codec == MIXED_VERSION else 'declared-python-lock-manifest-changes-v1' if codec == LOCK_VERSION else
        'declared-python-manifest-changes-v2' if modern else 'declared-requirements-changes-v1', 'status': 'unavailable',
        'reason': 'baseline_missing', 'prior_investigation_id': None,
        'changed_files': None, 'added_declarations': None, 'removed_declarations': None,
        'captured_declarations_changed': None, 'manifest_content_changed': None,
        'current_manifest_sha256': None, 'prior_manifest_sha256': None,
        'coverage': 'declared_names_origins_optional_groups_extras_specifiers_and_marker_presence_not_marker_values' if modern else 'declared_names_extras_specifiers_and_marker_presence_not_marker_values',
        'marker_condition_changes': None, 'installed_version_changes': None,
        'vulnerability_status': 'not_assessed', 'training_truth': False, 'automatic_execution_authorized': False}
    if prior is None:
        return empty
    if not isinstance(prior, dict) or any(prior.get(field) != current.get(field) for field in
            ('owner_id','program_id','asset_id','asset_kind','policy_reference','tool','tool_version','analysis_profile')):
        return dict(empty, reason='research_boundary_or_profile_differs')
    try:
        reference = prior['record_id']
        if not isinstance(reference, str) or str(uuid.UUID(reference)) != reference:
            raise ValueError('Canonical investigation reference required')
        if prior['declared_dependencies']['version'] != current['declared_dependencies']['version']:
            return dict(empty,reason='dependency_codec_differs')
        if prior['declared_dependencies'].get('dependency_group_profile') != current['declared_dependencies'].get('dependency_group_profile'):
            return dict(empty, reason='dependency_parser_profile_differs')
        if prior['declared_dependencies'].get('npm_parser_profile') != current['declared_dependencies'].get('npm_parser_profile'):
            return dict(empty, reason='dependency_parser_profile_differs')
        if prior['declared_dependencies'].get('npm_lock_profile') != current['declared_dependencies'].get('npm_lock_profile'):
            return dict(empty, reason='dependency_parser_profile_differs')
        old_manifest, old = _projection(prior, cancellation_check)
        new_manifest, new = _projection(current, cancellation_check)
        if (old_manifest.keys() != new_manifest.keys()
                or prior['declared_dependencies']['policy_reference'] != current['declared_dependencies']['policy_reference']
                or not isinstance(current['declared_dependencies']['policy_reference'], str)
                or not 1 <= len(current['declared_dependencies']['policy_reference'].strip()) <= 2000):
            return dict(empty, reason='dependency_read_boundary_differs')
        for path in new_manifest:
            if new_manifest[path] == old_manifest[path] and (
                    Counter({key: count for key, count in old.items() if key[0] == path}) !=
                    Counter({key: count for key, count in new.items() if key[0] == path})):
                raise ValueError('Identical file digest has inconsistent declarations')
    except PolicyDenied:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, InvalidRequirement):
        return dict(empty, reason='inventory_or_reference_unavailable')
    def entries(counter):
        return [{'component': path, 'name': name, 'extras': list(extras), 'specifier': specifier,
            'marker_present': marker, 'occurrences': count,
            **({'ecosystem': 'npm'} if origin in npm_metadata.ORIGINS | npm_lock_metadata.ORIGINS else {}),
            **({'origin':origin,'optional_group':group} if modern else {})}
            for (path, origin, group, name, extras, specifier, marker), count in
            sorted(counter.items(),key=lambda item: tuple('' if part is None else part for part in item[0]))]
    changed = sorted(path for path in new_manifest if new_manifest[path] != old_manifest[path])
    if cancellation_check:
        cancellation_check()
    return dict(empty, status='compared', reason=None, prior_investigation_id=reference,
        current_manifest_sha256=hashlib.sha256(json.dumps(new_manifest,sort_keys=True).encode()).hexdigest(),
        prior_manifest_sha256=hashlib.sha256(json.dumps(old_manifest,sort_keys=True).encode()).hexdigest(),
        changed_files=changed, added_declarations=entries(new-old), removed_declarations=entries(old-new),
        captured_declarations_changed=new != old, manifest_content_changed=bool(changed))
