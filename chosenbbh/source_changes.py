"""Observed snapshot changes, never runtime dependency or vulnerability claims."""
import hashlib
import json
import re
import uuid
from .source_imports import VERSION as IMPORT_VERSION, MAX_IMPORTS


def _projection(result):
    manifest, value = result['source_manifest'], result['asset_intelligence']
    if (not isinstance(manifest, dict) or not 1 <= len(manifest) <= 200
            or any(not isinstance(name, str) or not 1 <= len(name) <= 10000
                or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)
                for name, digest in manifest.items())
            or value['version'] != IMPORT_VERSION or value['syntax_inventory_complete'] is not True
            or value['method'] != 'approved_python_snapshot_import_syntax'
            or value['coverage'] != 'python_import_statements_only_not_runtime_dependencies'
            or value['project_code_executed'] is not False
            or value['vulnerability_status'] != 'not_assessed'
            or value['dynamic_import_resolution'] != 'not_performed'
            or type(value['network_requests']) is not int or value['network_requests'] != 0
            or value['package_versions'] is not None or value['advisory_matches'] is not None
            or type(value['named_dynamic_import_calls']) is not int
            or not 0 <= value['named_dynamic_import_calls'] <= 10000000
            or type(value['omitted_imports']) is not int or value['omitted_imports'] != 0
            or type(value['stored_imports']) is not int or not 0 <= value['stored_imports'] <= MAX_IMPORTS
            or value['source_manifest_sha256'] != hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
            or not isinstance(value['files'], list) or len(value['files']) != len(manifest)):
        raise ValueError('Incomplete or inconsistent source inventory')
    signatures, roots, count = {}, {}, 0
    for file in value['files']:
        name = file['component']
        if (name not in manifest or name in signatures or file['source_sha256'] != manifest[name]
                or file['parse_status'] != 'parsed' or not isinstance(file['imports'], list)
                or len(file['imports']) > MAX_IMPORTS):
            raise ValueError('Inconsistent source component')
        entries = []
        for entry in file['imports']:
            module, level, kind = entry['module'], entry['relative_level'], entry['kind']
            if (not isinstance(module, str) or len(module) > 2000
                    or module and not all(part.isidentifier() for part in module.split('.'))
                    or type(level) is not int or not 0 <= level <= 2000
                    or kind not in {'import', 'from_import'}
                    or type(entry['line']) is not int or not 1 <= entry['line'] <= 2000000
                    or kind == 'import' and (level != 0 or not module)
                    or not module and level == 0):
                raise ValueError('Inconsistent import entry')
            entries.append((module, level, kind))
            count += 1
            if count > MAX_IMPORTS:
                raise ValueError('Import comparison bound exceeded')
            if level == 0 and module:
                root = module.split('.')[0]
                roots[root] = roots.get(root, 0) + 1
        signatures[name] = sorted(entries)
    expected = [{'import_root': root, 'observed_occurrences': occurrences,
        'local_source_candidates': sorted(name for name in manifest
            if name == root + '.py' or name.startswith(root + '/')),
        'resolution_status': 'not_resolved', 'installed_version': None}
        for root, occurrences in sorted(roots.items())]
    if (count != value['stored_imports'] or not isinstance(value['modules'], list)
            or len(value['modules']) > MAX_IMPORTS
            or any(not isinstance(row, dict) or type(row.get('observed_occurrences')) is not int
                for row in value['modules']) or value['modules'] != expected):
        raise ValueError('Inconsistent import summary')
    return manifest, signatures, set(roots)


def compare(current, prior):
    summary = {'version': 'observed-source-changes-v1', 'status': 'unavailable',
        'reason': 'baseline_missing', 'prior_investigation_id': None,
        'added_files': None, 'removed_files': None, 'changed_files': None,
        'import_signature_changed_files': None, 'added_import_roots': None, 'removed_import_roots': None,
        'source_changed': None, 'captured_import_signatures_changed': None,
        'named_dynamic_import_call_delta': None,
        'coverage': 'captured_import_module_paths_levels_and_kinds_not_aliases_or_members',
        'current_manifest_sha256': None, 'prior_manifest_sha256': None,
        'package_version_changes': None, 'vulnerability_status': 'not_assessed',
        'training_truth': False, 'automatic_execution_authorized': False}
    if prior is None:
        return summary
    if not isinstance(prior, dict) or any(prior.get(field) != current.get(field) for field in
            ('owner_id', 'program_id', 'asset_id', 'asset_kind', 'policy_reference')):
        return dict(summary, reason='research_boundary_differs')
    if any(prior.get(field) != current.get(field) for field in ('tool', 'tool_version', 'analysis_profile')):
        return dict(summary, reason='analysis_profile_differs')
    try:
        reference = prior['record_id']
        if not isinstance(reference, str) or str(uuid.UUID(reference)) != reference:
            raise ValueError('Canonical prior investigation required')
        old, old_imports, old_roots = _projection(prior)
        new, new_imports, new_roots = _projection(current)
    except (ValueError, KeyError, TypeError, AttributeError):
        return dict(summary, reason='inventory_or_reference_unavailable')
    added, removed = sorted(new.keys() - old.keys()), sorted(old.keys() - new.keys())
    changed = sorted(name for name in new.keys() & old.keys() if new[name] != old[name])
    imports = sorted(name for name in new.keys() | old.keys()
        if new_imports.get(name, []) != old_imports.get(name, []))
    return dict(summary, status='compared', reason=None, prior_investigation_id=reference,
        current_manifest_sha256=current['asset_intelligence']['source_manifest_sha256'],
        prior_manifest_sha256=prior['asset_intelligence']['source_manifest_sha256'],
        named_dynamic_import_call_delta=current['asset_intelligence']['named_dynamic_import_calls']
            - prior['asset_intelligence']['named_dynamic_import_calls'],
        added_files=added, removed_files=removed, changed_files=changed, import_signature_changed_files=imports,
        added_import_roots=sorted(new_roots - old_roots), removed_import_roots=sorted(old_roots - new_roots),
        source_changed=bool(added or removed or changed), captured_import_signatures_changed=bool(imports))
