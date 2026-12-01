"""Bounded correlation of captured declarations with selected advisory metadata.

Pure evidence transformation; callers must enforce current owned source-use
authority. This module neither fetches sources nor retains derived evidence.
"""
from packaging.requirements import Requirement
from .advisory_metadata import VERSION, NPM_VERSION, MAX_BYTES, digest, normalize, version_context
from .dependency_changes import _projection
from .npm_metadata import ORIGINS as NPM_ORIGINS
from .npm_lock_metadata import ORIGINS as NPM_LOCK_ORIGINS
import json


def _validated(payload):
    if not isinstance(payload, dict) or payload.get('version') not in (VERSION,NPM_VERSION):
        raise ValueError('Selected advisory metadata unavailable')
    if len(json.dumps(payload, allow_nan=False).encode()) > MAX_BYTES:
        raise ValueError('Advisory metadata bound exceeded')
    # Round-trip through intake validation: do not trust a codec label alone.
    sources = []
    for record in payload['records']:
        source = {'id': record['id'], 'modified': record['reported_modified'], 'affected': []}
        for key in ('published', 'withdrawn'):
            if record['reported_' + key] is not None:
                source[key] = record['reported_' + key]
        omitted = record['unsupported_packages']
        if type(omitted) is not int or not 0 <= omitted <= 100:
            raise ValueError('Unsupported package count unavailable')
        source['affected'].extend({'package': {'ecosystem': 'unsupported'}} for _ in range(omitted))
        for package in record['affected']:
            missing = package['unsupported_ranges']
            if type(missing) is not int or not 0 <= missing <= 100:
                raise ValueError('Unsupported range count unavailable')
            source['affected'].append({'package': {'ecosystem': package['ecosystem'], 'name': package['name']},
                'versions': package['versions'], 'ranges': package['ranges'] + [{'type': 'unsupported'}] * missing})
        sources.append(source)
    if digest(normalize(sources,include_npm=payload['version']==NPM_VERSION)) != digest(payload):
        raise ValueError('Inconsistent minimized advisory metadata')
    return payload['records']


def correlate(result, payload, *, cancellation_check=None, limit=200):
    """Return historical declaration leads, without making vulnerability claims."""
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError('Bounded correlation result limit required')
    manifest, signatures = _projection(result, cancellation_check, allow_partial=True)
    inventory_complete = result['declared_dependencies']['declarations_complete']
    records = _validated(payload)
    index = {}
    withdrawn = 0
    for record in records:
        if record['reported_withdrawn'] is not None:
            withdrawn += 1
            continue
        for package in record['affected']:
            index.setdefault((package['ecosystem'],package['name']), []).append((record, package))
    leads, comparisons, truncated = [], 0, False
    positions = {}
    for (path, origin, group, name, extras, specifier, marker), count in signatures.items():
        npm = origin in NPM_ORIGINS | NPM_LOCK_ORIGINS
        if npm and payload['version'] != NPM_VERSION:
            continue
        if npm:
            from .npm_metadata import exact_version
            exact=exact_version(specifier)
        else:
            requirement = Requirement(name + specifier)
            specs = list(requirement.specifier)
            exact = specs[0].version if len(specs) == 1 and specs[0].operator == '==' and '*' not in specs[0].version else None
        ecosystem='npm' if npm else 'PyPI'
        for record, package in index.get((ecosystem,name), []):
            if cancellation_check:
                cancellation_check()
            comparisons += 1
            if comparisons > 10000:
                truncated = True
                break
            state = version_context(package, exact) if exact is not None else 'unknown'
            if state == 'not_listed_in_selected_metadata':
                continue
            identity = (path,origin,group,name,extras,specifier,marker,record['id'])
            if identity in positions:
                if state == 'candidate':
                    leads[positions[identity]]['version_context'] = state
                continue
            if len(leads) == limit:
                truncated = True
                break
            leads.append({'component': path, 'source_sha256': manifest[path], 'origin': origin,
                **({'ecosystem':ecosystem} if payload['version']==NPM_VERSION else {}),
                'optional_group': group, 'name': name, 'extras': list(extras), 'specifier': specifier,
                'declared_exact_version': exact, 'marker_present': marker, 'occurrences': count,
                'advisory_id': record['id'], 'source_reference': record['source_reference'],
                'reported_modified': record['reported_modified'], 'reported_published': record['reported_published'],
                'version_context': state, 'package_identity_verified': False})
            positions[identity] = len(leads)-1
        if truncated:
            break
    npm_unassessed = 0 if payload['version']==NPM_VERSION else sum(count for (_, origin, _, _, _, _, _), count in signatures.items() if origin in NPM_ORIGINS | NPM_LOCK_ORIGINS)
    return {'version': 'declared-pypi-npm-advisory-context-v1' if payload['version']==NPM_VERSION else 'declared-pypi-advisory-context-v1', 'status': 'partial' if truncated or npm_unassessed or not inventory_complete else 'compared',
        'inventory_complete': inventory_complete,
        'leads': leads, 'truncated': truncated, 'comparisons': min(comparisons, 10000),
        'withdrawn_records_excluded': withdrawn, 'advisory_payload_sha256': digest(payload),
        'npm_declarations_not_assessed': npm_unassessed,
        'manifest_sha256': manifest, 'source_authenticity': 'operator_supplied_unverified',
        'source_freshness': 'not_verified', 'installed_versions': None, 'reachability': 'not_assessed',
        'marker_resolution': 'not_performed', 'vulnerability_status': 'not_assessed',
        'training_truth': False, 'testing_authorized': False, 'submission_authorized': False,
        'network_requests': 0}
