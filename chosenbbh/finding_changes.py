"""Scanner observation history; disappearance never proves remediation."""
from collections import Counter
import hashlib
import json
import re
from .source_changes import compare as compare_sources
from .source_changes import _projection as source_projection

VERSION = 'static-observation-index-v1'
MAX_OBSERVATIONS = 1000


def snapshot_occurrences(result):
    """Bounded complete static snapshot count, including retained cache output.

    Counts are per snapshot, not unique discoveries or validated findings.
    Missing legacy cache evidence raises rather than returning a false zero.
    """
    if result.get('tool') != 'bandit':
        raise ValueError('Unsupported static scanner')
    source_projection(result)
    return sum(_observations(result).values())


def _manifest_digest(result):
    manifest = result['source_manifest']
    if not isinstance(manifest, dict) or not 1 <= len(manifest) <= 200:
        raise ValueError('Bounded source snapshot required')
    for name, digest in manifest.items():
        if (not isinstance(name, str) or not 1 <= len(name) <= 10000
                or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)):
            raise ValueError('Invalid source snapshot')
    return hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()


def _observations(result):
    digest = _manifest_digest(result)
    value = result.get('scanner_observation_index')
    if value is None:
        # Old complete scans are usable; old cache rows contain no findings and
        # cannot be interpreted as a clean scan.
        if result.get('scan_outcome') != 'scanned':
            raise ValueError('Cached scan lacks retained observation index')
        rows = result['findings']
        if not isinstance(rows, list) or len(rows) > MAX_OBSERVATIONS:
            raise ValueError('Invalid scanner findings')
        counts = Counter()
        for row in rows:
            if row.get('source_sha256') != result['source_manifest'].get(row.get('component')):
                raise ValueError('Finding source mismatch')
            counts[(row['component'], row['rule_id'], row['root_cause_sha256'])] += 1
    else:
        if (not isinstance(value, dict) or value.get('version') != VERSION
                or value.get('source_manifest_sha256') != digest
                or value.get('coverage') != 'component_rule_and_structural_anchor_occurrences'
                or value.get('vulnerability_resolution_verified') is not False
                or not isinstance(value.get('observations'), list)
                or len(value['observations']) > MAX_OBSERVATIONS):
            raise ValueError('Invalid observation index')
        counts = Counter()
        for row in value['observations']:
            key = (row['component'], row['rule_id'], row['root_cause_sha256'])
            if key in counts or type(row['occurrences']) is not int or row['occurrences'] < 1:
                raise ValueError('Duplicate or invalid occurrence count')
            counts[key] = row['occurrences']
    if sum(counts.values()) > MAX_OBSERVATIONS:
        raise ValueError('Observation bound exceeded')
    for component, rule, anchor in counts:
        if (component not in result['source_manifest'] or not isinstance(rule, str)
                or not re.fullmatch('B[0-9]{3}', rule) or not isinstance(anchor, str)
                or not re.fullmatch('[0-9a-f]{64}', anchor)):
            raise ValueError('Invalid observation identity')
    if value is not None and result.get('scan_outcome') == 'scanned':
        original = dict(result)
        original.pop('scanner_observation_index')
        if counts != _observations(original):
            raise ValueError('Observation index differs from actual scan')
    if result.get('scan_outcome') not in {'scanned', 'unchanged'}:
        raise ValueError('Incomplete scanner outcome')
    return counts


def _entries(counts):
    return [{'component': component, 'rule_id': rule, 'root_cause_sha256': anchor,
        'occurrences': count} for (component, rule, anchor), count in sorted(counts.items())]


def attach(result, prior, *, cancellation_check=None):
    """Called after a successful fixed scanner run or exact snapshot reuse."""
    if cancellation_check:
        cancellation_check()
    summary = {'version': 'static-observation-changes-v1', 'status': 'unavailable',
        'reason': 'baseline_missing', 'prior_investigation_id': None,
        'new_observations': None, 'no_longer_observed': None, 'retained_occurrences': None,
        'scanner_observations_changed': None, 'vulnerability_resolution_verified': False,
        'runtime_validation_performed': False, 'training_truth': False,
        'coverage': 'component_rule_and_structural_anchor_occurrences',
        'interpretation': 'absence_from_scanner_output_is_not_verified_remediation'}
    try:
        if result['scan_outcome'] == 'unchanged':
            if not isinstance(prior, dict) or any(result.get(k) != prior.get(k) for k in
                    ('owner_id', 'program_id', 'asset_id', 'asset_kind', 'policy_reference',
                     'tool', 'tool_version', 'analysis_profile', 'source_manifest')):
                raise ValueError('Cache boundary mismatch')
            counts = _observations(prior)
        else:
            counts = _observations(result)
        result['scanner_observation_index'] = {'version': VERSION,
            'source_manifest_sha256': _manifest_digest(result), 'observations': _entries(counts),
            'coverage': summary['coverage'], 'vulnerability_resolution_verified': False}
        if prior is not None:
            source_changes = compare_sources(result, prior)
            if source_changes['status'] != 'compared':
                summary['reason'] = source_changes['reason']
            else:
                old = _observations(prior)
                summary.update(status='compared', reason=None,
                    prior_investigation_id=source_changes['prior_investigation_id'],
                    new_observations=_entries(counts-old), no_longer_observed=_entries(old-counts),
                    retained_occurrences=sum((counts & old).values()),
                    scanner_observations_changed=counts != old)
    except (ValueError, KeyError, TypeError, AttributeError):
        summary['reason'] = 'observation_index_unavailable'
    if cancellation_check:
        cancellation_check()
    result['scanner_observation_changes'] = summary
    return result
