"""Minimized untrusted OSV metadata; no retrieval, instruction text or authority."""
from datetime import datetime, timezone
import hashlib
import json
import re
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

VERSION = 'retained-osv-pypi-metadata-v1'
NPM_VERSION = 'retained-osv-pypi-npm-metadata-v1'
MAX_BYTES = 65536
ID = r'(?:GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|CVE-[0-9]{4}-[0-9]{4,12}|PYSEC-[0-9]{4}-[0-9]{1,12})'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
        ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def timestamp(value):
    if (not isinstance(value, str) or len(value) > 40 or not value.endswith('Z')
            or re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z', value) is None):
        raise ValueError('UTC advisory timestamp required')
    try:
        parsed = datetime.fromisoformat(value[:-1] + '+00:00')
    except ValueError:
        raise ValueError('UTC advisory timestamp required') from None
    current = datetime.now(timezone.utc)
    if timestamp_key(value) > (current.replace(microsecond=0), current.microsecond*1000):
        raise ValueError('Future advisory timestamp unavailable')
    fraction = value.split('.',1)[1][:-1] if '.' in value else ''
    if len(fraction)>6:
        return value[:19]+'.'+fraction.ljust(9,'0')+'Z'
    return parsed.isoformat().replace('+00:00', 'Z')


def timestamp_key(value):
    parsed=datetime.fromisoformat(value[:-1]+'+00:00')
    fraction=value.split('.',1)[1][:-1] if '.' in value else ''
    return parsed.replace(microsecond=0),int(fraction.ljust(9,'0'))


def package_version(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 200:
        raise ValueError('Bounded package version required')
    try:
        return str(Version(value))
    except InvalidVersion:
        raise ValueError('Unsupported package version') from None


def version_context(package, declared_version):
    """Evaluate selected normalized metadata, never installed vulnerability truth.

    Returns candidate, not_listed_in_selected_metadata, or unknown. Unsupported
    ranges and ambiguous transitions cannot establish a negative result.
    """
    if isinstance(package, dict) and package.get('ecosystem') == 'npm':
        from .npm_advisory_versions import context
        return context(package, declared_version)
    target = Version(package_version(declared_version))
    if not isinstance(package, dict) or package.get('ecosystem') != 'PyPI':
        raise ValueError('Normalized PyPI metadata required')
    versions, ranges = package.get('versions'), package.get('ranges')
    omitted = package.get('unsupported_ranges')
    if (not isinstance(versions, list) or len(versions) > 1000
            or not isinstance(ranges, list) or len(ranges) > 100
            or type(omitted) is not int or not 0 <= omitted <= 100):
        raise ValueError('Bounded normalized version metadata required')
    listed = {Version(package_version(value)) for value in versions}
    unknown = bool(omitted) or not (versions or ranges)
    matches = target in listed
    for interval in ranges:
        if not isinstance(interval, dict) or interval.get('type') != 'ECOSYSTEM':
            raise ValueError('Normalized ecosystem range required')
        events = interval.get('events')
        if not isinstance(events, list) or not 1 <= len(events) <= 100:
            raise ValueError('Bounded normalized events required')
        transitions, limits, kinds = {}, [], set()
        for event in events:
            if not isinstance(event, dict) or len(event) != 1:
                raise ValueError('Single normalized event required')
            kind, value = next(iter(event.items()))
            if kind not in {'introduced', 'fixed', 'last_affected', 'limit'}:
                raise ValueError('Supported normalized event required')
            kinds.add(kind)
            if kind == 'limit':
                limits.append(None if value == '*' else Version(package_version(value)))
                continue
            # OSV introduced "0" precedes every real version, including prereleases.
            key = (0, Version('0')) if kind == 'introduced' and value == '0' else (1, Version(package_version(value)))
            transitions.setdefault(key, set()).add(kind)
        if 'introduced' not in kinds or {'fixed', 'last_affected'} <= kinds:
            raise ValueError('Unsupported normalized event combination')
        if limits and not any(limit is None or target < limit for limit in limits):
            continue
        if any(len(actions) != 1 for actions in transitions.values()):
            unknown = True
            continue
        affected = False
        for (rank, version), actions in sorted(transitions.items()):
            kind = next(iter(actions))
            if rank == 0 or (target > version if kind == 'last_affected' else target >= version):
                affected = kind == 'introduced'
        matches = matches or affected
    return 'candidate' if matches else 'unknown' if unknown else 'not_listed_in_selected_metadata'


def normalize(values, *, include_npm=False):
    if type(include_npm) is not bool:
        raise ValueError('Explicit npm metadata choice required')
    if not isinstance(values, list) or not 1 <= len(values) <= 100:
        raise ValueError('Bounded advisory record array required')
    try:
        if len(json.dumps(values, allow_nan=False).encode()) > MAX_BYTES:
            raise ValueError('Advisory input bound exceeded')
    except (TypeError, RecursionError):
        raise ValueError('JSON advisory data required') from None
    output, seen, count = [], set(), 0
    for value in values:
        if (not isinstance(value, dict) or not isinstance(value.get('id'), str)
                or re.fullmatch(ID, value['id']) is None or value['id'] in seen):
            raise ValueError('Unique supported advisory identity required')
        seen.add(value['id'])
        if 'schema_version' in value and (not isinstance(value['schema_version'], str)
                or re.fullmatch(r'1\.\d{1,3}\.\d{1,3}', value['schema_version']) is None):
            raise ValueError('Unsupported advisory schema version')
        modified = timestamp(value.get('modified'))
        published = timestamp(value['published']) if 'published' in value else None
        withdrawn = timestamp(value['withdrawn']) if 'withdrawn' in value else None
        if published is not None and timestamp_key(published) > timestamp_key(modified):
            raise ValueError('Advisory publication follows modification')
        affected = value.get('affected', [])
        if not isinstance(affected, list) or len(affected) > 100:
            raise ValueError('Bounded affected package array required')
        packages, unsupported = [], 0
        for item in affected:
            count += 1
            if count > 1000:
                raise ValueError('Advisory package bound exceeded')
            if not isinstance(item, dict) or not isinstance(item.get('package'), dict):
                raise ValueError('Affected package object required')
            package = item['package']
            ecosystem = package.get('ecosystem')
            npm = include_npm and ecosystem == 'npm'
            if ecosystem != 'PyPI' and not npm:
                unsupported += 1
                continue
            name = package.get('name')
            from .npm_metadata import name_valid
            from .npm_advisory_versions import normalize_version
            if (not name_valid(name) if npm else not isinstance(name, str) or len(name) > 200 or
                    re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?', name) is None):
                raise ValueError('Supported ecosystem package name required')
            normalize_package_version = normalize_version if npm else package_version
            versions = item.get('versions', [])
            ranges = item.get('ranges', [])
            if (not isinstance(versions, list) or len(versions) > 1000
                    or not isinstance(ranges, list) or len(ranges) > 100):
                raise ValueError('Bounded advisory version data required')
            captured, omitted = [], 0
            for interval in ranges:
                if not isinstance(interval, dict):
                    raise ValueError('Advisory range object required')
                if interval.get('type') not in (('SEMVER','ECOSYSTEM') if npm else ('ECOSYSTEM',)):
                    omitted += 1
                    continue
                events = interval.get('events')
                if not isinstance(events, list) or not 1 <= len(events) <= 100:
                    raise ValueError('Bounded advisory events required')
                encoded, kinds = [], set()
                for event in events:
                    if (not isinstance(event, dict) or len(event) != 1 or
                            next(iter(event)) not in {'introduced', 'fixed', 'last_affected', 'limit'}):
                        raise ValueError('Single supported range event required')
                    kind, version = next(iter(event.items()))
                    kinds.add(kind)
                    encoded.append({kind: '*' if kind == 'limit' and version == '*' else
                        '0' if npm and kind == 'introduced' and version == '0' else normalize_package_version(version)})
                if 'introduced' not in kinds or {'fixed', 'last_affected'} <= kinds:
                    raise ValueError('Unsupported advisory event combination')
                captured.append({'type': interval['type'], 'events': encoded})
            packages.append({'ecosystem': ecosystem, 'name': name if npm else canonicalize_name(name),
                'versions': sorted(set(normalize_package_version(version) for version in versions)),
                'ranges': captured, 'unsupported_ranges': omitted})
        output.append({'id': value['id'], 'source_reference': 'https://osv.dev/vulnerability/' + value['id'],
            'reported_modified': modified, 'reported_published': published, 'reported_withdrawn': withdrawn,
            'affected': packages, 'unsupported_packages': unsupported})
    payload = {'version': NPM_VERSION if include_npm else VERSION, 'records': output, 'source_authenticity': 'operator_supplied_unverified',
        'source_freshness': 'not_verified', 'coverage': 'selected_pypi_and_npm_versions_and_events' if include_npm else 'selected_pypi_versions_and_ecosystem_events',
        'narrative_retained': False, 'network_requests': 0, 'instructions_executed': False,
        'training_truth': False, 'testing_authorized': False, 'submission_authorized': False}
    if len(json.dumps(payload).encode()) > MAX_BYTES:
        raise ValueError('Minimized advisory snapshot bound exceeded')
    return payload
