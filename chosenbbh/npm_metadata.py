"""Static registry dependency declarations; never resolve or install packages."""
import json
import re

MAX_BYTES = 256_000
ORIGINS = {'npm.' + field for field in
    ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies')}
FIELDS = ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies')
VERSION = 'bounded-static-npm-declarations-v1'
_NAME = re.compile(r'(?:@[a-z0-9_.-]+/)?[a-z0-9][a-z0-9_.-]*')
_NUMBER = r'(?:0|[1-9][0-9]{0,15})'
_PART = rf'(?:{_NUMBER}|[xX*])'
_IDENT = r'[0-9A-Za-z-]{1,100}(?:\.[0-9A-Za-z-]{1,100})*'
_VERSION = rf'{_PART}(?:\.{_PART}){{0,2}}(?:-{_IDENT})?(?:\+{_IDENT})?'
_TOKEN = re.compile(rf'(?:[~^]|[<>]=?|=)?\s*v?{_VERSION}')
_EXACT = re.compile(rf'v?({_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-{_IDENT})?(?:\+{_IDENT})?)')


def name_valid(name):
    return isinstance(name, str) and len(name) <= 214 and _NAME.fullmatch(name) is not None


def range_valid(value):
    """Bounded numeric range syntax only; tags, aliases and locations excluded.

    This does not evaluate npm semver or assert that a range has a solution.
    """
    if not isinstance(value, str) or not 1 <= len(value) <= 1000 or value != value.strip():
        return False
    for alternative in value.split('||'):
        alternative = alternative.strip()
        if not alternative:
            return False
        if ' - ' in alternative:
            pieces = alternative.split(' - ')
            if len(pieces) != 2 or any(re.fullmatch(rf'v?{_VERSION}', p) is None for p in pieces):
                return False
            continue
        position = 0
        while position < len(alternative):
            match = _TOKEN.match(alternative, position)
            if match is None:
                return False
            position = match.end()
            if position < len(alternative):
                if not alternative[position].isspace():
                    return False
                while position < len(alternative) and alternative[position].isspace():
                    position += 1
    return True


def exact_version(value):
    match = _EXACT.fullmatch(value)
    return match.group(1) if match else None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON field')
        result[key] = value
    return result


def declarations(data, row, allowance, *, cancellation_check=None):
    row.update(unsupported_entries=0, npm_metadata_state='unavailable',
        unassessed_fields_present=[], semver_resolution='not_performed')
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
    if not isinstance(value, dict):
        row['status'] = 'json_unavailable'
        return 0
    row['npm_metadata_state'] = 'captured_registry_declarations'
    row['unassessed_fields_present'] = [field for field in
        ('overrides', 'workspaces', 'bundleDependencies', 'bundledDependencies', 'peerDependenciesMeta')
        if field in value]
    count = 0
    for field in FIELDS:
        entries = value.get(field, {})
        if not isinstance(entries, dict):
            row['unsupported_entries'] += 1
            continue
        for index, (name, specifier) in enumerate(entries.items()):
            if cancellation_check and index % 128 == 0:
                cancellation_check()
            if count >= allowance:
                row['unsupported_entries'] += len(entries) - index
                break
            if not name_valid(name) or not range_valid(specifier):
                row['unsupported_entries'] += 1
                continue
            row['declarations'].append(dict(name=name, specifier=specifier, extras=[],
                marker_present=False, declared_exact_version=exact_version(specifier),
                line=None, installed_version=None, origin='npm.' + field,
                optional_group=None, ecosystem='npm'))
            count += 1
    return count
