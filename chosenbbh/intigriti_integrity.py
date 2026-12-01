"""Structural catalog integrity; digests do not independently authenticate data."""
import hashlib
import json
import re
from .intigriti_discovery import DiscoveryRequest, _program

FALSE_FIELDS = {'atomic_snapshot_verified', 'account_catalog_complete_verified',
    'source_authenticity_verified', 'platform_account_identity_verified',
    'complete_policy_verified', 'testing_authorized', 'submission_authorized',
    'reward_values_parsed', 'training_truth'}
COLLECTION_FIELDS = FALSE_FIELDS | {'version', 'platform', 'resource', 'page_size',
    'pages', 'objects', 'response_bytes', 'advertised_object_count',
    'pagination_exhausted', 'collection_sha256'}
PAGE_FIELDS = {'source_url', 'offset', 'limit', 'response_sha256', 'response_bytes',
    'object_offset', 'object_count', 'advertised_object_count'}


def _shape(value, fields):
    if type(value) is not dict or set(value) != fields:
        raise ValueError('Exact minimized catalog shape required')


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('Bounded exact catalog integer required')
    return value


def _sha(value):
    if type(value) is not str or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('Catalog SHA-256 commitment required')
    return value


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
        separators=(',', ':'), allow_nan=False)


def validate_collection(payload):
    """Reject malformed or rehashed inconsistent catalogs before storage/readback.

    Source receipt/tenant/approval binding remains the publisher's responsibility.
    No raw responses are retained here to authenticate object content against TLS.
    """
    from .intigriti_collection import VERSION, MAX_PAGES, MAX_BYTES, MAX_OBJECTS
    try:
        _shape(payload, COLLECTION_FIELDS)
        size = _integer(payload['page_size'], 1, 100)
        count = _integer(payload['advertised_object_count'], 0, MAX_OBJECTS)
        pages, objects = payload['pages'], payload['objects']
        if (payload['version'] != VERSION or payload['platform'] != 'intigriti'
                or payload['resource'] != 'programs' or payload['pagination_exhausted'] is not True
                or any(payload[key] is not False for key in FALSE_FIELDS)
                or type(pages) is not list or not 1 <= len(pages) <= MAX_PAGES
                or type(objects) is not list or len(objects) != count):
            raise ValueError('Catalog claim boundary or object count differs')
        offset, total = 0, 0
        for index, page in enumerate(pages):
            _shape(page, PAGE_FIELDS)
            request = DiscoveryRequest(offset=offset, limit=size)
            if (_integer(page['offset'], 0, MAX_OBJECTS) != offset
                    or _integer(page['object_offset'], 0, MAX_OBJECTS) != offset
                    or _integer(page['limit'], 1, 100) != size
                    or page['source_url'] != request.url
                    or _integer(page['advertised_object_count'], 0, MAX_OBJECTS) != count):
                raise ValueError('Catalog page provenance differs')
            _sha(page['response_sha256'])
            length = _integer(page['object_count'], 0, size)
            final = index == len(pages) - 1
            if (not final and (length != size or offset + length >= count)
                    or final and offset + length != count
                    or length == 0 and (count != 0 or len(pages) != 1)):
                raise ValueError('Catalog page sequence is not exhausted')
            offset += length
            total += _integer(page['response_bytes'], 1, 1048576)
        if _integer(payload['response_bytes'], 1, MAX_BYTES) != total:
            raise ValueError('Catalog response byte count differs')
        identities = set()
        for obj in objects:
            if type(obj) is not dict:
                raise ValueError('Minimized program object required')
            expected = _program(obj, False)
            # JSON comparison distinguishes bool/int values and rejects extras.
            if _json(obj) != _json(expected) or expected['id'] in identities:
                raise ValueError('Catalog object differs or repeats identity')
            identities.add(expected['id'])
        unsigned = dict(payload)
        commitment = _sha(unsigned.pop('collection_sha256'))
        if hashlib.sha256(_json(unsigned).encode()).hexdigest() != commitment:
            raise ValueError('Catalog collection commitment differs')
    except (KeyError, TypeError, AttributeError, UnicodeError, RecursionError, ArithmeticError):
        raise ValueError('Invalid catalog collection') from None
