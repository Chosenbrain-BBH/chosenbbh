"""Bounded exhausted Bugcrowd catalog with a revalidated minimized commitment.

Byte-reader/checkpoint callbacks do not prove consent or protected transport.
Durable receipts, credential isolation, retention and activation are separate.
"""
import hashlib
import json
import re
from .bugcrowd_discovery import DiscoveryRequest, decode_page, program, MAX_BYTES as PAGE_BYTES, MAX_OBJECTS

VERSION = 'bugcrowd-catalog-collection-v1'
MAX_PAGES = 100
MAX_BYTES = 8 * 1048576
FALSE_FIELDS = {'atomic_snapshot_verified', 'account_catalog_complete_verified',
    'source_authenticity_verified', 'platform_account_identity_verified',
    'researcher_access_verified', 'complete_policy_verified', 'testing_authorized',
    'submission_authorized', 'reward_values_parsed', 'training_truth'}
FIELDS = {'version', 'platform', 'resource', 'page_size', 'pages', 'objects',
    'response_bytes', 'advertised_object_count', 'pagination_exhausted', 'collection_sha256'} | FALSE_FIELDS
PAGE_FIELDS = {'source_url', 'offset', 'limit', 'response_sha256', 'response_bytes',
    'object_offset', 'object_count', 'advertised_object_count'}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
        separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('Bounded catalog integer required')
    return value


def validate_collection(value):
    try:
        if type(value) is not dict or set(value) != FIELDS:
            raise ValueError('Exact catalog shape required')
        size = _integer(value['page_size'], 1, 100)
        count = _integer(value['advertised_object_count'], 0, MAX_OBJECTS)
        pages, objects = value['pages'], value['objects']
        if (value['version'] != VERSION or value['platform'] != 'bugcrowd' or value['resource'] != 'programs'
                or value['pagination_exhausted'] is not True or any(value[k] is not False for k in FALSE_FIELDS)
                or type(pages) is not list or not 1 <= len(pages) <= MAX_PAGES
                or type(objects) is not list or len(objects) != count):
            raise ValueError('Catalog claim boundary differs')
        offset, total_bytes = 0, 0
        for index, page in enumerate(pages):
            if type(page) is not dict or set(page) != PAGE_FIELDS:
                raise ValueError('Exact page manifest required')
            if (page['source_url'] != DiscoveryRequest(offset, size).url
                    or _integer(page['offset'], 0, MAX_OBJECTS) != offset
                    or _integer(page['object_offset'], 0, MAX_OBJECTS) != offset
                    or _integer(page['limit'], 1, 100) != size
                    or _integer(page['advertised_object_count'], 0, MAX_OBJECTS) != count
                    or type(page['response_sha256']) is not str
                    or not re.fullmatch('[0-9a-f]{64}', page['response_sha256'])):
                raise ValueError('Page provenance differs')
            length = _integer(page['object_count'], 0, size)
            final = index == len(pages)-1
            if (not final and (length != size or offset+length >= count)
                    or final and offset+length != count
                    or length == 0 and (count != 0 or len(pages) != 1)):
                raise ValueError('Catalog page sequence differs')
            offset += length
            total_bytes += _integer(page['response_bytes'], 1, PAGE_BYTES)
        if _integer(value['response_bytes'], 1, MAX_BYTES) != total_bytes:
            raise ValueError('Catalog byte accounting differs')
        identities = set()
        for obj in objects:
            row = program(obj)
            if row['id'] in identities:
                raise ValueError('Repeated catalog identity')
            identities.add(row['id'])
        unsigned = dict(value)
        commitment = unsigned.pop('collection_sha256')
        if type(commitment) is not str or _digest(unsigned) != commitment:
            raise ValueError('Catalog commitment differs')
    except (KeyError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Invalid catalog collection') from None


def collect(request, *, read, checkpoint, max_pages=MAX_PAGES, max_bytes=MAX_BYTES, max_objects=MAX_OBJECTS):
    if type(request) is not DiscoveryRequest or request.offset != 0:
        raise ValueError('Catalog must start with its exact offset-zero request')
    request = DiscoveryRequest(request.offset, request.limit)
    if not callable(read) or not callable(checkpoint):
        raise ValueError('Reader and checkpoint required')
    for limit, maximum in ((max_pages, MAX_PAGES), (max_bytes, MAX_BYTES), (max_objects, MAX_OBJECTS)):
        _integer(limit, 1, maximum)
    size, count, total_bytes = request.limit, None, 0
    pages, objects, identities = [], [], set()
    while request is not None:
        if len(pages) >= max_pages:
            raise ValueError('Catalog page limit exceeded')
        checkpoint()
        current = DiscoveryRequest(request.offset, size)
        body = read(current)
        checkpoint()
        if type(body) is not bytes or total_bytes+len(body) > max_bytes:
            raise ValueError('Catalog byte limit exceeded')
        page = decode_page(current, body)
        if count is None:
            count = page['advertised_object_count']
        if count != page['advertised_object_count'] or count > max_objects:
            raise ValueError('Catalog count changed or exceeds budget')
        for obj in page['objects']:
            if obj['id'] in identities:
                raise ValueError('Repeated program across catalog pages')
            identities.add(obj['id'])
        pages.append({'source_url': current.url, 'offset': current.offset, 'limit': size,
            'response_sha256': page['response_sha256'], 'response_bytes': len(body),
            'object_offset': len(objects), 'object_count': len(page['objects']), 'advertised_object_count': count})
        total_bytes += len(body)
        objects.extend(page['objects'])
        request = page['next_request']
        checkpoint()
    result = dict.fromkeys(FALSE_FIELDS, False)
    result.update(version=VERSION, platform='bugcrowd', resource='programs', page_size=size,
        pages=pages, objects=objects, response_bytes=total_bytes, advertised_object_count=count, pagination_exhausted=True)
    result['collection_sha256'] = _digest(result)
    validate_collection(result)
    checkpoint()
    return result
