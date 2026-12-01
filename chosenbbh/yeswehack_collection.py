"""Bounded exhausted YesWeHack catalog with a revalidated minimized commitment.

Byte-reader/checkpoint callbacks do not prove consent or protected transport.
Durable receipts, credential isolation, retention and activation are separate.
"""
import hashlib
import json
import re
from .yeswehack_discovery import DiscoveryRequest, decode_page, _program as program, _detail as detail

PAGE_BYTES = 1048576
MAX_OBJECTS = 10000

VERSION = 'yeswehack-catalog-collection-v1'
MAX_PAGES = 100
MAX_BYTES = 8 * 1048576
FALSE_FIELDS = {'atomic_snapshot_verified', 'account_catalog_complete_verified',
    'source_authenticity_verified', 'platform_account_identity_verified',
    'researcher_access_verified', 'complete_policy_verified', 'testing_authorized',
    'submission_authorized', 'reward_values_parsed', 'training_truth'}
FIELDS = {'version', 'platform', 'resource', 'page_size', 'pages', 'objects',
    'response_bytes', 'advertised_object_count', 'pagination_exhausted', 'collection_sha256'} | FALSE_FIELDS
PAGE_FIELDS = {'source_url', 'page', 'page_size', 'response_sha256', 'response_bytes',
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
        is_detail = value['resource'] == 'program'
        size = _integer(value['page_size'], 1, 100)
        count = _integer(value['advertised_object_count'], 0, MAX_OBJECTS)
        pages, objects = value['pages'], value['objects']
        if (value['version'] != (VERSION if not is_detail else 'yeswehack-program-collection-v1') or value['platform'] != 'yeswehack' or value['resource'] not in ('programs', 'program')
                or value['pagination_exhausted'] is not True or any(value[k] is not False for k in FALSE_FIELDS)
                or type(pages) is not list or not 1 <= len(pages) <= MAX_PAGES
                or type(objects) is not list or len(objects) != count):
            raise ValueError('Catalog claim boundary differs')
        if is_detail and (count != 1 or size != 1 or len(pages) != 1):
            raise ValueError('Exact single program collection required')
        offset, total_bytes = 0, 0
        for index, page in enumerate(pages):
            if type(page) is not dict or set(page) != PAGE_FIELDS:
                raise ValueError('Exact page manifest required')
            if (page['source_url'] != (DiscoveryRequest('program', value['objects'][0]['slug']).url if is_detail else DiscoveryRequest(page=index+1).url)
                    or _integer(page['page'], 1, MAX_PAGES) != index+1
                    or _integer(page['object_offset'], 0, MAX_OBJECTS) != offset
                    or _integer(page['page_size'], 1, 100) != size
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
            row = detail(obj) if is_detail else program(obj)
            if type(obj) is not dict or set(obj) != set(row) or obj != row:
                raise ValueError('Exact minimized catalog object required')
            if row['slug'] in identities:
                raise ValueError('Repeated catalog identity')
            identities.add(row['slug'])
        unsigned = dict(value)
        commitment = unsigned.pop('collection_sha256')
        if type(commitment) is not str or _digest(unsigned) != commitment:
            raise ValueError('Catalog commitment differs')
    except (KeyError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Invalid catalog collection') from None


def collect(request, *, read, checkpoint, max_pages=MAX_PAGES, max_bytes=MAX_BYTES, max_objects=MAX_OBJECTS):
    if type(request) is not DiscoveryRequest or request.resource != 'programs' or request.page != 1:
        raise ValueError('Catalog must start with its exact page-one request')
    request = DiscoveryRequest(request.resource, request.program_id, request.page)
    if not callable(read) or not callable(checkpoint):
        raise ValueError('Reader and checkpoint required')
    for limit, maximum in ((max_pages, MAX_PAGES), (max_bytes, MAX_BYTES), (max_objects, MAX_OBJECTS)):
        _integer(limit, 1, maximum)
    size, count, total_bytes = None, None, 0
    pages, objects, identities = [], [], set()
    while request is not None:
        if len(pages) >= max_pages:
            raise ValueError('Catalog page limit exceeded')
        checkpoint()
        current = DiscoveryRequest(page=request.page)
        body = read(current)
        checkpoint()
        if type(body) is not bytes or total_bytes+len(body) > max_bytes:
            raise ValueError('Catalog byte limit exceeded')
        page = decode_page(current, body)
        if count is None:
            count = page['advertised_object_count']
            size = page['page_size']
        if size != page['page_size']:
            raise ValueError('Catalog page size changed during traversal')
        if count != page['advertised_object_count'] or count > max_objects:
            raise ValueError('Catalog count changed or exceeds budget')
        for obj in page['objects']:
            if obj['slug'] in identities:
                raise ValueError('Repeated program across catalog pages')
            identities.add(obj['slug'])
        pages.append({'source_url': current.url, 'page': current.page, 'page_size': size,
            'response_sha256': page['response_sha256'], 'response_bytes': len(body),
            'object_offset': len(objects), 'object_count': len(page['objects']), 'advertised_object_count': count})
        total_bytes += len(body)
        objects.extend(page['objects'])
        request = page['next_request']
        checkpoint()
    result = dict.fromkeys(FALSE_FIELDS, False)
    result.update(version=VERSION, platform='yeswehack', resource='programs', page_size=size,
        pages=pages, objects=objects, response_bytes=total_bytes, advertised_object_count=count, pagination_exhausted=True)
    result['collection_sha256'] = _digest(result)
    validate_collection(result)
    checkpoint()
    return result


def collect_program(request, *, read, checkpoint):
    if type(request) is not DiscoveryRequest or request.resource != 'program':
        raise ValueError('Exact named program request required')
    request = DiscoveryRequest('program', request.program_id, request.page)
    if not callable(read) or not callable(checkpoint):
        raise ValueError('Reader and checkpoint required')
    checkpoint()
    body = read(request)
    checkpoint()
    observed = decode_page(request, body)
    result = dict.fromkeys(FALSE_FIELDS, False)
    result.update(version='yeswehack-program-collection-v1', platform='yeswehack',
        resource='program', page_size=1, objects=observed['objects'],
        pages=[{'source_url':request.url, 'page':1, 'page_size':1,
            'response_sha256':observed['response_sha256'], 'response_bytes':len(body),
            'object_offset':0, 'object_count':1, 'advertised_object_count':1}],
        response_bytes=len(body), advertised_object_count=1, pagination_exhausted=True)
    result['collection_sha256'] = _digest(result)
    validate_collection(result)
    checkpoint()
    return result
