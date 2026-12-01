"""Bounded catalog traversal; callbacks provide permission/transport controls.

No credentials, persistence, account verification, scope approval or retries.
Exhausted offset pagination is not evidence of an atomic or complete account.
"""
import hashlib
import json
from .intigriti_discovery import DiscoveryRequest, decode_page

VERSION = 'intigriti-catalog-collection-v1'
MAX_PAGES = 100
MAX_BYTES = 8 * 1048576
MAX_OBJECTS = 10000


def collect(request, *, read, checkpoint, max_pages=MAX_PAGES,
            max_bytes=MAX_BYTES, max_objects=MAX_OBJECTS):
    """Return a bounded exhausted catalog, or raise without partial output.

    Read receives a fresh typed request and must return bounded bytes. Callback
    presence never proves consent or authentic transport. Future durable intake
    must independently bind the returned manifest to approved request receipts.
    """
    if type(request) is not DiscoveryRequest:
        raise ValueError('Exact Intigriti catalog request required')
    request = DiscoveryRequest(request.resource, request.program_id, request.version_id,
        request.offset, request.limit)
    if request.resource != 'programs' or request.offset != 0:
        raise ValueError('Catalog collection must start at offset zero')
    if not callable(read) or not callable(checkpoint):
        raise ValueError('Catalog reader and checkpoint required')
    for value, maximum in ((max_pages, MAX_PAGES), (max_bytes, MAX_BYTES),
                           (max_objects, MAX_OBJECTS)):
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError('Bounded catalog collection limits required')
    pages, objects, identities = [], [], set()
    total_bytes, count = 0, None
    size = request.limit
    while request is not None:
        if len(pages) >= max_pages:
            raise ValueError('Catalog exceeds page limit')
        checkpoint()
        body = read(DiscoveryRequest(offset=request.offset, limit=size))
        checkpoint()
        if type(body) is not bytes or total_bytes + len(body) > max_bytes:
            raise ValueError('Catalog exceeds response byte limit')
        page = decode_page(request, body)
        advertised = page['advertised_object_count']
        if count is None:
            count = advertised
            if count > max_objects:
                raise ValueError('Advertised catalog exceeds object limit')
        elif advertised != count:
            raise ValueError('Catalog count changed during traversal')
        if len(objects) + len(page['objects']) > max_objects:
            raise ValueError('Catalog exceeds object limit')
        for obj in page['objects']:
            if obj['id'] in identities:
                raise ValueError('Repeated program identity across catalog pages')
            identities.add(obj['id'])
        pages.append({'source_url':request.url, 'offset':request.offset, 'limit':size,
            'response_sha256':page['response_sha256'], 'response_bytes':len(body),
            'object_offset':len(objects), 'object_count':len(page['objects']),
            'advertised_object_count':advertised})
        total_bytes += len(body)
        objects.extend(page['objects'])
        request = page['next_request']
        checkpoint()
    result = {'version':VERSION, 'platform':'intigriti', 'resource':'programs',
        'page_size':size, 'pages':pages, 'objects':objects, 'response_bytes':total_bytes,
        'advertised_object_count':count, 'pagination_exhausted':True,
        'atomic_snapshot_verified':False, 'account_catalog_complete_verified':False,
        'source_authenticity_verified':False, 'platform_account_identity_verified':False,
        'complete_policy_verified':False, 'testing_authorized':False,
        'submission_authorized':False, 'reward_values_parsed':False, 'training_truth':False}
    result['collection_sha256'] = hashlib.sha256(json.dumps(result, sort_keys=True,
        ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()).hexdigest()
    from .intigriti_integrity import validate_collection
    validate_collection(result)
    checkpoint()
    return result
