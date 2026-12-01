"""Bounded financial pagination through a caller-supplied, separately gated reader.

Exhausting pagination proves only that the supplied responses terminated. It does
not prove an atomic account history, account ownership, authenticity or income.
This module has no network, credentials, persistence or ledger authority.
"""
import hashlib
import json
from .hackerone_discovery import MAX_PAGES
from .hackerone_financial import FinancialRequest, decode_page

VERSION = 'hackerone-financial-collection-v1'
MAX_COLLECTION_BYTES = 8 * 1048576
MAX_OBJECTS = 10000


def collect(request, *, read, checkpoint, max_pages=MAX_PAGES,
            max_bytes=MAX_COLLECTION_BYTES, max_objects=MAX_OBJECTS):
    """Return an exhausted traversal or raise; never publish a partial collection.

    `read` must provide bounded response bytes for the exact FinancialRequest.
    Permission/account/transport checks belong to that reader and `checkpoint`;
    neither callback's presence is evidence that those checks were performed.
    Checkpoints fence each read and the final return. No automatic retries occur.
    """
    if type(request) is not FinancialRequest or request.page != 1:
        raise ValueError('Financial collection must start at page one')
    request = FinancialRequest(request.resource, request.page, request.size)
    if not callable(read) or not callable(checkpoint):
        raise ValueError('Financial reader and checkpoint required')
    for value, limit in ((max_pages, MAX_PAGES), (max_bytes, MAX_COLLECTION_BYTES),
                         (max_objects, MAX_OBJECTS)):
        if type(value) is not int or not 1 <= value <= limit:
            raise ValueError('Bounded financial collection limits required')
    pages, objects, identities = [], [], set()
    byte_count, unidentified = 0, 0
    resource, size = request.resource, request.size
    while request is not None:
        if len(pages) >= max_pages:
            raise ValueError('Financial pagination exceeds collection limit')
        checkpoint()
        # The callback receives a separate object; it cannot alter our provenance
        # by mutating the frozen request through object.__setattr__.
        body = read(FinancialRequest(resource, request.page, size))
        checkpoint()
        if not isinstance(body, bytes) or byte_count + len(body) > max_bytes:
            raise ValueError('Financial responses exceed collection byte limit')
        page = decode_page(body, request)
        if len(objects) + len(page['objects']) > max_objects:
            raise ValueError('Financial objects exceed collection limit')
        for row in page['objects']:
            identity = row['platform_id'] if resource == 'earnings' else row['reference_sha256']
            if identity is None:
                unidentified += 1
            elif identity in identities:
                # Changed values for an existing ID also contradict a unique
                # traversal; do not silently choose a newer/older observation.
                raise ValueError('Repeated financial identity across pages')
            else:
                identities.add(identity)
        pages.append({'page_number':request.page, 'source_url':page['source_url'],
            'response_sha256':page['response_sha256'], 'response_bytes':len(body),
            'object_offset':len(objects), 'object_count':len(page['objects'])})
        byte_count += len(body)
        objects.extend(page['objects'])
        request = page['next_request']
        checkpoint()
    result = {'version':VERSION, 'resource':resource, 'page_size':size,
        'pages':pages, 'objects':objects, 'response_bytes':byte_count,
        'pagination_exhausted':True, 'unidentified_object_count':unidentified,
        'stable_object_identities_complete':unidentified == 0,
        'atomic_snapshot_verified':False, 'account_history_complete_verified':False,
        'source_authenticity_verified':False, 'platform_account_identity_verified':False,
        'financial_ledger_posting_authorized':False, 'bank_receipt_verified':False,
        'earnings_total':None, 'received_payments_total':None,
        'net_realized_profit':None, 'training_truth':False}
    result['collection_sha256'] = hashlib.sha256(json.dumps(result, sort_keys=True,
        separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')).hexdigest()
    checkpoint()
    return result
