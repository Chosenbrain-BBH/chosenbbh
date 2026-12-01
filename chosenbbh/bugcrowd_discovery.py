"""Bugcrowd documented program-catalog wire boundary; no network or authority.

The published 1.1.0 JSON:API contract lists programs belonging to the user.
It does not establish researcher entitlement or full public program visibility.
Only identifiers and codes are retained; policy/reward/engagement data is absent.
"""
from dataclasses import dataclass
import hashlib
import json
import uuid
from urllib.parse import urlencode

ORIGIN = 'https://api.bugcrowd.com'
VERSION = 'bugcrowd-program-catalog-wire-v1'
MAX_BYTES = 1048576
MAX_OBJECTS = 10000


@dataclass(frozen=True)
class DiscoveryRequest:
    offset: int = 0
    limit: int = 100

    def __post_init__(self):
        if (type(self.offset) is not int or not 0 <= self.offset <= MAX_OBJECTS
                or type(self.limit) is not int or not 1 <= self.limit <= 100):
            raise ValueError('Bounded exact catalog pagination required')

    @property
    def resource(self):
        return 'programs'

    @property
    def object_limit(self):
        return self.limit

    @property
    def url(self):
        return ORIGIN + '/programs?' + urlencode({'fields[program]': 'code',
            'page[limit]': self.limit, 'page[offset]': self.offset})


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('Duplicate wire field')
        result[key] = value
    return result


def program(value):
    if type(value) is not dict or set(value) != {'id', 'code'}:
        raise ValueError('Exact minimized program identity required')
    identifier, code = value['id'], value['code']
    if type(identifier) is not str or len(identifier) != 36:
        raise ValueError('Canonical program UUID required')
    parsed = uuid.UUID(identifier)
    if not parsed.int or str(parsed) != identifier:
        raise ValueError('Canonical nonzero program UUID required')
    if (type(code) is not str or not code.strip() or len(code.encode('utf-8')) > 200
            or any(ord(char) < 32 or ord(char) == 127 for char in code)):
        raise ValueError('Bounded program code required')
    return dict(value)


def decode_page(request, body):
    if type(request) is not DiscoveryRequest or type(body) is not bytes or not 1 <= len(body) <= MAX_BYTES:
        raise ValueError('Exact request and bounded response bytes required')
    request = DiscoveryRequest(request.offset, request.limit)
    try:
        wire = json.loads(body.decode('utf-8'), object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite wire data')))
        rows, meta = wire['data'], wire['meta']
        if type(rows) is not list or len(rows) > request.limit or type(meta) is not dict:
            raise ValueError('Bounded JSON:API program list required')
        count, total = meta['count'], meta['total_hits']
        if (type(count) is not int or count != len(rows) or type(total) is not int
                or not 0 <= total <= MAX_OBJECTS or request.offset + count > total
                or count == 0 and (total != 0 or request.offset != 0)
                or request.offset + count < total and count != request.limit):
            raise ValueError('Catalog page count/coverage differs')
        objects = []
        for row in rows:
            if type(row) is not dict or row['type'] != 'program' or type(row['attributes']) is not dict:
                raise ValueError('Program resource required')
            objects.append(program({'id': row['id'], 'code': row['attributes']['code']}))
        if len({row['id'] for row in objects}) != len(objects):
            raise ValueError('Repeated program identity')
    except (KeyError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Invalid minimized catalog response') from None
    # Remote links, included objects and relationships never select requests.
    next_request = (DiscoveryRequest(request.offset + count, request.limit)
        if request.offset + count < total else None)
    return {'version': VERSION, 'objects': objects, 'advertised_object_count': total,
        'source_url': request.url, 'response_sha256': hashlib.sha256(body).hexdigest(),
        'next_request': next_request, 'source_authenticity_verified': False,
        'testing_authorized': False, 'submission_authorized': False,
        'complete_policy_verified': False, 'reward_values_parsed': False, 'training_truth': False}
