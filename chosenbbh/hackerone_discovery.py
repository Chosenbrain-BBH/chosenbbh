"""Hacker API discovery codec. No network, credentials, or scan authorization.

Wire fields follow https://api.hackerone.com/hacker-reference/ and
https://api.hackerone.com/hacker-resources/. Remote policy/instruction text
is untrusted evidence, never executable agent instructions.
"""
from dataclasses import dataclass
import hashlib
import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit

ORIGIN = 'https://api.hackerone.com'
MAX_BYTES = 1048576
MAX_PAGES = 100


class DiscoveryResponseInvalid(ValueError):
    """Fixed local failure categories; never remote text or response bodies."""
    CODES = frozenset({'document', 'document_encoding', 'document_json',
        'document_duplicate', 'document_shape', 'document_errors', 'document_count',
        'object', 'identity', 'pagination', 'text', 'eligibility'})

    SHAPE_REASONS = frozenset({'root_not_object', 'data_missing', 'data_null',
        'program_data_not_object', 'collection_data_not_array'})

    def __init__(self, code, *, shape_reason=None):
        if type(code) is not str or code not in self.CODES:
            raise ValueError('Unknown discovery response failure category')
        if shape_reason is not None and (code != 'document_shape'
                or type(shape_reason) is not str or shape_reason not in self.SHAPE_REASONS):
            raise ValueError('Unknown discovery response shape reason')
        self.code = code
        self.shape_reason = shape_reason
        super().__init__('Discovery response rejected: ' + code)


def _handle(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_-]{0,99}', value):
        raise ValueError('Invalid program handle')
    return value


@dataclass(frozen=True)
class DiscoveryRequest:
    resource: str = 'programs'
    handle: str = None
    page: int = 1
    size: int = 25

    def __post_init__(self):
        if (not isinstance(self.resource, str) or self.resource not in {'programs', 'structured_scopes', 'program', 'scope_exclusions'}
                or type(self.page) is not int or not 1 <= self.page <= MAX_PAGES
                or type(self.size) is not int or not 1 <= self.size <= 100):
            raise ValueError('Invalid bounded discovery request')
        if self.resource == 'programs' and self.handle is not None:
            raise ValueError('Program listing has no handle')
        if self.resource != 'programs':
            _handle(self.handle)
        if self.resource in {'program', 'scope_exclusions'} and (self.page != 1 or self.size != 25):
            raise ValueError('Unpaginated resource requires its fixed request shape')

    @property
    def path(self):
        path = '/v1/hackers/programs'
        if self.handle is not None:
            path += '/' + self.handle
            if self.resource != 'program':
                path += '/' + self.resource
        return path

    @property
    def url(self):
        if self.resource in {'program', 'scope_exclusions'}:
            return ORIGIN + self.path
        return ORIGIN + self.path + '?' + urlencode({'page[number]': self.page, 'page[size]': self.size})

    @property
    def object_limit(self):
        return 1000 if self.resource == 'scope_exclusions' else 1 if self.resource == 'program' else self.size


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise DiscoveryResponseInvalid('document_duplicate')
        value[key] = item
    return value


def _text(attributes, name, limit, *, required=False):
    value = attributes.get(name)
    if value is None and not required:
        return None
    if (not isinstance(value, str) or len(value.encode('utf-8')) > limit
            or '\x00' in value or required and not value):
        raise DiscoveryResponseInvalid('text')
    return value


def _boolean(attributes, name):
    value = attributes.get(name)
    if value is not None and type(value) is not bool:
        raise DiscoveryResponseInvalid('eligibility')
    return value


def _identifier(value):
    # Official examples use both numeric and string IDs. Normalize without
    # accepting bool, fractional numbers, path fragments, or huge integers.
    if type(value) is int:
        value = str(value)
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,30}', value):
        raise ValueError('Invalid platform identity')
    return value


def _object(value, resource):
    expected = 'program' if resource in {'programs', 'program'} else 'scope-exclusion' if resource == 'scope_exclusions' else 'structured-scope'
    if not isinstance(value, dict) or value.get('type') != expected or not isinstance(value.get('attributes'), dict):
        raise ValueError('Invalid discovery object')
    attributes = value['attributes']
    result = {'platform_id': _identifier(value.get('id'))}
    if resource in {'programs', 'program'}:
        result.update(handle=_handle(attributes.get('handle')),
            name=_text(attributes, 'name', 1000, required=True),
            policy=_text(attributes, 'policy', 262144),
            currency=_text(attributes, 'currency', 20),
            submission_state=_text(attributes, 'submission_state', 100),
            state=_text(attributes, 'state', 100))
        for name in ('offers_bounties', 'open_scope', 'gold_standard_safe_harbor', 'triage_active'):
            result[name] = _boolean(attributes, name)
    elif resource == 'scope_exclusions':
        result.update(category=_text(attributes, 'category', 2000, required=True),
            details=_text(attributes, 'details', 65536),
            created_at=_text(attributes, 'created_at', 100), updated_at=_text(attributes, 'updated_at', 100))
    else:
        for name, limit in (('asset_identifier', 2000), ('asset_type', 100)):
            result[name] = _text(attributes, name, limit, required=True)
        for name in ('instruction', 'max_severity', 'created_at', 'updated_at',
                     'confidentiality_requirement', 'integrity_requirement', 'availability_requirement'):
            result[name] = _text(attributes, name, 65536 if name == 'instruction' else 100)
        for name in ('eligible_for_bounty', 'eligible_for_submission'):
            result[name] = _boolean(attributes, name)
    result.update(testing_authorized=False, submission_authorized=False,
                  policy_review_required=True, instructions_trusted=False)
    return result


def _next(request, links):
    if not isinstance(links, dict):
        raise ValueError('Invalid pagination metadata')
    value = links.get('next')
    if value is None:
        return None
    if request.resource in {'program', 'scope_exclusions'}:
        raise ValueError('Undocumented pagination on unpaginated resource')
    if not isinstance(value, str) or len(value) > 2000:
        raise ValueError('Invalid pagination link')
    parsed = urlsplit(value)
    if (parsed.scheme != 'https' or parsed.netloc != 'api.hackerone.com'
            or parsed.path != request.path or parsed.fragment):
        raise ValueError('Pagination leaves approved resource')
    pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True)
    query = dict(pairs)
    if len(query) != len(pairs) or set(query) != {'page[number]', 'page[size]'}:
        raise ValueError('Unsupported pagination parameters')
    if not all(re.fullmatch(r'[1-9][0-9]{0,2}', value) for value in query.values()):
        raise ValueError('Invalid pagination numbers')
    page, size = int(query['page[number]']), int(query['page[size]'])
    if page != request.page + 1 or size != request.size:
        raise ValueError('Pagination skips/repeats or changes bounds')
    # Rebuild a fixed URL rather than passing the server-provided URL to HTTP.
    return DiscoveryRequest(request.resource, request.handle, page, size)


def decode_page(body, request):
    """Return minimized observations and a validated next request, atomically.

    Financial user totals and unrelated relationships are deliberately excluded:
    advertised bounty eligibility cannot establish awards or realized payments.
    Missing eligibility stays unknown. Embedded scopes do not establish a
    complete scope inventory; fetch the separate paginated endpoint.
    """
    if not isinstance(request, DiscoveryRequest) or not isinstance(body, bytes) or not 1 <= len(body) <= MAX_BYTES:
        raise ValueError('Invalid discovery response allowance')
    stage = 'document_encoding'
    try:
        decoded = body.decode('utf-8')
        stage = 'document_json'
        payload = json.loads(decoded, object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))
        stage = 'document_shape'
        if not isinstance(payload, dict):
            raise DiscoveryResponseInvalid(stage, shape_reason='root_not_object')
        # Error-only documents need not carry data. Reject them before checking
        # the success shape, without retaining or exposing remote error text.
        stage = 'document_errors'
        if 'errors' in payload:
            raise ValueError('Invalid discovery collection')
        stage = 'document_shape'
        if 'data' not in payload:
            # Current authenticated single-program responses also return the
            # JSON:API resource directly. Never apply this to collections or
            # unknown/error wrappers; normal object/identity checks still run.
            if (request.resource == 'program' and payload.get('type') == 'program'
                    and isinstance(payload.get('attributes'),dict)
                    and {'id','type','attributes'} <= set(payload)
                    and set(payload) <= {'id','type','attributes','relationships','links','meta'}):
                payload = {'data':payload, 'links':payload.get('links',{})}
            else:
                raise DiscoveryResponseInvalid(stage, shape_reason='data_missing')
        if payload['data'] is None:
            raise DiscoveryResponseInvalid(stage, shape_reason='data_null')
        if request.resource == 'program' and not isinstance(payload.get('data'), dict):
            raise DiscoveryResponseInvalid(stage, shape_reason='program_data_not_object')
        data = [payload['data']] if request.resource == 'program' and isinstance(payload.get('data'), dict) else payload.get('data')
        if not isinstance(data, list) or request.resource == 'program' and len(data) != 1:
            raise DiscoveryResponseInvalid(stage, shape_reason='collection_data_not_array')
        stage = 'document_count'
        if len(data) > request.object_limit:
            raise ValueError('Invalid discovery collection')
        stage = 'object'
        objects = [_object(value, request.resource) for value in data]
        stage = 'identity'
        if request.resource == 'program' and objects[0]['handle'] != request.handle:
            raise ValueError('Program detail differs from requested handle')
        identities = [value['platform_id'] for value in objects]
        handles = [value['handle'].lower() for value in objects] if request.resource in {'programs', 'program'} else identities
        if len(set(identities)) != len(identities) or len(set(handles)) != len(handles):
            raise ValueError('Duplicate discovery identity')
        stage = 'pagination'
        next_request = _next(request, payload.get('links', {}))
        if next_request is not None and not objects:
            raise ValueError('Empty nonterminal discovery page')
        return {'platform': 'hackerone', 'resource': request.resource,
            'program_handle': request.handle, 'source_url': request.url,
            'response_sha256': hashlib.sha256(body).hexdigest(),
            'objects': objects, 'next_request': next_request,
            'scope_inventory_complete': False, 'testing_authorized': False,
            'submission_authorized': False, 'source_authenticity_verified': False}
    except DiscoveryResponseInvalid:
        raise
    except (ValueError, UnicodeError, RecursionError, TypeError, OverflowError):
        raise DiscoveryResponseInvalid(stage) from None
