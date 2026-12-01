"""Publisher-documented YesWeHack wire data; no transport or authority."""
from __future__ import annotations
from dataclasses import dataclass
import math
import hashlib
import json
import re
from .intigriti_discovery import _pairs

ORIGIN = 'https://api.yeswehack.com'
VERSION = 'yeswehack-program-discovery-v1'


def _slug(value):
    if type(value) is not str or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,199}', value):
        raise ValueError('Canonical program slug required')
    return value


@dataclass(frozen=True)
class DiscoveryRequest:
    resource: str = 'programs'
    program_id: str | None = None
    page: int = 1

    def __post_init__(self):
        if self.resource not in ('programs', 'program') or type(self.page) is not int or not 1 <= self.page <= 10000:
            raise ValueError('Bounded discovery request required')
        if self.resource == 'programs':
            if self.program_id is not None:
                raise ValueError('Catalog program must be absent')
        elif self.page != 1:
            raise ValueError('Program detail is unpaged')
        else:
            _slug(self.program_id)

    @property
    def object_limit(self):
        return 100 if self.resource == 'programs' else 1

    @property
    def url(self):
        return ORIGIN+'/programs'+('?page='+str(self.page) if self.resource == 'programs' else '/'+self.program_id)


def _integer(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError('Bounded integer required')
    return value


def _advertised_amount(amount):
    if amount is not None and (type(amount) not in (int, float)
            or not 0 <= amount <= 1000000000
            or type(amount) is float and not math.isfinite(amount)):
        raise ValueError('Bounded advertised reward required')
    return amount


def _program(value):
    if type(value) is not dict:
        raise ValueError('Program object required')
    result = {'slug': _slug(value.get('slug'))}
    for key in ('title', 'type'):
        text = value.get(key)
        if text is not None and (type(text) is not str or '\x00' in text or len(text.encode()) > 2000):
            raise ValueError('Bounded program text required')
        result[key] = text
    for key in ('disabled', 'public', 'bounty'):
        flag = value.get(key)
        if flag is not None and type(flag) is not bool:
            raise ValueError('Program flag must be boolean or unavailable')
        result[key] = flag
    # Advertised numeric observations only: currency, awards and eligibility
    # are not established by these fields. Preserve older minimized records.
    for key in ('bounty_reward_min', 'bounty_reward_max'):
        if key in value:
            result[key] = _advertised_amount(value[key])
    if 'business_unit' in value:
        unit = value['business_unit']
        if unit is not None:
            if type(unit) is not dict:
                raise ValueError('Business unit object required')
            currency = unit.get('currency')
            if currency is not None and (type(currency) is not str or currency not in {'EUR', 'USD'}):
                raise ValueError('Supported advertised currency required')
            unit = {'currency': currency}
        result['business_unit'] = unit
    low, high = result.get('bounty_reward_min'), result.get('bounty_reward_max')
    if low is not None and high is not None and low > high:
        raise ValueError('Advertised reward range differs')
    # Publisher defaults are deliberately not copied: missing data is unknown.
    return result


def _text(value, maximum=200000):
    if value is None:
        return None
    if type(value) is not str or '\x00' in value or len(value.encode()) > maximum:
        raise ValueError('Bounded policy text required')
    return value


def _detail(value):
    result = _program(value)
    for suffix in ('default', 'very_low', 'low', 'medium', 'high', 'critical'):
        key = 'reward_grid_' + suffix
        if key in value:
            grid = value[key]
            if grid is not None:
                if type(grid) is not dict:
                    raise ValueError('Advertised reward grid object required')
                grid = {name: _advertised_amount(grid.get(name)) for name in
                    ('bounty_low', 'bounty_medium', 'bounty_high', 'bounty_critical')}
            result[key] = grid
    # These remain untrusted observations, never executable instructions.
    for key in ('rules', 'rules_html', 'user_agent', 'account_access', 'account_access_html'):
        result[key] = _text(value.get(key))
    for key in ('qualifying_vulnerability', 'non_qualifying_vulnerability', 'out_of_scope'):
        items = value.get(key)
        if items is not None:
            if type(items) is not list or len(items) > 1000:
                raise ValueError('Bounded policy list required')
            items = [_text(item, 10000) for item in items]
            if any(item is None for item in items):
                raise ValueError('Policy list entries must be text')
        result[key] = items
    scopes = value.get('scopes')
    if scopes is not None:
        if type(scopes) is not list or len(scopes) > 1000:
            raise ValueError('Bounded scopes required')
        parsed = []
        for scope in scopes:
            if type(scope) is not dict:
                raise ValueError('Scope object required')
            parsed.append({key: _text(scope.get(key), 10000)
                for key in ('scope', 'scope_type', 'asset_value')})
        scopes = parsed
    result['scopes'] = scopes
    return result


def decode_page(request, body):
    if type(request) is not DiscoveryRequest or type(body) is not bytes or not 0 < len(body) <= 1048576:
        raise ValueError('Bounded discovery response required')
    try:
        value = json.loads(body, object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))
        next_request, count, size = None, None, None
        if request.resource == 'programs':
            pagination = value['pagination']
            page = _integer(pagination['page'], 10000)
            pages = _integer(pagination['nb_pages'], 10000)
            size = _integer(pagination['results_per_page'], 100)
            count = _integer(pagination['nb_results'], 1000000)
            items = value['items']
            if type(items) is not list or len(items) > size or page != request.page or size == 0:
                raise ValueError('Inconsistent catalog page')
            objects = [_program(item) for item in items]
            if len({item['slug'] for item in objects}) != len(objects):
                raise ValueError('Duplicate program identity')
            if count == 0:
                if objects or page != 1 or pages not in (0, 1):
                    raise ValueError('Inconsistent empty catalog')
            elif pages != (count+size-1)//size or not 1 <= page <= pages or len(objects) != min(size, count-(page-1)*size):
                raise ValueError('Inconsistent catalog counts')
            if page < pages:
                next_request = DiscoveryRequest(page=page+1)
        else:
            objects = [_detail(value)]
            if objects[0]['slug'] != request.program_id:
                raise ValueError('Program identity mismatch')
    except (KeyError, TypeError, AttributeError, RecursionError, UnicodeError):
        raise ValueError('Malformed discovery response') from None
    return {'version': VERSION, 'resource': request.resource, 'source_url': request.url,
        'objects': objects, 'response_sha256': hashlib.sha256(body).hexdigest(),
        'next_request': next_request, 'advertised_object_count': count, 'page_size': size,
        'testing_authorized': False, 'submission_authorized': False,
        'account_identity_verified': False, 'complete_policy_verified': False,
        'reward_values_parsed': False, 'training_truth': False}
