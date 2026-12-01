"""Bounded Intigriti researcher-v1 wire data; no transport or testing authority."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import uuid
from urllib.parse import urlencode

ORIGIN = 'https://api.intigriti.com/external/researcher'
VERSION = 'intigriti-researcher-discovery-v1'


def _guid(value):
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError('Canonical program/version identity required')
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise ValueError('Invalid platform identity') from None
    if str(parsed) != value.lower() or not parsed.int:
        raise ValueError('Invalid platform identity')
    return str(parsed)


@dataclass(frozen=True)
class DiscoveryRequest:
    resource: str = 'programs'
    program_id: str | None = None
    version_id: str | None = None
    offset: int = 0
    limit: int = 100

    def __post_init__(self):
        if type(self.resource) is not str or self.resource not in {'programs', 'program', 'domains', 'rules'}:
            raise ValueError('Unsupported discovery resource')
        if type(self.offset) is not int or not 0 <= self.offset <= 1000000 or type(self.limit) is not int or not 1 <= self.limit <= 100:
            raise ValueError('Bounded integer pagination required')
        if self.resource == 'programs':
            if self.program_id is not None or self.version_id is not None:
                raise ValueError('Catalog identity must be absent')
        else:
            object.__setattr__(self, 'program_id', _guid(self.program_id))
            if self.offset != 0 or self.limit != 100:
                raise ValueError('Unpaged resource')
            if self.resource == 'program':
                if self.version_id is not None:
                    raise ValueError('Program detail has no version path')
            else:
                object.__setattr__(self, 'version_id', _guid(self.version_id))

    @property
    def object_limit(self):
        return self.limit if self.resource == 'programs' else 1

    @property
    def url(self):
        path = ORIGIN + '/v1/programs'
        if self.resource == 'programs':
            return path + '?' + urlencode({'limit': self.limit, 'offset': self.offset})
        path += '/' + self.program_id
        if self.resource in {'domains', 'rules'}:
            path += '/' + ('domains' if self.resource == 'domains' else 'rules-of-engagements') + '/' + self.version_id
        return path


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('Duplicate wire field')
        result[key] = value
    return result


def _text(value, cap=200, nullable=False):
    if value is None and nullable:
        return None
    if not isinstance(value, str) or '\x00' in value or len(value.encode()) > cap:
        raise ValueError('Invalid bounded text')
    return value


def _int(value, cap=2147483647, nullable=False):
    if value is None and nullable:
        return None
    if type(value) is not int or not 0 <= value <= cap:
        raise ValueError('Invalid integer metadata')
    return value


def _bool(value):
    if type(value) is not bool:
        raise ValueError('Invalid Boolean metadata')
    return value


def _enum(value):
    return {'id': _int(value['id']), 'value': _text(value['value'])}


def _list(value, cap):
    if not isinstance(value, list) or len(value) > cap:
        raise ValueError('Bounded list required')
    return value


def _domains(value):
    content = value['content']
    rows = None if content is None else [
        {'id': _guid(r['id']), 'type': _enum(r['type']),
         'endpoint': _text(r['endpoint'], 2000), 'tier': _enum(r['tier']),
         'description': _text(r['description'], 16000),
         'requiredSkills': [{'id': _text(k['id']), 'name': _text(k['name'])}
            for k in _list(r['requiredSkills'], 100)]}
        for r in _list(content, 1000)]
    if rows is not None and len({r['id'] for r in rows}) != len(rows):
        raise ValueError('Duplicate domain identity')
    return {'id': _guid(value['id']), 'createdAt': _int(value['createdAt'], 9223372036854775807), 'content': rows}


def _rules(value):
    content = value['content']
    rules = None
    if content is not None:
        requirements = content['testingRequirements']
        rules = {'description': _text(content['description'], 64000),
            'safeHarbour': _bool(content['safeHarbour']),
            'testingRequirements': {'intigritiMe': _bool(requirements['intigritiMe']),
                'automatedTooling': _int(requirements['automatedTooling'], nullable=True),
                'userAgent': _text(requirements['userAgent'], 2000, nullable=True),
                'requestHeader': _text(requirements['requestHeader'], 2000, nullable=True)}}
    return {'id': _guid(value['id']), 'createdAt': _int(value['createdAt'], 9223372036854775807),
        'content': rules, 'attachments': [{'url': _text(a['url'], 2000), 'code': _int(a['code'])}
            for a in _list(value['attachments'], 100)]}


def _program(value, detail):
    result = {'id': _guid(value['id']), 'handle': _text(value['handle']),
        'name': _text(value['name'], 1000), 'following': _bool(value['following']),
        'industry': _text(value['industry'], 1000, nullable=True),
        'webLinks': {'detail': _text(value['webLinks']['detail'], 2000)},
        **{key: _enum(value[key]) for key in ('confidentialityLevel', 'status', 'type')}}
    if detail:
        result['domains'] = _domains(value['domains'])
        result['rulesOfEngagement'] = None if value['rulesOfEngagement'] is None else _rules(value['rulesOfEngagement'])
    return result


def decode_page(request, body):
    if type(request) is not DiscoveryRequest or type(body) is not bytes or not 0 < len(body) <= 1048576:
        raise ValueError('Bounded discovery response required')
    try:
        value = json.loads(body, object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))
        next_request = None
        advertised_count = None
        if request.resource == 'programs':
            count = _int(value['maxCount'])
            advertised_count = count
            objects = [_program(r, False) for r in _list(value['records'], request.limit)]
            end = request.offset + len(objects)
            if end > count or len({r['id'] for r in objects}) != len(objects):
                raise ValueError('Inconsistent catalog identities/count')
            if end < count:
                if len(objects) != request.limit:
                    raise ValueError('Incomplete nonterminal catalog page')
                next_request = DiscoveryRequest(offset=end, limit=request.limit)
        elif request.resource == 'program':
            objects = [_program(value, True)]
            if objects[0]['id'] != request.program_id:
                raise ValueError('Program identity mismatch')
        else:
            key = 'domains' if request.resource == 'domains' else 'rulesOfEngagement'
            item = (_domains if request.resource == 'domains' else _rules)(value[key])
            if item['id'] != request.version_id:
                raise ValueError('Version identity mismatch')
            objects = [item]
    except (KeyError, TypeError, AttributeError, RecursionError, UnicodeError) as exc:
        raise ValueError('Malformed discovery response') from exc
    return {'version': VERSION, 'resource': request.resource, 'source_url': request.url, 'objects': objects,
        'response_sha256': hashlib.sha256(body).hexdigest(), 'next_request': next_request,
        'advertised_object_count': advertised_count,
        'testing_authorized': False, 'submission_authorized': False,
        'account_identity_verified': False, 'complete_policy_verified': False,
        'attachment_content_retrieved': False, 'reward_values_parsed': False,
        'training_truth': False}
