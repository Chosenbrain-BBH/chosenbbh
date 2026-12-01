"""Official Hacker API create-report codec; no network or delivery authority.

See https://api.hackerone.com/hacker-resources/#create-report. Platform metadata
must come from the separately reviewed program scope, not a guessed severity,
weakness or asset. A decoded response alone never establishes a local submission.
"""
from dataclasses import dataclass
import hashlib
import json
import unicodedata
from .hackerone_discovery import ORIGIN, MAX_BYTES, _handle, _pairs
from .hackerone_reports import report_id, timestamp, STATES

VERSION = 'hackerone-create-report-acknowledgement-v1'
MAX_REQUEST_BYTES = 131072


def _text(value, limit):
    if (type(value) is not str or not 1 <= len(value) <= limit or not value.strip()
            or any(unicodedata.category(c).startswith('C') and c not in '\n\t' for c in value)):
        raise ValueError('Bounded literal report text required')
    return value


@dataclass(frozen=True)
class CreateReportRequest:
    team_handle: str
    platform_program_id: str
    title: str
    vulnerability_information: str
    impact: str
    structured_scope_id: int
    severity_rating: str
    weakness_id: int = None

    def __post_init__(self):
        if _handle(self.team_handle) != self.team_handle.lower():
            raise ValueError('Canonical program handle required')
        report_id(self.platform_program_id)
        _text(self.title, 500)
        if '\n' in self.title or '\t' in self.title:
            raise ValueError('Single-line report title required')
        _text(self.vulnerability_information, 60000)
        _text(self.impact, 30000)
        for value in (self.structured_scope_id, self.weakness_id):
            if value is not None and (type(value) is not int or not 1 <= value < 2**63):
                raise ValueError('Positive platform metadata identity required')
        if self.structured_scope_id is None:
            raise ValueError('Explicit reviewed structured scope required')
        if type(self.severity_rating) is not str or self.severity_rating not in {'none', 'low', 'medium', 'high', 'critical'}:
            raise ValueError('Explicit platform severity rating required')
        if len(self.body) > MAX_REQUEST_BYTES:
            raise ValueError('Report request exceeds byte limit')

    @property
    def url(self):
        return ORIGIN + '/v1/hackers/reports'

    @property
    def method(self):
        return 'POST'

    @property
    def body(self):
        attributes = {name:getattr(self, name) for name in (
            'team_handle', 'title', 'vulnerability_information', 'impact',
            'structured_scope_id', 'severity_rating')}
        if self.weakness_id is not None:
            attributes['weakness_id'] = self.weakness_id
        return json.dumps({'data':{'type':'report', 'attributes':attributes}},
            sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')

    @property
    def sha256(self):
        return hashlib.sha256(self.method.encode('ascii')+b'\n'+self.url.encode('ascii')+b'\n'+self.body).hexdigest()


def canonical_request(request):
    if type(request) is not CreateReportRequest:
        raise ValueError('Exact create-report request required')
    return CreateReportRequest(**{name:getattr(request, name) for name in request.__dataclass_fields__})


def decode_acknowledgement(body, request, *, expected_reporter):
    request = canonical_request(request)
    _handle(expected_reporter)
    if type(body) is not bytes or not 1 <= len(body) <= MAX_BYTES:
        raise ValueError('Bounded create-report acknowledgement required')
    try:
        wire = json.loads(body.decode('utf-8'), object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite acknowledgement')))
        if not isinstance(wire, dict) or 'errors' in wire:
            raise ValueError('Successful report document required')
        data = wire['data']
        attrs = data['attributes']
        reporter = data['relationships']['reporter']['data']
        program = data['relationships']['program']['data']
        if (data['type'] != 'report' or reporter['type'] != 'user' or program['type'] != 'program'
                or attrs['title'] != request.title or attrs['state'] not in STATES
                or program['attributes']['handle'] != request.team_handle
                or str(program['id']) != request.platform_program_id
                or reporter['attributes']['username'] != expected_reporter):
            raise ValueError('Report acknowledgement does not match approved delivery')
        def identity(value):
            return report_id(str(value) if type(value) is int else value)
        created_at = timestamp(attrs['created_at'], required=True)
        result = {'version':VERSION, 'platform_report_id':identity(data['id']),
            'state':attrs['state'], 'created_at':created_at,
            'platform_program_id':identity(program['id']), 'program_handle':request.team_handle,
            'reporter_platform_id':identity(reporter['id']), 'reporter_username':expected_reporter,
            'request_sha256':request.sha256, 'response_sha256':hashlib.sha256(body).hexdigest(),
            'source_url':request.url, 'source_authenticity_verified':False,
            'local_submission_persistence_confirmed':False, 'financial_data':None}
    except (KeyError, TypeError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError('Invalid create-report acknowledgement') from None
    return result
