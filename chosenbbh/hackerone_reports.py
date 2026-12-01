"""Minimized known-report read codec; no submission or financial interpretation."""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import re
from .hackerone_discovery import ORIGIN, MAX_BYTES, _pairs, _handle

VERSION = 'hackerone-known-report-state-v1'
STATES = {'new', 'pending-program-review', 'triaged', 'needs-more-info', 'resolved',
    'not-applicable', 'informative', 'duplicate', 'spam', 'retesting'}


def state_context(state):
    """Describe a retained provider state without promoting local evidence."""
    descriptions = {
        'new': 'Awaiting platform validation.',
        'pending-program-review': 'Initial triage passed; program review and severity remain pending.',
        'triaged': 'Platform reports validation and remediation review; later decisions can change.',
        'needs-more-info': 'More reproduction or impact information is requested.',
        'retesting': 'Platform reports remediation awaiting verification.',
        'resolved': 'Platform reports the issue resolved.',
        'not-applicable': 'Platform reports insufficient valid reproducible security impact.',
        'informative': 'Information retained without requiring action; the reason needs context.',
        'duplicate': 'Platform reports a previously known issue or shared underlying fix.',
        'spam': 'Platform reports an invalid submission.',
    }
    if type(state) is not str or state not in descriptions:
        raise ValueError('Supported provider report state required')
    return {'version': 'hackerone-state-context-v1', 'reported_state': state,
        'phase': 'closed' if state in {'resolved', 'not-applicable', 'informative', 'duplicate', 'spam'} else 'open',
        'description': descriptions[state],
        'basis': 'retained_platform_state_not_independent_finding_validation',
        'definition_reference': 'https://docs.hackerone.com/en/articles/8475030-report-states',
        'reason_details_available': False, 'local_finding_promoted': False,
        'training_truth': False, 'automatic_strategy_change_authorized': False,
        'award_established': False, 'payment_established': False}


def report_id(value):
    if not isinstance(value, str) or not re.fullmatch(r'[1-9][0-9]{0,29}', value):
        raise ValueError('Canonical positive report identity required')
    return value


@dataclass(frozen=True)
class ReportRequest:
    report_id: str

    def __post_init__(self):
        report_id(self.report_id)

    @property
    def resource(self):
        return 'known_report'

    @property
    def url(self):
        return ORIGIN + '/v1/hackers/reports/' + self.report_id

    @property
    def object_limit(self):
        return 1


def timestamp(value, required=False):
    if value is None and not required:
        return None
    if (not isinstance(value, str) or len(value) > 50 or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})', value)):
        raise ValueError('Timezone-aware platform timestamp required')
    datetime.fromisoformat(value.replace('Z', '+00:00'))
    return value


def validate_object(row, request):
    fields = {'platform_id', 'state', 'created_at', 'submitted_at', 'triaged_at', 'closed_at',
        'reporter_username', 'reporter_platform_id', 'program_platform_id', 'program_handle'}
    if (not isinstance(row, dict) or set(row) != fields or row['platform_id'] != request.report_id
            or not isinstance(row['state'], str) or row['state'] not in STATES):
        raise ValueError('Known report identity and state required')
    for key in ('platform_id', 'reporter_platform_id', 'program_platform_id'):
        report_id(row[key])
    for key in ('reporter_username', 'program_handle'):
        _handle(row[key])
    for key in ('created_at', 'submitted_at', 'triaged_at', 'closed_at'):
        timestamp(row[key], required=key == 'created_at')
    return row


def decode_report(body, request):
    if type(request) is not ReportRequest:
        raise ValueError('Exact report request required')
    request = ReportRequest(request.report_id)
    if not isinstance(body, bytes) or not 1 <= len(body) <= MAX_BYTES:
        raise ValueError('Bounded report response required')
    try:
        wire = json.loads(body.decode('utf-8'), object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite response')))
        data = wire['data']
        if data['type'] != 'report':
            raise ValueError('Report object required')
        attributes = data['attributes']
        reporter = data['relationships']['reporter']['data']
        program = data['relationships']['program']['data']
        if reporter['type'] != 'user' or program['type'] != 'program':
            raise ValueError('Report relationship type differs')
        def identity(value):
            return report_id(str(value) if type(value) is int else value)
        row = {'platform_id': identity(data['id']), 'state': attributes['state'],
            'reporter_username': reporter['attributes']['username'],
            'reporter_platform_id': identity(reporter['id']),
            'program_platform_id': identity(program['id']), 'program_handle': program['attributes']['handle']}
        row.update({key: attributes.get(key) for key in ('created_at', 'submitted_at', 'triaged_at', 'closed_at')})
        validate_object(row, request)
    except (KeyError, TypeError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError('Invalid minimized report response') from None
    return {'version': VERSION, 'objects': [row], 'source_url': request.url,
        'response_sha256': hashlib.sha256(body).hexdigest(), 'source_authenticity_verified': False,
        'testing_authorized': False, 'submission_authorized': False,
        'platform_account_identity_verified': False, 'financial_data': None,
        'local_submission_linked': False, 'training_truth': False}
