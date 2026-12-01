"""Semantic policy-bundle checks; receipt/source authentication is separate."""
import hashlib
from .intigriti_discovery import DiscoveryRequest, _program
from .intigriti_integrity import _shape, _integer, _sha, _json

FALSE_FIELDS = {'atomic_snapshot_verified', 'source_authenticity_verified',
    'platform_account_identity_verified', 'complete_policy_verified',
    'attachment_content_retrieved', 'testing_authorized', 'submission_authorized',
    'reward_values_parsed', 'training_truth'}
FIELDS = FALSE_FIELDS | {'version', 'platform', 'resource', 'program_id', 'program',
    'pages', 'response_bytes', 'referenced_versions_consistent', 'domains_available',
    'rules_available', 'collection_sha256'}
PAGE_FIELDS = {'resource', 'source_url', 'program_id', 'version_id',
    'response_sha256', 'response_bytes'}


def validate_collection(payload):
    """Validate exact minimized objects, request sequence, claims and commitment.

    A correctly rehashed, structurally valid rewrite is not authenticated here.
    Publishers must independently bind owner consent and actual read receipts.
    """
    from .intigriti_policy_collection import VERSION, MAX_BYTES
    try:
        _shape(payload, FIELDS)
        request = DiscoveryRequest('program', payload['program_id'])
        if (payload['version'] != VERSION or payload['platform'] != 'intigriti'
                or payload['resource'] != 'program_policy'
                or payload['program_id'] != request.program_id
                or payload['referenced_versions_consistent'] is not True
                or any(payload[key] is not False for key in FALSE_FIELDS)):
            raise ValueError('Policy claim boundary differs')
        program = payload['program']
        if type(program) is not dict:
            raise ValueError('Minimized program detail required')
        expected = _program(program, True)
        if _json(program) != _json(expected) or expected['id'] != request.program_id:
            raise ValueError('Policy program detail differs')
        rules = expected['rulesOfEngagement']
        if (payload['domains_available'] is not (expected['domains']['content'] is not None)
                or payload['rules_available'] is not (rules is not None and rules['content'] is not None)):
            raise ValueError('Policy availability differs')
        requests = [request, DiscoveryRequest('domains', request.program_id, expected['domains']['id'])]
        if rules is not None:
            requests.append(DiscoveryRequest('rules', request.program_id, rules['id']))
        pages = payload['pages']
        if type(pages) is not list or len(pages) != len(requests):
            raise ValueError('Policy version receipt sequence differs')
        total = 0
        for page, current in zip(pages, requests):
            _shape(page, PAGE_FIELDS)
            if (page['resource'] != current.resource or page['source_url'] != current.url
                    or page['program_id'] != current.program_id or page['version_id'] != current.version_id):
                raise ValueError('Policy request provenance differs')
            _sha(page['response_sha256'])
            total += _integer(page['response_bytes'], 1, 1048576)
        if _integer(payload['response_bytes'], 1, MAX_BYTES) != total:
            raise ValueError('Policy response byte total differs')
        unsigned = dict(payload)
        commitment = _sha(unsigned.pop('collection_sha256'))
        if hashlib.sha256(_json(unsigned).encode()).hexdigest() != commitment:
            raise ValueError('Policy collection commitment differs')
    except (KeyError, TypeError, AttributeError, UnicodeError, RecursionError, ArithmeticError):
        raise ValueError('Invalid policy collection') from None
