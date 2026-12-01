"""Bounded program-policy observations, without scope or testing authority.

Transport and durable permission/receipt controls belong to the read callback.
Version consistency does not establish source authenticity or current policy.
"""
import hashlib
import json
from .intigriti_discovery import DiscoveryRequest, decode_page

VERSION = 'intigriti-policy-collection-v1'
MAX_BYTES = 3 * 1048576


def collect(request, *, read, checkpoint, max_bytes=MAX_BYTES):
    """Read detail and its exact referenced versions; return no partial bundle.

    Null rules remain unavailable. Attachments and domain endpoints are never
    fetched. Conflicting embedded/version content fails without a retry.
    """
    if type(request) is not DiscoveryRequest:
        raise ValueError('Exact Intigriti program request required')
    request = DiscoveryRequest(request.resource, request.program_id, request.version_id,
        request.offset, request.limit)
    if request.resource != 'program':
        raise ValueError('Policy collection requires program detail')
    if not callable(read) or not callable(checkpoint):
        raise ValueError('Policy reader and checkpoint required')
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_BYTES:
        raise ValueError('Bounded policy byte limit required')
    pages, total_bytes = [], 0

    def fetch(current):
        nonlocal total_bytes
        checkpoint()
        # Separate callback object prevents mutation from rewriting provenance.
        body = read(DiscoveryRequest(current.resource, current.program_id,
            current.version_id, current.offset, current.limit))
        checkpoint()
        if type(body) is not bytes or total_bytes + len(body) > max_bytes:
            raise ValueError('Policy exceeds response byte limit')
        page = decode_page(current, body)
        total_bytes += len(body)
        pages.append({'resource':current.resource, 'source_url':current.url,
            'program_id':current.program_id, 'version_id':current.version_id,
            'response_sha256':page['response_sha256'], 'response_bytes':len(body)})
        checkpoint()
        return page['objects'][0]

    program = fetch(request)
    for resource, key in (('domains', 'domains'), ('rules', 'rulesOfEngagement')):
        embedded = program[key]
        if embedded is None:
            continue
        version = fetch(DiscoveryRequest(resource, request.program_id, embedded['id']))
        if version != embedded:
            raise ValueError('Program policy version content differs')
    result = {'version':VERSION, 'platform':'intigriti', 'resource':'program_policy',
        'program_id':request.program_id, 'program':program, 'pages':pages,
        'response_bytes':total_bytes,
        'referenced_versions_consistent':True,
        'domains_available':program['domains']['content'] is not None,
        'rules_available':program['rulesOfEngagement'] is not None and
            program['rulesOfEngagement']['content'] is not None,
        'atomic_snapshot_verified':False, 'source_authenticity_verified':False,
        'platform_account_identity_verified':False, 'complete_policy_verified':False,
        'attachment_content_retrieved':False, 'testing_authorized':False,
        'submission_authorized':False, 'reward_values_parsed':False, 'training_truth':False}
    result['collection_sha256'] = hashlib.sha256(json.dumps(result, sort_keys=True,
        ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()).hexdigest()
    from .intigriti_policy_integrity import validate_collection
    validate_collection(result)
    checkpoint()
    return result
