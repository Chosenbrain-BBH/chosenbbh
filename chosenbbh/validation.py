"""Controlled cross-account read reproduction; no exploit text heuristics."""
from dataclasses import dataclass, field
import hashlib
import json
from .policy import PolicyDenied
from .network import AuthorizedReader, CONTROLLED_READ_METHOD

METHOD = CONTROLLED_READ_METHOD


@dataclass(frozen=True)
class AccessCheck:
    owner_url: str
    peer_url: str
    owner_account_reference: str
    peer_account_reference: str
    owner_marker: bytes = field(repr=False)
    peer_marker: bytes = field(repr=False)
    expected_isolation_reference: str
    controlled_test_data_approved: bool = False

    def require(self):
        if (self.controlled_test_data_approved is not True
                or self.owner_url == self.peer_url
                or not self.expected_isolation_reference
                or not self.owner_account_reference or not self.peer_account_reference
                or self.owner_account_reference == self.peer_account_reference
                or not isinstance(self.owner_marker, bytes) or not isinstance(self.peer_marker, bytes)
                or not 24 <= len(self.owner_marker) <= 128
                or not 24 <= len(self.peer_marker) <= 128
                or self.owner_marker in self.peer_marker or self.peer_marker in self.owner_marker):
            raise PolicyDenied('Controlled accounts, isolated synthetic records and privacy expectation are required')


def reproduce_access_check(authorization, owner_id, program_id, plan, *,
                           owner_token, peer_token, cancellation_check, before_request=None):
    """Four reads only; no enumeration, mutations or retained response text/tokens.

    Caller approval must establish that both accounts/data are controlled and
    this method/exact paths are permitted. Results still require context review.
    This primitive is not exposed by the API or enabled by the static worker.
    """
    plan.require()
    if not owner_token or not peer_token or owner_token == peer_token:
        raise PolicyDenied('Distinct test-account credentials are required')
    reader = AuthorizedReader(authorization, owner_id, program_id,
        exact_urls=[plan.owner_url, plan.peer_url], method=METHOD,
        cancellation_check=cancellation_check, before_request=before_request)
    owner = reader.get(plan.owner_url, bearer_token=owner_token)
    peer = reader.get(plan.peer_url, bearer_token=peer_token)
    steps = []

    def summarize(label, value, marker):
        steps.append({'step':label, 'status':value.status, 'response_sha256':value.sha256,
            'response_bytes':len(value.body), 'expected_marker_present':marker in value.body})

    summarize('owner_reads_own_controlled_record', owner, plan.owner_marker)
    summarize('peer_reads_own_controlled_record', peer, plan.peer_marker)
    baseline = (owner.status == peer.status == 200 and plan.owner_marker in owner.body
        and plan.peer_marker not in owner.body and plan.peer_marker in peer.body
        and plan.owner_marker not in peer.body)
    if not baseline:
        outcome = 'inconclusive_control_baseline'
    else:
        anonymous = reader.get(plan.owner_url)
        summarize('anonymous_reads_owner_controlled_record', anonymous, plan.owner_marker)
        if anonymous.status not in {401, 403, 404} or plan.owner_marker in anonymous.body:
            outcome = 'inconclusive_anonymous_control'
        else:
            cross = reader.get(plan.owner_url, bearer_token=peer_token)
            summarize('peer_reads_owner_controlled_record', cross, plan.owner_marker)
            if cross.status == 200 and plan.owner_marker in cross.body and plan.peer_marker not in cross.body:
                outcome = 'reproduced_cross_account_read'
            elif cross.status in {401, 403, 404} and plan.owner_marker not in cross.body:
                outcome = 'not_reproduced'
            else:
                outcome = 'inconclusive_cross_account_response'
    evidence = {'method':METHOD, 'owner_id':owner_id, 'program_id':program_id,
        'policy_reference':authorization.policy_reference,
        'expected_isolation_reference':plan.expected_isolation_reference,
        'controlled_accounts':[plan.owner_account_reference, plan.peer_account_reference],
        'exact_urls':[plan.owner_url, plan.peer_url], 'observations':steps,
        'outcome':outcome, 'requests_used':reader.used,
        'report_eligible':False, 'severity':'not_established',
        'review_required':True, 'submission_status':'not_submitted'}
    # Commit to minimized observations, never secret bearer tokens or marker values.
    evidence['evidence_sha256'] = hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()
    return evidence


def validate_evidence(result, policy, reserved):
    """Strict minimized worker-result contract; no arbitrary bodies or secret fields."""
    fields = {'method', 'owner_id', 'program_id', 'policy_reference', 'expected_isolation_reference',
        'controlled_accounts', 'exact_urls', 'observations', 'outcome', 'requests_used',
        'report_eligible', 'severity', 'review_required', 'submission_status', 'evidence_sha256'}
    if not isinstance(result, dict) or set(result) != fields:
        raise ValueError('Invalid minimized validation evidence')
    plan = policy['plan']
    expected = {'method':METHOD, 'owner_id':policy['owner_id'], 'program_id':policy['program_id'],
        'policy_reference':policy['policy_reference'], 'expected_isolation_reference':plan['expected_isolation_reference'],
        'controlled_accounts':[plan['owner_account_reference'], plan['peer_account_reference']],
        'exact_urls':[plan['owner_url'], plan['peer_url']], 'report_eligible':False,
        'severity':'not_established', 'review_required':True, 'submission_status':'not_submitted'}
    if any(result.get(key) != value for key, value in expected.items()):
        raise ValueError('Validation evidence differs from approved context')
    if result['report_eligible'] is not False or result['review_required'] is not True:
        raise ValueError('Validation evidence cannot authorize reporting')
    counts = {'inconclusive_control_baseline':2, 'inconclusive_anonymous_control':3,
        'inconclusive_cross_account_response':4, 'not_reproduced':4, 'reproduced_cross_account_read':4}
    count = counts.get(result['outcome'])
    if (count is None or type(result['requests_used']) is not int or result['requests_used'] != count
            or reserved != count or not isinstance(result['observations'], list)
            or len(result['observations']) != count):
        raise ValueError('Validation evidence request accounting differs')
    labels = ['owner_reads_own_controlled_record', 'peer_reads_own_controlled_record',
        'anonymous_reads_owner_controlled_record', 'peer_reads_owner_controlled_record']
    response_lengths = {}
    owner_marker_observations = {}
    for index, observation in enumerate(result['observations']):
        if (not isinstance(observation, dict) or set(observation) != {'step', 'status', 'response_sha256',
                'response_bytes', 'expected_marker_present'} or observation['step'] != labels[index]
                or type(observation['status']) is not int or not 100 <= observation['status'] <= 599
                or type(observation['response_bytes']) is not int or not 0 <= observation['response_bytes'] <= 65536
                or type(observation['expected_marker_present']) is not bool):
            raise ValueError('Invalid validation observation')
        digest = observation['response_sha256']
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('Invalid response evidence digest')
        size = observation['response_bytes']
        present = observation['expected_marker_present']
        if present and size < 24:
            raise ValueError('Synthetic marker cannot fit in response evidence')
        if (size == 0) != (digest == hashlib.sha256(b'').hexdigest()):
            raise ValueError('Empty response evidence digest differs')
        if digest in response_lengths and response_lengths[digest] != size:
            raise ValueError('Identical response evidence has inconsistent lengths')
        response_lengths[digest] = size
        # Step1 checks the peer marker; every other step checks the owner marker.
        if index != 1:
            if digest in owner_marker_observations and owner_marker_observations[digest] != present:
                raise ValueError('Identical response evidence has inconsistent marker observations')
            owner_marker_observations[digest] = present
    if count >= 3 and result['observations'][0]['response_sha256'] == result['observations'][1]['response_sha256']:
        raise ValueError('Distinct isolated control records require distinct response evidence')
    if count >= 3 and any(o['status'] != 200 or not o['expected_marker_present'] for o in result['observations'][:2]):
        raise ValueError('Validation baseline is not established')
    if count == 4:
        anonymous = result['observations'][2]
        if anonymous['status'] not in {401, 403, 404} or anonymous['expected_marker_present']:
            raise ValueError('Anonymous control is not established')
        cross = result['observations'][3]
        if result['outcome'] == 'reproduced_cross_account_read' and (cross['status'] != 200 or not cross['expected_marker_present']):
            raise ValueError('Cross-account reproduction lacks evidence')
        if result['outcome'] == 'not_reproduced' and (cross['status'] not in {401, 403, 404} or cross['expected_marker_present']):
            raise ValueError('Denied cross-account control lacks evidence')
    minimized = {key:value for key, value in result.items() if key != 'evidence_sha256'}
    if hashlib.sha256(json.dumps(minimized, sort_keys=True).encode()).hexdigest() != result['evidence_sha256']:
        raise ValueError('Validation evidence digest differs')
