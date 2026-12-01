"""Deterministic operator-side response comparison, never execution authority.

Inputs must come from a separately trusted collector. This module does not attest
their origin, dispatch candidates, certify production or satisfy release gates.
Expected hashes stay in the controller; candidate pass/fail claims are ignored.
"""
import hashlib
import re
from .improvements import digest, REQUIRED_GATES

VERSION = 'reviewed-response-contract-v1'
MAX_BODY = 65536


def compare(contract, baseline, candidate):
    """Compare exact bounded byte responses; missing/error cases stay failures."""
    if (not isinstance(contract, dict)
            or set(contract) != {'version', 'review_reference', 'cases'}
            or contract['version'] != VERSION
            or not isinstance(contract['review_reference'], str)
            or not 1 <= len(contract['review_reference']) <= 500
            or not contract['review_reference'].strip()
            or not isinstance(contract['cases'], list)
            or not 1 <= len(contract['cases']) <= 16):
        raise ValueError('Exact bounded reviewed response contract required')
    review_reference = contract['review_reference']
    expectations = {}
    for case in contract['cases']:
        if (not isinstance(case, dict)
                or set(case) != {'id', 'status', 'body_sha256'}
                or not isinstance(case['id'], str)
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', case['id'])
                or case['id'] in expectations
                or type(case['status']) is not int or not 100 <= case['status'] <= 599
                or not isinstance(case['body_sha256'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', case['body_sha256'])):
            raise ValueError('Unique exact response expectations required')
        expectations[case['id']] = dict(case)
    commitment = digest({'version': VERSION, 'review_reference': review_reference,
        'cases': list(expectations.values())})

    def evaluate(responses):
        if not isinstance(responses, list) or len(responses) > len(expectations):
            raise ValueError('Bounded collected responses required')
        collected = {}
        for row in responses:
            if (not isinstance(row, dict) or set(row) != {'id', 'status', 'body', 'error'}
                    or not isinstance(row['id'], str) or row['id'] not in expectations
                    or row['id'] in collected
                    or (row['error'] is not None and not isinstance(row['error'], str))
                    or row['error'] not in {None, 'timeout', 'transport_error', 'response_limit'}):
                raise ValueError('Exact unique collected case required')
            if row['error'] is None:
                if (type(row['status']) is not int or not 100 <= row['status'] <= 599
                        or type(row['body']) is not bytes or len(row['body']) > MAX_BODY):
                    raise ValueError('Bounded raw response bytes required')
            elif row['status'] is not None or row['body'] is not None:
                raise ValueError('Failed collection cannot carry a response')
            collected[row['id']] = dict(row)
        results = []
        for identifier, expected in expectations.items():
            row = collected.get(identifier)
            actual_hash = (hashlib.sha256(row['body']).hexdigest()
                if row and row['error'] is None else None)
            matches = bool(row and row['error'] is None
                and row['status'] == expected['status']
                and actual_hash == expected['body_sha256'])
            results.append({'id': identifier, 'matches': matches,
                'collection_status': 'missing' if row is None else row['error'] or 'received',
                'status': row['status'] if row else None, 'body_sha256': actual_hash})
        return {'cases': results, 'matching_cases': sum(row['matches'] for row in results),
            'expected_cases': len(expectations)}

    left, right = evaluate(baseline), evaluate(candidate)
    return {'version': VERSION, 'contract_sha256': commitment,
        'baseline': left, 'candidate': right,
        'matching_case_delta': right['matching_cases'] - left['matching_cases'],
        'collection_origin_verified': False, 'production_baseline_verified': False,
        'measured_software_quality_improvement': None, 'training_truth': False,
        'release_gates_satisfied': [], 'release_gates_pending': list(REQUIRED_GATES),
        'production_change_authorized': False}
