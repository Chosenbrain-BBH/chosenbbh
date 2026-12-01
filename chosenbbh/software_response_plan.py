"""Source-bound response-oracle preparation; never creates execution permission."""
import hashlib
import json
from pathlib import Path
from .improvements import digest
from .software_contracts import compare
from .software_probe import reviewed_requests
from .software_test_operator import prepare_comparison

VERSION = 'software-response-comparison-plan-v1'
PROFILE = 'offline-response-oracle-preparation-v1'


def prepare(engine, actor, proposal_id, repository, workspace_root, *, image,
            modules, timeout_seconds, reviewed_tests, contract, requests):
    """Prepare a distinct exact review; legacy unit-test consent cannot use it.

The future runtime must keep collection in a trusted context with no candidate
source mounts, and validate actual isolated listener ownership. This plan does
not start or publish a listener, transfer expectations or claim those controls.
"""
    # Existing original-owner, source and workspace checks precede local reads.
    execution, baseline, candidate = prepare_comparison(engine, actor, proposal_id,
        repository, workspace_root, image=image, modules=modules,
        timeout_seconds=timeout_seconds, reviewed_tests=reviewed_tests)
    if len(modules) != 1:
        raise ValueError('Exactly one reviewed response fixture launcher required')
    compare(contract, [], [])
    frozen_contract = json.loads(json.dumps(contract, allow_nan=False))
    # Validate the frozen copy too; no mutable input can replace reviewed terms.
    compare(frozen_contract, [], [])
    frozen_requests = reviewed_requests(requests)
    if ([row['id'] for row in frozen_requests]
            != [row['id'] for row in frozen_contract['cases']]):
        raise ValueError('Every exact contract case needs one ordered reviewed request')
    root = Path(__file__).parent
    collector_manifest = {name: hashlib.sha256((root/name).read_bytes()).hexdigest()
        for name in ('software_probe.py', 'software_probe_process.py', 'software_contracts.py',
            'software_container_probe.py', 'software_response_sandbox.py',
            'software_sandbox.py', 'software_deadline.py', 'software_response_operator.py',
            'software_response_consent.py', 'software_response_deadline.py')}
    plan = {'version': VERSION, 'profile': PROFILE, 'execution_plan': execution,
        'contract': frozen_contract, 'requests': frozen_requests,
        'contract_sha256': digest(frozen_contract),
        'requests_sha256': digest(frozen_requests),
        'collector_manifest': collector_manifest,
        'collector_manifest_sha256': digest(collector_manifest),
        'method': 'GET', 'host': '127.0.0.1', 'port': 8081,
        'max_response_bytes': 65536, 'max_collection_seconds_per_version': 30,
        'fixture_module': modules[0], 'startup_allowance_ms': 1000,
        'expected_answers_supplied_to_candidate': False,
        'listener_ownership_verified': False, 'collector_isolation_verified': False,
        'permission_created': False, 'dispatch_started': False,
        'production_change_authorized': False}
    plan['review_sha256'] = digest(plan)
    return plan, baseline, candidate
