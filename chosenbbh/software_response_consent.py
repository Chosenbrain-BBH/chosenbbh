"""Distinct durable response consent; dispatch integration remains unavailable."""
import json
import re
import time
import uuid
from sqlalchemy import select
from .database import software_execution_attempts as attempts, software_response_containers as containers
from .persistence import conflict_insert
from .accounts import AccessDenied, audit
from .improvements import digest
from .software_comparison import SoftwareComparison, comparison_binding, COMPARISON_VERSION
from .software_execution import PROFILE as UNIT_PROFILE
from .software_response_plan import VERSION, PROFILE
from .software_contracts import compare
from .software_probe import reviewed_requests

PERMISSION_VERSION = 'software-response-permission-v1'
EXECUTION_PROFILE = 'offline-response-oracle-v1'
HASH_KEYS = {'response_plan_sha256','contract_sha256','requests_sha256','collector_manifest_sha256'}
PLAN_KEYS = {'version','profile','execution_plan','contract','requests','contract_sha256',
    'requests_sha256','collector_manifest','collector_manifest_sha256','method','host','port',
    'max_response_bytes','max_collection_seconds_per_version','fixture_module','startup_allowance_ms',
    'expected_answers_supplied_to_candidate','listener_ownership_verified','collector_isolation_verified',
    'permission_created','dispatch_started','production_change_authorized','review_sha256'}


def response_binding(plan):
    if not isinstance(plan,dict) or set(plan)!=PLAN_KEYS:
        raise ValueError('Exact response review plan required')
    plan=json.loads(json.dumps(plan,allow_nan=False))
    review=plan.pop('review_sha256')
    fixed={'version':VERSION,'profile':PROFILE,'method':'GET','host':'127.0.0.1','port':8081,
        'max_response_bytes':65536,'max_collection_seconds_per_version':30,'startup_allowance_ms':1000}
    if (review!=digest(plan) or any(type(plan[k]) is not type(v) or plan[k]!=v for k,v in fixed.items())
            or any(plan[k] is not False for k in ('expected_answers_supplied_to_candidate',
                'listener_ownership_verified','collector_isolation_verified','permission_created',
                'dispatch_started','production_change_authorized'))):
        raise ValueError('Unmodified unapproved response review required')
    compare(plan['contract'],[],[])
    requests=reviewed_requests(plan['requests'])
    manifest=plan['collector_manifest']
    names={'software_probe.py','software_probe_process.py','software_contracts.py',
        'software_container_probe.py','software_response_sandbox.py','software_sandbox.py','software_deadline.py',
        'software_response_operator.py','software_response_consent.py','software_response_deadline.py'}
    if (not isinstance(manifest,dict) or set(manifest)!=names
            or any(not isinstance(v,str) or not re.fullmatch(r'[0-9a-f]{64}',v) for v in manifest.values())
            or [r['id'] for r in requests]!=[r['id'] for r in plan['contract']['cases']]
            or plan['contract_sha256']!=digest(plan['contract'])
            or plan['requests_sha256']!=digest(requests)
            or plan['collector_manifest_sha256']!=digest(manifest)):
        raise ValueError('Exact reviewed contract requests and collector required')
    binding=comparison_binding(plan['execution_plan'])
    if binding['modules']!=[plan['fixture_module']]:
        raise ValueError('One exact reviewed fixture module required')
    binding.update(version=PERMISSION_VERSION,profile=EXECUTION_PROFILE,
        response_plan_sha256=review,contract_sha256=plan['contract_sha256'],
        requests_sha256=plan['requests_sha256'],collector_manifest_sha256=plan['collector_manifest_sha256'])
    return binding


class ResponseConsent(SoftwareComparison):
    """Reuse owner, expiry, stop, revocation and idempotency controls only."""
    observation_type = 'software_response_observation'
    observation_version = PERMISSION_VERSION
    def _binding(self,conn,actor,proposal_id,binding,*,lock=False):
        if (not isinstance(binding,dict) or binding.get('version')!=PERMISSION_VERSION
                or binding.get('profile')!=EXECUTION_PROFILE
                or not isinstance(binding.get('modules'),list) or len(binding['modules'])!=1
                or any(not isinstance(binding.get(k),str)
                    or not re.fullmatch(r'[0-9a-f]{64}',binding[k]) for k in HASH_KEYS)):
            raise ValueError('Response-specific execution consent required')
        original={k:v for k,v in binding.items() if k not in HASH_KEYS}
        original.update(version=COMPARISON_VERSION,profile=UNIT_PROFILE)
        return super()._binding(conn,actor,proposal_id,original,lock=lock)

    def begin(self,*args,**kwargs):
        # Reserve durable single-use authority only. No runtime/API dispatch here.
        return super().begin(*args,**kwargs)

    @staticmethod
    def resource_id(attempt,phase):
        from .software_execution_lock import canonical_attempt
        canonical_attempt(attempt)
        if phase not in {'baseline','candidate'}:
            raise ValueError('Exact response phase required')
        return str(uuid.uuid5(uuid.UUID(attempt),'response-fixture:'+phase))

    def record_container(self,actor,attempt,binding,phase,receipt):
        expected_resource=self.resource_id(attempt,phase)
        keys={'resource_id','container_id','image','snapshot_sha256'}
        if (not isinstance(receipt,dict) or set(receipt)!=keys
                or receipt['resource_id']!=expected_resource
                or receipt['image']!=binding['image']
                or receipt['snapshot_sha256']!=binding[phase+'_snapshot_sha256']
                or not isinstance(receipt['container_id'],str)
                or not re.fullmatch(r'[0-9a-f]{64}',receipt['container_id'])):
            raise ValueError('Exact created response container receipt required')
        receipt=dict(receipt)
        with self.engine.begin() as conn:
            row=conn.execute(select(attempts).where(attempts.c.id==attempt,
                attempts.c.owner_id==actor['id'],attempts.c.state=='running')).mappings().first()
            if not row:raise AccessDenied('Owned running response attempt required')
            self._grant(conn,actor,row['approval_id'],binding,lock=True)
            row=conn.execute(select(attempts).where(attempts.c.id==attempt,
                attempts.c.owner_id==actor['id']).with_for_update()).mappings().one()
            if row['state']!='running':raise AccessDenied('Response attempt stopped')
            created=conn.execute(conflict_insert(conn,containers).values(attempt_id=attempt,
                phase=phase,owner_id=actor['id'],created_at=int(time.time()),**receipt)
                .on_conflict_do_nothing(index_elements=[containers.c.attempt_id,containers.c.phase])
                .returning(containers.c.container_id)).scalar_one_or_none()
            stored=conn.execute(select(containers).where(containers.c.attempt_id==attempt,
                containers.c.phase==phase,containers.c.owner_id==actor['id'])).mappings().one()
            if any(stored[k]!=v for k,v in receipt.items()):
                raise AccessDenied('Response phase identity changed; replay forbidden')
            if created:audit(conn,actor['id'],'software_response_container_recorded',attempt)
            return dict(stored)

    def recovery_receipts(self,actor,attempt):
        # Caller holds host attempt lock; revoke durable authority before inventory.
        grant=self.cleanup_target(actor,attempt)
        if grant['binding'].get('version')!=PERMISSION_VERSION:
            raise ValueError('Response recovery cannot adopt a legacy attempt')
        self.cleanup_target(actor,attempt,interrupt=True)
        with self.engine.connect() as conn:
            return [dict(row) for row in conn.execute(select(containers).where(
                containers.c.attempt_id==attempt,containers.c.owner_id==actor['id'])
                .order_by(containers.c.phase)).mappings()]

    def _validate_result(self,binding,result):
        from .software_contracts import VERSION as CONTRACT_VERSION
        from .improvements import REQUIRED_GATES
        keys={'version','contract_sha256','baseline','candidate','matching_case_delta',
            'collection_origin_verified','production_baseline_verified',
            'measured_software_quality_improvement','training_truth','release_gates_satisfied',
            'release_gates_pending','production_change_authorized'}
        if (not isinstance(result,dict) or set(result)!=keys
                or result['version']!=CONTRACT_VERSION
                or result['contract_sha256']!=binding['contract_sha256']
                or any(result[k] is not False for k in ('collection_origin_verified',
                    'production_baseline_verified','training_truth','production_change_authorized'))
                or result['measured_software_quality_improvement'] is not None
                or result['release_gates_satisfied']!=[] or result['release_gates_pending']!=REQUIRED_GATES):
            raise ValueError('Response observation cannot establish release authority')
        ids=[]
        for phase in ('baseline','candidate'):
            row=result[phase]
            if (not isinstance(row,dict) or set(row)!={'cases','matching_cases','expected_cases'}
                    or not isinstance(row['cases'],list) or not 1<=len(row['cases'])<=16
                    or type(row['matching_cases']) is not int or type(row['expected_cases']) is not int
                    or row['expected_cases']!=len(row['cases'])):
                raise ValueError('Exact bounded response score required')
            current=[]
            for case in row['cases']:
                if (not isinstance(case,dict) or set(case)!={'id','matches','collection_status','status','body_sha256'}
                        or not isinstance(case['id'],str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',case['id'])
                        or type(case['matches']) is not bool
                        or not isinstance(case['collection_status'],str)
                        or case['collection_status'] not in {'missing','received','timeout','transport_error','response_limit'}):
                    raise ValueError('Exact minimized response case required')
                if case['collection_status']=='received':
                    if (type(case['status']) is not int or not 100<=case['status']<=599
                            or not isinstance(case['body_sha256'],str)
                            or not re.fullmatch(r'[0-9a-f]{64}',case['body_sha256'])):
                        raise ValueError('Bounded received response commitment required')
                elif case['status'] is not None or case['body_sha256'] is not None or case['matches']:
                    raise ValueError('Failed collection cannot match')
                current.append(case['id'])
            if len(set(current))!=len(current) or row['matching_cases']!=sum(c['matches'] for c in row['cases']):
                raise ValueError('Response denominator or count differs')
            ids.append(current)
        if (ids[0]!=ids[1] or type(result['matching_case_delta']) is not int
                or result['matching_case_delta']!=result['candidate']['matching_cases']-result['baseline']['matching_cases']):
            raise ValueError('Paired response score differs')

    def finish(self,actor,identifier,binding,result):
        with self.engine.connect() as conn:
            receipts=conn.execute(select(containers).where(containers.c.attempt_id==identifier,
                containers.c.owner_id==actor['id'])).mappings().all()
            if len(receipts)!=2 or {row['phase'] for row in receipts}!={'baseline','candidate'}:
                raise AccessDenied('Both exact response dispatch receipts required')
            for row in receipts:
                if (row['resource_id']!=self.resource_id(identifier,row['phase'])
                        or row['image']!=binding['image']
                        or row['snapshot_sha256']!=binding[row['phase']+'_snapshot_sha256']):
                    raise AccessDenied('Response dispatch receipt changed')
        return super().finish(actor,identifier,binding,result)
