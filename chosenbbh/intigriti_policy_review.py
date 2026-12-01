"""Private human planning decisions; no testing/submission grants."""
import uuid
from sqlalchemy import select, insert, update, or_
from .accounts import AccessDenied, audit
from .database import (users, system_controls, operation_controls,
    intigriti_policy_reviews as reviews, intigriti_policy_review_heads as heads,
    intigriti_policies as policies, discovery_requests as receipts, discovery_approvals as approvals)
from .discovery_access import _key, _digest, _now_ms
from .intigriti_discovery import DiscoveryRequest, _guid
from .intigriti_policies import IntigritiPolicies
from .migrations import require_current
from .opportunity_review import DECISIONS, _text
from .persistence import conflict_insert


class IntigritiPolicyReview:
    reviews = reviews
    collections = policies
    policy_type = IntigritiPolicies
    platform = 'intigriti'

    @staticmethod
    def _program_identity(value):
        return DiscoveryRequest('program', value).program_id

    def __init__(self, engine):
        self.engine=engine
        self.policies=self.policy_type(engine)

    def _actor(self,conn,actor,lock=False):
        if lock:
            conn.execute(update(system_controls).where(system_controls.c.id=='global').values(
                emergency_stopped=system_controls.c.emergency_stopped))
            conn.execute(update(operation_controls).where(operation_controls.c.owner_id==actor['id']).values(
                paused=operation_controls.c.paused))
            conn.execute(update(users).where(users.c.id==actor['id']).values(active=users.c.active))
        if not conn.execute(select(users.c.id).where(users.c.id==actor['id'],users.c.active.is_(True),
                users.c.role==actor['role'],users.c.role.in_(['owner','researcher']))).first():
            raise AccessDenied('Private policy planning unavailable')

    @staticmethod
    def _integrity(row):
        if row['redacted_at'] is not None:
            if row['payload'] != {} or row['active']:
                raise AccessDenied('Invalid redacted review')
            return dict(row)
        payload = row['payload']
        inputs = ('policy_run_id', 'decision', 'domain_ids', 'rationale', 'policy_reference',
            'core_platform_policy_reference', 'policy_and_restrictions_reviewed')
        flags = ('testing_authorized', 'submission_authorized', 'current_platform_policy_verified',
            'instructions_trusted', 'training_truth')
        expected = set(inputs) | set(flags) | {'version', 'assessment_source', 'program_id',
            'context_sha256', 'source_payload_sha256', 'expires_at'}
        try:
            valid = (type(payload) is dict and set(payload) == expected
                and _digest(payload) == row['payload_sha256']
                and _digest({key:payload[key] for key in inputs}) == row['input_sha256']
                and payload['version'] == 'intigriti-policy-planning-review-v1'
                and payload['assessment_source'] == 'human'
                and payload['policy_run_id'] == row['policy_run_id']
                and payload['program_id'] == row['program_id']
                and type(payload['expires_at']) is int and payload['expires_at'] == row['expires_at']
                and payload['decision'] in DECISIONS
                and type(payload['policy_and_restrictions_reviewed']) is bool
                and all(payload[key] is False for key in flags)
                and type(payload['domain_ids']) is list and len(payload['domain_ids']) <= 20
                and payload['domain_ids'] == sorted(set(payload['domain_ids']))
                and all(_guid(value) == value for value in payload['domain_ids'])
                and all(_text(payload[key]) == payload[key] for key in inputs[3:6])
                and all(type(payload[key]) is str and len(payload[key]) == 64
                    and all(char in '0123456789abcdef' for char in payload[key])
                    for key in ('context_sha256', 'source_payload_sha256'))
                and (payload['decision'] != 'consider_for_planning' or
                    (payload['domain_ids'] and payload['policy_and_restrictions_reviewed'])))
        except (ValueError, TypeError, KeyError):
            valid = False
        if not valid:
            raise AccessDenied('Policy review commitment differs')
        return dict(row)

    @staticmethod
    def _context(policy):
        return _digest({'approval_id':policy['approval_id'],'program':policy['program']})

    def assess(self,actor,run_id,*,decision,domain_ids,rationale,policy_reference,
               core_platform_policy_reference,policy_and_restrictions_reviewed,request_key):
        require_current(self.engine); _key(request_key)
        if (type(decision) is not str or decision not in DECISIONS or type(domain_ids) is not list
                or len(domain_ids)>20 or type(policy_and_restrictions_reviewed) is not bool):
            raise ValueError('Exact bounded policy assessment required')
        selected=[_guid(value) for value in domain_ids]
        if selected!=domain_ids or len(set(selected))!=len(selected):
            raise ValueError('Distinct canonical domain IDs required')
        inputs={'policy_run_id':run_id,'decision':decision,'domain_ids':sorted(selected),
            'rationale':_text(rationale),'policy_reference':_text(policy_reference),
            'core_platform_policy_reference':_text(core_platform_policy_reference),
            'policy_and_restrictions_reviewed':policy_and_restrictions_reviewed}
        with self.engine.begin() as conn:
            self._actor(conn,actor,lock=True)
            policy=self.policies.detail(actor,run_id)
            prior=conn.execute(select(reviews).where(reviews.c.owner_id==actor['id'],
                reviews.c.request_key==request_key)).mappings().first()
            if prior:
                prior=self._integrity(prior)
                if prior['input_sha256']!=_digest(inputs): raise ValueError('Review replay differs')
                return prior
            domains=policy['program']['domains']['content'] or []
            available={row['id'] for row in domains}
            if not set(selected)<=available: raise ValueError('Selected domains differ from reviewed policy')
            rules=policy['program']['rulesOfEngagement']
            if decision=='consider_for_planning' and (not selected or not policy_and_restrictions_reviewed
                    or policy['freshness']['status']!='recently_collected' or not rules or not rules['content']
                    or not rules['content']['description'].strip() or rules['attachments']):
                raise AccessDenied('Recent observed rules and explicit domain/policy review required')
            identifier=str(uuid.uuid4()); now=_now_ms(conn)
            expiry=min(policy['expires_at'],now//1000+30*86400)
            payload=dict(inputs,version='intigriti-policy-planning-review-v1',assessment_source='human',
                program_id=policy['program_id'],context_sha256=self._context(policy),
                source_payload_sha256=policy['payload_sha256'],expires_at=expiry,
                testing_authorized=False,submission_authorized=False,current_platform_policy_verified=False,
                instructions_trusted=False,training_truth=False)
            conn.execute(insert(reviews).values(id=identifier,owner_id=actor['id'],program_id=policy['program_id'],
                policy_run_id=run_id,request_key=request_key,input_sha256=_digest(inputs),payload=payload,
                payload_sha256=_digest(payload),active=True,created_at_ms=now,expires_at=expiry))
            conn.execute(conflict_insert(conn,heads).values(owner_id=actor['id'],program_id=policy['program_id'],review_id=identifier)
                .on_conflict_do_update(index_elements=[heads.c.owner_id,heads.c.program_id],set_={'review_id':identifier}))
            audit(conn,actor['id'],'intigriti_policy_planning_assessed',identifier)
            return dict(conn.execute(select(reviews).where(reviews.c.id==identifier)).mappings().one())

    def status(self,actor,program_id):
        require_current(self.engine); program_id=DiscoveryRequest('program',program_id).program_id
        result={'review_id':None,'status':'not_reviewed','consider_for_planning':False,
            'testing_authorized':False,'submission_authorized':False}
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            row=conn.execute(select(reviews).join(heads,heads.c.review_id==reviews.c.id).where(
                heads.c.owner_id==actor['id'],heads.c.program_id==program_id,
                reviews.c.owner_id==actor['id'],reviews.c.program_id==program_id)).mappings().first()
            if not row:return result
            row=self._integrity(row); result.update(review_id=row['id'],status='requires_review')
            if not row['active'] or row['redacted_at'] is not None or row['expires_at']<=_now_ms(conn)//1000:return result
            latest=conn.execute(select(policies.c.run_id).join(receipts,receipts.c.run_id==policies.c.run_id).where(
                policies.c.owner_id==actor['id'],receipts.c.owner_id==actor['id'],
                receipts.c.request['resource'].as_string()=='program',
                receipts.c.request['program_id'].as_string()==program_id)
                .order_by(receipts.c.reserved_at_ms.desc(),policies.c.run_id).limit(1)).scalar_one_or_none()
        try: policy=self.policies.detail(actor,latest)
        except (AccessDenied,ValueError):return result
        payload=row['payload']
        if (policy['program_id']!=program_id or policy['freshness']['status']!='recently_collected'
                or self._context(policy)!=payload['context_sha256']):return result
        result.update(status=payload['decision'])
        if payload['decision']=='consider_for_planning':
            available = {domain['id'] for domain in policy['program']['domains']['content'] or []}
            rules = policy['program']['rulesOfEngagement']
            if (not set(payload['domain_ids']) <= available or not rules or not rules['content']
                    or not rules['content']['description'].strip() or rules['attachments']):
                result['status'] = 'requires_review'
                return result
            result.update(status='reviewed_for_planning',consider_for_planning=True,
                current_policy_run_id=latest,selected_domain_ids=payload['domain_ids'])
        return result

    def history(self,actor,program_id,limit=20):
        reviews=self.reviews
        require_current(self.engine); program_id=self._program_identity(program_id)
        if type(limit) is not int or not 1<=limit<=100:raise ValueError('Bounded review history required')
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            rows=list(conn.execute(select(reviews).where(reviews.c.owner_id==actor['id'],reviews.c.program_id==program_id)
                .order_by(reviews.c.created_at_ms.desc(),reviews.c.id).limit(limit)).mappings())
        output=[]
        for row in rows:
            row=self._integrity(row)
            try:self.policies.detail(actor,row['policy_run_id'])
            except (AccessDenied,ValueError):row=dict(row,payload={})
            output.append(row)
        return output

    def expire(self,limit=100):
        reviews,policies=self.reviews,self.collections
        require_current(self.engine)
        if type(limit) is not int or not 1<=limit<=1000:raise ValueError('Bounded review maintenance required')
        with self.engine.begin() as conn:
            now=_now_ms(conn)//1000; owner=users.alias('policy_review_owner'); approver=users.alias('policy_review_approver')
            ids=list(conn.execute(select(reviews.c.id,reviews.c.owner_id).join(policies,policies.c.run_id==reviews.c.policy_run_id)
                .join(approvals,approvals.c.id==policies.c.approval_id).join(owner,owner.c.id==reviews.c.owner_id)
                .join(approver,approver.c.id==approvals.c.approved_by).where(reviews.c.redacted_at.is_(None),or_(
                    reviews.c.active.is_(False),reviews.c.expires_at<=now,policies.c.expires_at<=now,
                    policies.c.redacted_at.is_not(None),approvals.c.active.is_(False),approvals.c.expires_at<=now,
                    owner.c.active.is_(False),owner.c.role.notin_(['owner','researcher']),
                    approver.c.active.is_(False),approver.c.role!='owner')).order_by(reviews.c.expires_at,reviews.c.id).limit(limit)).all())
            changed=0
            for identifier,owner_id in ids:
                count=conn.execute(update(reviews).where(reviews.c.id==identifier,reviews.c.redacted_at.is_(None))
                    .values(active=False,payload={},redacted_at=now)).rowcount
                if count:changed+=count; audit(conn,owner_id,self.platform+'_policy_review_redacted',identifier)
            return changed


def hold_after_restore(conn):
    conn.execute(update(reviews).values(active=False))
