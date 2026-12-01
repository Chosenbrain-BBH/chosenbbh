"""Receipt-bound human planning assessments, never scope/testing grants."""
import uuid
from sqlalchemy import select, insert, update
from .accounts import AccessDenied, audit
from .database import (bugcrowd_policy_reviews as reviews, bugcrowd_policy_review_heads as heads,
    bugcrowd_policies as policies, discovery_requests as receipts, discovery_approvals as approvals, users)
from .discovery_access import _key, _digest, _now_ms
from .bugcrowd_policy import identity
from .bugcrowd_policies import BugcrowdPolicies
from .intigriti_policy_review import IntigritiPolicyReview
from .opportunity_review import DECISIONS, _text
from .persistence import conflict_insert
from .migrations import require_current

VERSION='bugcrowd-policy-planning-review-v1'
TARGET_FIELDS=('engagement_id','group_id','target_id')
INPUT_FIELDS=('policy_run_id','decision','selected_targets','rationale','policy_reference',
    'core_platform_policy_reference','policy_and_restrictions_reviewed')
FLAGS=('testing_authorized','submission_authorized','current_platform_policy_verified',
    'instructions_trusted','training_truth','researcher_access_verified','reward_eligibility_verified')


def _targets(value):
    if type(value) is not list or len(value)>20:
        raise ValueError('At most twenty explicit policy target references required')
    checked=[]
    for item in value:
        if type(item) is not dict or set(item)!=set(TARGET_FIELDS):
            raise ValueError('Exact engagement/group/target reference required')
        checked.append({key:identity(item[key]) for key in TARGET_FIELDS})
    keys=[tuple(item[key] for key in TARGET_FIELDS) for item in checked]
    if len(set(keys))!=len(keys):raise ValueError('Distinct policy target references required')
    return sorted(checked,key=lambda item:tuple(item[key] for key in TARGET_FIELDS))


def _inventory(payload):
    indexed={};exclusions={}
    for engagement in payload['engagements']:
        brief=engagement['brief']
        if brief is None:continue
        exclusions[engagement['id']]={ (target['id'],target['attributes']['name'],target['attributes']['category'])
            for group in brief['groups'] if group['attributes']['in_scope'] is False for target in group['targets'] }
        for group in brief['groups']:
            for target in group['targets']:
                indexed[(engagement['id'],group['id'],target['id'])]=(engagement,group,target)
    return indexed,exclusions


def _usable(payload,selected,freshness):
    if (freshness['status']!='recently_collected' or not selected
            or payload['advertised_relationship_coverage_verified'] is not True):return False
    indexed,exclusions=_inventory(payload)
    for item in selected:
        observed=indexed.get(tuple(item[key] for key in TARGET_FIELDS))
        if observed is None:return False
        engagement,group,target=observed;description=engagement['brief']['attributes'].get('description')
        if group['attributes']['in_scope'] is not True or not isinstance(description,str) or not description.strip():return False
        if any(target['id']==excluded[0] or (target['attributes']['name'],target['attributes']['category'])==excluded[1:]
                for excluded in exclusions.get(engagement['id'],set())):return False
    return True


class BugcrowdPolicyReview(IntigritiPolicyReview):
    reviews=reviews
    collections=policies
    policy_type=BugcrowdPolicies
    platform='bugcrowd'
    _program_identity=staticmethod(identity)

    @staticmethod
    def _context(row):
        payload=row['payload']
        return _digest({'approval_id':row['approval_id'],'version':payload['version'],
            'program':payload['program'],'engagements':payload['engagements']})

    @staticmethod
    def _integrity(row):
        if row['redacted_at'] is not None:
            if row['payload']!={} or row['active']:raise AccessDenied('Invalid redacted policy review')
            return dict(row)
        payload=row['payload']
        expected=set(INPUT_FIELDS)|set(FLAGS)|{'version','assessment_source','program_id',
            'context_sha256','source_payload_sha256','expires_at'}
        try:
            valid=(type(payload) is dict and set(payload)==expected
                and _digest(payload)==row['payload_sha256']
                and _digest({key:payload[key] for key in INPUT_FIELDS})==row['input_sha256']
                and payload['version']==VERSION and payload['assessment_source']=='human'
                and payload['policy_run_id']==row['policy_run_id'] and identity(payload['policy_run_id'])==row['policy_run_id']
                and payload['program_id']==row['program_id'] and identity(payload['program_id'])==row['program_id']
                and type(payload['expires_at']) is int and payload['expires_at']==row['expires_at']
                and type(row['created_at_ms']) is int and row['created_at_ms']>0
                and row['expires_at']>row['created_at_ms']//1000
                and payload['decision'] in DECISIONS and type(payload['policy_and_restrictions_reviewed']) is bool
                and _targets(payload['selected_targets'])==payload['selected_targets']
                and all(_text(payload[key])==payload[key] for key in INPUT_FIELDS[3:6])
                and all(payload[key] is False for key in FLAGS)
                and all(type(payload[key]) is str and len(payload[key])==64
                    and all(c in '0123456789abcdef' for c in payload[key]) for key in ('context_sha256','source_payload_sha256'))
                and (payload['decision']!='consider_for_planning' or
                    (payload['selected_targets'] and payload['policy_and_restrictions_reviewed'])))
        except (ValueError,TypeError,KeyError):valid=False
        if not valid:raise AccessDenied('Policy review commitment differs')
        return dict(row)

    def assess(self,actor,run_id,*,decision,selected_targets,rationale,policy_reference,
               core_platform_policy_reference,policy_and_restrictions_reviewed,request_key):
        require_current(self.engine);_key(request_key);identity(run_id)
        if len(request_key)>100:raise ValueError('Bounded policy assessment key required')
        if (type(decision) is not str or decision not in DECISIONS
                or type(policy_and_restrictions_reviewed) is not bool):
            raise ValueError('Exact human policy assessment required')
        selected=_targets(selected_targets)
        inputs={'policy_run_id':run_id,'decision':decision,'selected_targets':selected,
            'rationale':_text(rationale),'policy_reference':_text(policy_reference),
            'core_platform_policy_reference':_text(core_platform_policy_reference),
            'policy_and_restrictions_reviewed':policy_and_restrictions_reviewed}
        with self.engine.begin() as conn:
            self._actor(conn,actor,lock=True)
            row,freshness=self.policies._observation(actor,run_id)
            prior=conn.execute(select(reviews).where(reviews.c.owner_id==actor['id'],reviews.c.request_key==request_key)).mappings().first()
            if prior:
                prior=self._integrity(prior)
                if not prior['active'] or prior['redacted_at'] is not None or prior['expires_at']<=_now_ms(conn)//1000:
                    raise AccessDenied('Review replay cannot restore or renew expired authority')
                if prior['input_sha256']!=_digest(inputs):raise ValueError('Policy assessment replay differs')
                self._source(prior,row)
                return prior
            available,_=_inventory(row['payload'])
            if any(tuple(item[key] for key in TARGET_FIELDS) not in available for item in selected):
                raise ValueError('Selected target differs from observed engagement/group')
            if decision=='consider_for_planning' and (not policy_and_restrictions_reviewed or not _usable(row['payload'],selected,freshness)):
                raise AccessDenied('Recent observed restrictions and explicit nonexcluded target review required')
            identifier=str(uuid.uuid4());now=_now_ms(conn);expiry=min(row['expires_at'],now//1000+30*86400)
            payload=dict(inputs,version=VERSION,assessment_source='human',program_id=row['payload']['program']['id'],
                context_sha256=self._context(row),source_payload_sha256=row['payload_sha256'],expires_at=expiry,
                **{key:False for key in FLAGS})
            conn.execute(insert(reviews).values(id=identifier,owner_id=actor['id'],program_id=payload['program_id'],
                policy_run_id=run_id,request_key=request_key,input_sha256=_digest(inputs),payload=payload,
                payload_sha256=_digest(payload),active=True,created_at_ms=now,expires_at=expiry))
            conn.execute(conflict_insert(conn,heads).values(owner_id=actor['id'],program_id=payload['program_id'],review_id=identifier)
                .on_conflict_do_update(index_elements=[heads.c.owner_id,heads.c.program_id],set_={'review_id':identifier}))
            audit(conn,actor['id'],'bugcrowd_policy_planning_assessed',identifier)
            return dict(conn.execute(select(reviews).where(reviews.c.id==identifier)).mappings().one())

    @classmethod
    def _source(cls,row,original):
        payload=row['payload']
        available,_=_inventory(original['payload'])
        if (any(tuple(item[key] for key in TARGET_FIELDS) not in available for item in payload['selected_targets'])
                or payload['decision']=='consider_for_planning' and not _usable(
                    original['payload'],payload['selected_targets'],{'status':'recently_collected'})):
            raise AccessDenied('Policy assessment target provenance differs')
        if (original['payload_sha256']!=payload['source_payload_sha256']
                or original['run_id']!=row['policy_run_id']
                or original['payload']['program']['id']!=row['program_id']
                or cls._context(original)!=payload['context_sha256']
                or row['created_at_ms']//1000<original['recorded_at']
                or row['expires_at']!=min(original['expires_at'],row['created_at_ms']//1000+30*86400)):
            raise AccessDenied('Policy assessment source commitment differs')

    def history(self,actor,program_id,limit=20):
        rows=super().history(actor,program_id,limit)
        for row in rows:
            if row['payload']:
                original,_=self.policies._observation(actor,row['policy_run_id'])
                self._source(row,original)
        return rows

    def status(self,actor,program_id):
        require_current(self.engine);identity(program_id)
        result={'review_id':None,'status':'not_reviewed','consider_for_planning':False,
            **{key:False for key in FLAGS}}
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            row=conn.execute(select(reviews).join(heads,heads.c.review_id==reviews.c.id).where(
                heads.c.owner_id==actor['id'],heads.c.program_id==program_id,
                reviews.c.owner_id==actor['id'],reviews.c.program_id==program_id)).mappings().first()
            if row is None:return result
            row=self._integrity(row);result.update(review_id=row['id'],status='requires_review')
            if (not row['active'] or row['redacted_at'] is not None or row['expires_at']<=_now_ms(conn)//1000
                    or row['created_at_ms']>_now_ms(conn)):return result
            latest=self.policies._latest_run(conn,actor['id'],program_id)
        try:
            original,_=self.policies._observation(actor,row['policy_run_id'])
            current,freshness=self.policies._observation(actor,latest)
        except (AccessDenied,ValueError):return result
        payload=row['payload']
        self._source(row,original)
        if self._context(current)!=payload['context_sha256'] or freshness['status']!='recently_collected':return result
        if payload['decision']=='consider_for_planning' and not _usable(current['payload'],payload['selected_targets'],freshness):return result
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            now=_now_ms(conn)//1000
            current_policy=policies.alias('planning_current_policy')
            approver=users.alias('planning_approver')
            parent_time=conn.execute(select(receipts.c.reserved_at_ms).where(receipts.c.run_id==latest,
                receipts.c.request['resource'].as_string()=='program')).scalar_one()
            later=select(receipts.c.id).where(receipts.c.owner_id==actor['id'],receipts.c.run_id!=latest,
                receipts.c.reserved_at_ms>=parent_time,receipts.c.request['resource'].as_string()=='program',
                receipts.c.request['identity'].as_string()==program_id).exists()
            valid=conn.execute(select(reviews.c.id).join(heads,heads.c.review_id==reviews.c.id)
                .join(policies,policies.c.run_id==reviews.c.policy_run_id)
                .join(approvals,approvals.c.id==policies.c.approval_id)
                .join(approver,approver.c.id==approvals.c.approved_by)
                .join(current_policy,current_policy.c.approval_id==approvals.c.id).where(
                    reviews.c.id==row['id'],reviews.c.owner_id==actor['id'],heads.c.owner_id==actor['id'],
                    heads.c.program_id==program_id,reviews.c.active.is_(True),reviews.c.redacted_at.is_(None),
                    reviews.c.expires_at>now,reviews.c.payload_sha256==row['payload_sha256'],
                    policies.c.owner_id==actor['id'],policies.c.payload_sha256==original['payload_sha256'],
                    policies.c.redacted_at.is_(None),policies.c.expires_at>now,
                    approvals.c.owner_id==actor['id'],approvals.c.active.is_(True),approvals.c.expires_at>now,
                    approver.c.active.is_(True),approver.c.role=='owner',
                    current_policy.c.run_id==latest,current_policy.c.owner_id==actor['id'],
                    current_policy.c.payload_sha256==current['payload_sha256'],current_policy.c.expires_at>now,
                    current_policy.c.redacted_at.is_(None),~later)).first()
            if not valid:return result
        result.update(status=payload['decision'])
        if payload['decision']=='consider_for_planning':
            result.update(status='reviewed_for_planning',consider_for_planning=True,
                current_policy_run_id=latest,selected_targets=payload['selected_targets'])
        return result


def hold_after_restore(conn):
    conn.execute(update(reviews).values(active=False))
