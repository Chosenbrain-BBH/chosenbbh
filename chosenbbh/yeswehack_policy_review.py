"""Human planning decisions bound to named policy observations, never grants."""
import uuid
from sqlalchemy import select, insert, update
from .accounts import AccessDenied, audit
from .database import yeswehack_policy_reviews as reviews, yeswehack_policy_review_heads as heads, yeswehack_catalogs as policies, discovery_requests as receipts
from .discovery_access import _digest, _key, _now_ms
from .yeswehack_catalogs import YesWeHackCatalogs
from .yeswehack_discovery import DiscoveryRequest
from .intigriti_policy_review import IntigritiPolicyReview
from .opportunity_review import DECISIONS, _text
from .persistence import conflict_insert
from .migrations import require_current

VERSION='yeswehack-policy-planning-review-v1'
INPUTS=('policy_run_id','decision','scope_observation_ids','rationale','policy_reference',
    'core_platform_policy_reference','policy_and_restrictions_reviewed')
FLAGS=('testing_authorized','submission_authorized','current_platform_policy_verified','instructions_trusted','training_truth')

def _latest(conn,owner,program_id):
    return conn.execute(select(receipts.c.run_id).where(receipts.c.owner_id==owner,
        receipts.c.request['resource'].as_string()=='program',
        receipts.c.request['program_id'].as_string()==program_id)
        .order_by(receipts.c.reserved_at_ms.desc(),receipts.c.id.desc()).limit(1)).scalar_one_or_none()

def _selected(value):
    if type(value) is not list or len(value)>20 or any(type(v) is not str or len(v)!=64 or any(c not in '0123456789abcdef' for c in v) for v in value) or len(set(value))!=len(value):
        raise ValueError('Distinct bounded scope observation commitments required')
    return sorted(value)

class YesWeHackPolicyReview(IntigritiPolicyReview):
    reviews=reviews
    collections=policies
    policy_type=YesWeHackCatalogs
    platform='yeswehack'

    @staticmethod
    def _program_identity(value):
        return DiscoveryRequest('program',value).program_id

    @staticmethod
    def _integrity(row):
        if row['redacted_at'] is not None:
            if row['payload']!={} or row['active']:raise AccessDenied('Invalid redacted review')
            return dict(row)
        p=row['payload']
        try:
            valid=(set(p)==set(INPUTS)|set(FLAGS)|{'version','assessment_source','program_id','context_sha256','source_payload_sha256','expires_at'}
                and p['version']==VERSION and p['assessment_source']=='human'
                and _digest(p)==row['payload_sha256'] and _digest({k:p[k] for k in INPUTS})==row['input_sha256']
                and p['policy_run_id']==row['policy_run_id'] and p['program_id']==row['program_id']
                and DiscoveryRequest('program',p['program_id']).program_id==p['program_id']
                and type(p['expires_at']) is int and p['expires_at']==row['expires_at']
                and p['decision'] in DECISIONS and type(p['policy_and_restrictions_reviewed']) is bool
                and _selected(p['scope_observation_ids'])==p['scope_observation_ids']
                and all(_text(p[k])==p[k] for k in INPUTS[3:6]) and all(p[k] is False for k in FLAGS)
                and all(type(p[k]) is str and len(p[k])==64 and all(c in '0123456789abcdef' for c in p[k]) for k in ('context_sha256','source_payload_sha256'))
                and (p['decision']!='consider_for_planning' or (p['scope_observation_ids'] and p['policy_and_restrictions_reviewed'])))
        except (TypeError,ValueError,KeyError):valid=False
        if not valid:raise AccessDenied('Policy review commitment differs')
        return dict(row)

    def assess(self,actor,run_id,*,decision,scope_observation_ids,rationale,policy_reference,
            core_platform_policy_reference,policy_and_restrictions_reviewed,request_key):
        require_current(self.engine);_key(request_key)
        if len(request_key)>100 or type(decision) is not str or decision not in DECISIONS or type(policy_and_restrictions_reviewed) is not bool:
            raise ValueError('Exact bounded human policy decision required')
        selected=_selected(scope_observation_ids)
        inputs=dict(policy_run_id=run_id,decision=decision,scope_observation_ids=selected,
            rationale=_text(rationale),policy_reference=_text(policy_reference),
            core_platform_policy_reference=_text(core_platform_policy_reference),
            policy_and_restrictions_reviewed=policy_and_restrictions_reviewed)
        with self.engine.begin() as conn:
            self._actor(conn,actor,lock=True)
            context=self.policies.review_context(actor,run_id)
            current=self.policies.review_context(actor,_latest(conn,actor['id'],context['program_id']))
            if current['context_sha256']!=context['context_sha256']:
                raise AccessDenied('Latest policy observation requires review')
            prior=conn.execute(select(reviews).where(reviews.c.owner_id==actor['id'],reviews.c.request_key==request_key)).mappings().first()
            if prior:
                prior=self._integrity(prior)
                if not prior['active'] or prior['redacted_at'] is not None or prior['expires_at']<=_now_ms(conn)//1000:
                    raise AccessDenied('Review replay cannot renew expired authority')
                if prior['input_sha256']!=_digest(inputs):raise ValueError('Review replay differs')
                if any(prior['payload'][key]!=context[key] for key in ('context_sha256','source_payload_sha256')):
                    raise AccessDenied('Review source commitment differs')
                return prior
            available={s['observation_id'] for s in context['scope_observations']}
            if not set(selected)<=available:raise ValueError('Selected scope differs from retained observation')
            if decision=='consider_for_planning' and (not selected or not policy_and_restrictions_reviewed or not (context['program']['rules'] or '').strip()
                    or not 0<=_now_ms(conn)//1000-context['recorded_at']<=86400):
                raise AccessDenied('Observed rules and explicit human scope review required')
            now=_now_ms(conn);identifier=str(uuid.uuid4());expiry=min(context['expires_at'],now//1000+30*86400)
            payload=dict(inputs,version=VERSION,assessment_source='human',program_id=context['program_id'],
                context_sha256=context['context_sha256'],source_payload_sha256=context['source_payload_sha256'],
                expires_at=expiry,**{k:False for k in FLAGS})
            conn.execute(insert(reviews).values(id=identifier,owner_id=actor['id'],program_id=context['program_id'],policy_run_id=run_id,
                request_key=request_key,input_sha256=_digest(inputs),payload=payload,payload_sha256=_digest(payload),
                active=True,created_at_ms=now,expires_at=expiry))
            conn.execute(conflict_insert(conn,heads).values(owner_id=actor['id'],program_id=context['program_id'],review_id=identifier)
                .on_conflict_do_update(index_elements=[heads.c.owner_id,heads.c.program_id],set_={'review_id':identifier}))
            audit(conn,actor['id'],'yeswehack_policy_planning_assessed',identifier)
            return dict(conn.execute(select(reviews).where(reviews.c.id==identifier)).mappings().one())

    def status(self,actor,program_id):
        require_current(self.engine);program_id=self._program_identity(program_id)
        result={'status':'unreviewed','consider_for_planning':False,**{k:False for k in FLAGS}}
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            row=conn.execute(select(reviews).join(heads,heads.c.review_id==reviews.c.id).where(
                reviews.c.owner_id==actor['id'],heads.c.owner_id==actor['id'],heads.c.program_id==program_id)).mappings().first()
            if not row:return result
            row=self._integrity(row);result.update(status='requires_review',review_id=row['id'])
            if not row['active'] or row['redacted_at'] is not None or row['expires_at']<=_now_ms(conn)//1000:return result
            # A reserved/failed newer read must not fall back to older content.
            latest=_latest(conn,actor['id'],program_id)
        try:
            original=self.policies.review_context(actor,row['policy_run_id'])
            if (any(row['payload'][key]!=original[key] for key in ('context_sha256','source_payload_sha256','program_id'))
                    or row['expires_at']>original['expires_at']):
                raise AccessDenied('Review source commitment differs')
            context=self.policies.review_context(actor,latest)
        except (ValueError,AccessDenied):return result
        with self.engine.connect() as conn:now=_now_ms(conn)//1000
        if context['context_sha256']!=row['payload']['context_sha256'] or not 0<=now-context['recorded_at']<=86400:return result
        if not set(row['payload']['scope_observation_ids'])<={s['observation_id'] for s in context['scope_observations']}:
            return result
        result['status']=row['payload']['decision']
        if result['status']=='consider_for_planning':result.update(status='reviewed_for_planning',consider_for_planning=True,current_policy_run_id=latest,selected_scope_observation_ids=row['payload']['scope_observation_ids'])
        return result

def hold_after_restore(conn):
    conn.execute(update(reviews).values(active=False))
