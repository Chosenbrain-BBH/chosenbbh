"""Explicit finite standing source-model policies, never inferred permissions.

The existing source and passive queues supply new current observations. This
lane derives one-call approvals only from an owner's separately reviewed policy,
using the same existing lifetime budget. It performs no collection or live call
at admission. Policy and occurrence rows retain IDs/hashes/approval metadata;
source and model payload expiry remains with the existing privacy maintenance.
"""
from datetime import datetime,timezone
import hashlib
import re
import uuid
from sqlalchemy import select,insert,update,func
from .accounts import AccessDenied,audit
from .database import (source_model_schedule_policies as policies,
    source_model_schedule_occurrences as occurrences,source_update_approvals,
    source_update_state,source_analysis_approvals,source_analysis_jobs,
    source_model_approvals,source_model_jobs,opportunity_reviews,
    opportunity_review_heads,opportunity_programs,users,operation_controls,system_controls)
from .discovery_access import _now_ms
from .go_reasoning import build_request,profile_sha256,SUPPORTED_RULES
from .migrations import require_current
from .model_billing import rated_cost,rate
from .model_configuration import _uuid
from .openai_provider import CountedResponsesProvider,ORIGIN
from .persistence import conflict_insert
from .reasoning import ModelRequest
from .source_evidence_retention import digest
from .source_provenance import completed_source
from .source_updates import _serialize,_binding as source_binding
from .spending import amount,text

PREFIX='scheduled-source-model:'
MAX_JOBS=20
CONFIG_FIELDS={'version','program_id','project','branch','asset_id','method','rules','provider','model',
    'destination_origin','profile_sha256','key_sha256','input_microunits_per_million',
    'output_microunits_per_million','fixed_microunits','pricing_reference_sha256',
    'max_jobs','max_cost_microunits','max_input_bytes','source_binding_sha256','analysis_binding_sha256',
    'platform','platform_id','review_id','scope_id','inventory_context_sha256','sharing_clause_start',
    'sharing_clause_end','sharing_clause_sha256','maximum_rules_age_seconds',
    'model_egress_approved','source_advice_retention_approved','input_token_count_approved',
    'published_source_and_sharing_rules_reviewed','minimal_audit_retention_approved'}


def binding(row):
    return digest({key:row[key] for key in ('source_approval_id','analysis_approval_id','budget_id',
        'owner_id','approved_by','request_key','configuration','expires_at')})


def _sha(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None

def _structure(row):
    config=row['configuration']
    if (type(config) is not dict or set(config)!=CONFIG_FIELDS or config.get('version')!=1
            or binding(row)!=row['binding_sha256'] or config['method']!='passive_go_model_hypothesis'
            or config['provider']!='openai' or config['destination_origin']!=ORIGIN
            or config['profile_sha256']!=profile_sha256() or config['platform']!='hackerone'
            or type(config['rules']) is not list or not config['rules']
            or config['rules']!=sorted(set(config['rules'])) or not set(config['rules'])<=set(SUPPORTED_RULES)
            or any(type(config[k]) is not int or not low<=config[k]<=high for k,low,high in (
                ('max_jobs',1,MAX_JOBS),('max_cost_microunits',1,100000),('max_input_bytes',1024,16000),
                ('maximum_rules_age_seconds',1,86400),('sharing_clause_start',0,262144),('sharing_clause_end',1,262144)))
            or config['sharing_clause_end']<=config['sharing_clause_start']
            or any(config[k] is not True for k in ('model_egress_approved','source_advice_retention_approved',
                'input_token_count_approved','published_source_and_sharing_rules_reviewed','minimal_audit_retention_approved'))
            or any(not _sha(config[k]) for k in ('asset_id','profile_sha256','key_sha256',
                'pricing_reference_sha256','source_binding_sha256','analysis_binding_sha256',
                'inventory_context_sha256','sharing_clause_sha256'))):
        raise AccessDenied('Immutable finite standing source model policy differs')
    for key in ('id','source_approval_id','analysis_approval_id','budget_id','owner_id','approved_by'):_uuid(row[key])
    if type(row['expires_at']) is not int or not 0<=row['expires_at']<=2**53:raise AccessDenied('Finite policy clock required')
    for key in ('input_microunits_per_million','output_microunits_per_million'):rate(config[key])
    amount(config['fixed_microunits'],zero=True)
    return config


def published_context(conn,owner,config,*,now):
    """Existing complete HackerOne receipt chain + current human scope review.

    This does not infer sharing permission or interpret remote instructions.
    The explicit policy records that separate owner decision and binds its exact
    clause span to the current complete published program context. No fallback
    to a repository license, catalog entry, local file or guessed program URL.
    """
    from .opportunity_review import OpportunityReview
    from .opportunities import _integrity,_freshness
    review=conn.execute(select(opportunity_reviews).join(opportunity_review_heads,
        opportunity_review_heads.c.review_id==opportunity_reviews.c.id).where(
            opportunity_review_heads.c.owner_id==owner,opportunity_review_heads.c.platform_id==config['platform_id'],
            opportunity_reviews.c.id==config['review_id'],opportunity_reviews.c.owner_id==owner,
            opportunity_reviews.c.platform_id==config['platform_id'])).mappings().first()
    if not review:raise AccessDenied('Current separately reviewed published source policy required')
    review=_integrity(dict(review));value=review['payload']
    if (not review['active'] or value['expires_at']<=now or value['decision']!='consider_for_planning'
            or value['policy_and_restrictions_reviewed'] is not True or config['scope_id'] not in value['scope_ids']):
        raise AccessDenied('Current owner source/sharing review required')
    service=OpportunityReview(conn.engine);actor={'id':owner,'role':'owner'}
    program=service.inventory._program(conn,owner,config['platform_id'])
    if not program['snapshot_id']:raise AccessDenied('Current published program snapshot required')
    snapshot=service._snapshot(conn,actor,config['platform_id'],program['snapshot_id'])
    context=service._context(conn,actor,config['platform_id'],snapshot)
    head=service.inventory._head(conn,owner)
    if (not context['current'] or not context['recent']
            or context['sha256']!=config['inventory_context_sha256']
            or value['inventory_context_sha256']!=context['sha256']
            or _freshness(conn,owner,head,now,config['maximum_rules_age_seconds'])['status']!='recently_collected'
            or _freshness(conn,owner,snapshot,now,config['maximum_rules_age_seconds'])['status']!='recently_collected'):
        raise AccessDenied('Published source/sharing rules are stale, changed or unavailable')
    selected=[s for s in context['scopes'] if s['platform_id']==config['scope_id']]
    if (len(selected)!=1 or selected[0]['asset_type']!='SOURCE_CODE'
            or selected[0]['asset_identifier']!='https://gitlab.com/'+config['project']
            or selected[0]['eligible_for_submission'] is not True
            or value['selected_scope_sha256'].get(config['scope_id'])!=digest(selected[0])):
        raise AccessDenied('Exact reviewed published source-code asset required')
    policy=snapshot['payload']['program']['policy']
    if (type(policy) is not str or len(policy)>262144 or config['sharing_clause_end']>len(policy)
            or hashlib.sha256(policy[config['sharing_clause_start']:config['sharing_clause_end']].encode()).hexdigest()!=config['sharing_clause_sha256']):
        raise AccessDenied('Exact published sharing clause commitment required')
    return context,snapshot,review


def _policy(conn,identifier,*,running=True):
    from .source_model import SourceModelAnalysis
    row=conn.execute(select(policies).where(policies.c.id==identifier)).mappings().first()
    now=_now_ms(conn)//1000
    if not row or not row['active'] or row['expires_at']<=now:raise AccessDenied('Current standing source model policy required')
    config=_structure(row)
    service=SourceModelAnalysis(conn.engine)
    service._account(conn,row['owner_id'],('owner','researcher'));service._account(conn,row['approved_by'],('owner',))
    source=conn.execute(select(source_update_approvals).where(source_update_approvals.c.id==row['source_approval_id'])).mappings().first()
    state=conn.execute(select(source_update_state).where(source_update_state.c.approval_id==row['source_approval_id'])).mappings().first()
    analysis=conn.execute(select(source_analysis_approvals).where(source_analysis_approvals.c.id==row['analysis_approval_id'])).mappings().first()
    if (not source or not state or not analysis or not source['active'] or not analysis['active'] or not state['enabled']
            or source_binding(source)!=source['binding_sha256'] or source_binding(analysis)!=analysis['binding_sha256']
            or source['binding_sha256']!=config['source_binding_sha256'] or analysis['binding_sha256']!=config['analysis_binding_sha256']
            or analysis['source_approval_id']!=source['id'] or any((r['owner_id'],r['approved_by'])!=(row['owner_id'],row['approved_by']) for r in (source,analysis))
            or row['expires_at']>min(source['expires_at'],analysis['expires_at'])
            or any(source['configuration'][k]!=config[k] for k in ('program_id','project','branch'))):
        raise AccessDenied('Current finite source watch and passive authority required')
    if running and (conn.execute(select(system_controls.c.emergency_stopped).where(system_controls.c.id=='global')).scalar_one_or_none() is not False
            or conn.execute(select(operation_controls.c.paused).where(operation_controls.c.owner_id==row['owner_id'])).scalar_one_or_none() is not False):
        raise AccessDenied('Standing source model work stopped')
    budget=service._budget(conn,row['budget_id'],row['owner_id'],config['program_id'],config['provider'],config['model'],now)
    if budget['approved_by']!=row['approved_by'] or row['expires_at']>budget['expires_at'] or config['max_cost_microunits']>budget['limit_microunits']:
        raise AccessDenied('Existing shared lifetime funding differs')
    published_context(conn,row['owner_id'],config,now=now)
    count,total=conn.execute(select(func.count(),func.coalesce(func.sum(occurrences.c.maximum_microunits),0))
        .where(occurrences.c.policy_id==identifier)).one()
    if count>config['max_jobs'] or total>config['max_cost_microunits']:raise AccessDenied('Finite standing policy commitments exceeded')
    return row,config,now,count,total


def observation_commitment(finding):
    context=finding.get('source_context',{})
    if not _sha(finding.get('root_cause_sha256')) or not _sha(context.get('redacted_syntax_sha256')):
        raise AccessDenied('Exact structural observation/context commitment required')
    return digest([finding['component'],finding['rule_id'],finding['root_cause_sha256'],context['redacted_syntax_sha256']])


def occurrence_hash(owner,config,observation):
    # Stable across snapshots/partitions and provider/policy renewals. Changed
    # exact source/context evidence is new; unchanged observations never replay.
    return digest([owner,config['program_id'],config['asset_id'],config['profile_sha256'],observation])


def require_scheduled_approval(conn,approval,*,now,running=True):
    row=conn.execute(select(occurrences).where(occurrences.c.approval_id==approval['id'])).mappings().first()
    if not row:raise AccessDenied('Durable standing-policy occurrence required')
    policy,config,_,_,_=_policy(conn,row['policy_id'],running=running)
    source=completed_source(conn,policy['owner_id'],row['source_analysis_id'])
    if (not source or row['owner_id']!=policy['owner_id'] or approval['owner_id']!=policy['owner_id']
            or approval['approved_by']!=policy['approved_by'] or approval['budget_id']!=policy['budget_id']
            or approval['source_analysis_id']!=row['source_analysis_id'] or approval['snapshot_id']!=row['snapshot_id']
            or approval['request_key']!=PREFIX+row['id'] or approval['expires_at']>policy['expires_at']
            or source['payload']['asset_id']!=config['asset_id'] or source['program_id']!=config['program_id']
            or digest(source['payload'])!=row['source_sha256']):raise AccessDenied('Standing occurrence source/authority differs')
    analysis=conn.execute(select(source_analysis_jobs).where(source_analysis_jobs.c.id==row['source_analysis_id'])).mappings().first()
    index=row['observation_index']
    if (not analysis or analysis['approval_id']!=policy['analysis_approval_id']
            or type(index) is not int or not 0<=index<len(source['payload']['findings'])):
        raise AccessDenied('Exact policy passive-analysis/observation selection required')
    finding=source['payload']['findings'][index]
    request,evidence,_=build_request(source['payload'],finding)
    expected={k:config[k] for k in ('provider','model','destination_origin','profile_sha256',
        'max_input_bytes','input_microunits_per_million','output_microunits_per_million','fixed_microunits')}
    expected.update(version=2,max_calls=1,pricing_reference='standing-policy:'+config['pricing_reference_sha256'],
        policy_reference_sha256=hashlib.sha256(('standing-policy:'+policy['binding_sha256']).encode()).hexdigest(),
        model_egress_approved=True,source_advice_retention_approved=True,input_token_count_approved=True)
    if (approval['configuration']!=expected or finding['rule_id'] not in config['rules']
            or row['request_sha256']!=request.request_sha256 or row['evidence_sha256']!=evidence
            or row['observation_sha256']!=observation_commitment(finding)
            or row['occurrence_sha256']!=occurrence_hash(policy['owner_id'],config,row['observation_sha256'])
            or row['maximum_microunits']!=max(1,rated_cost(config,request.max_input_tokens,request.max_output_tokens))):
        raise AccessDenied('Standing occurrence minimized request or fixed price differs')
    queued=conn.execute(select(source_model_jobs.c.id).where(source_model_jobs.c.approval_id==approval['id'])).scalars().all()
    if queued!=([row['job_id']] if row['job_id'] is not None else []):raise AccessDenied('Standing occurrence job commitment differs')
    return policy,config,row


def require_scheduled_provider(conn,approval,provider,*,now):
    policy,config,row=require_scheduled_approval(conn,approval,now=now)
    if (not isinstance(provider,CountedResponsesProvider) or provider.provider_id!='openai'
            or provider.model_id!=config['model'] or provider.destination_origin!=ORIGIN
            or getattr(provider,'_expected_key_sha256',None)!=config['key_sha256']):
        raise AccessDenied('Standing policy counted provider/key fingerprint differs')
    return policy,config,row


class SourceModelScheduler:
    def __init__(self,engine,*,dispatch_engine=None):
        self.engine=engine;self.dispatch_engine=dispatch_engine or engine;require_current(engine)
        if self.dispatch_engine is not engine:require_current(self.dispatch_engine)

    def approve(self,approver,*,source_approval_id,analysis_approval_id,budget_id,platform_id,review_id,scope_id,
            inventory_context_sha256,sharing_clause,provider,model,key_sha256,pricing_reference,
            input_microunits_per_million,output_microunits_per_million,fixed_microunits,
            max_jobs,max_cost_microunits,expires_at,request_key,rules,maximum_rules_age_seconds=86400,
            max_input_bytes=16000,model_egress_approved,source_advice_retention_approved,
            input_token_count_approved,published_source_and_sharing_rules_reviewed,minimal_audit_retention_approved):
        from .source_model import SourceModelAnalysis
        if (not isinstance(expires_at,datetime) or expires_at.utcoffset() is None or provider!='openai'
                or type(model) is not str or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,199}',model)
                or not _sha(key_sha256) or not _sha(inventory_context_sha256)
                or type(sharing_clause) is not str or not 1<=len(sharing_clause)<=4000
                or any(v is not True for v in (model_egress_approved,source_advice_retention_approved,input_token_count_approved,
                    published_source_and_sharing_rules_reviewed,minimal_audit_retention_approved))):
            raise ValueError('Separate explicit finite standing source/model/sharing policy required')
        _uuid(approver);_uuid(source_approval_id);_uuid(analysis_approval_id);_uuid(budget_id);_uuid(review_id)
        with self.engine.begin() as conn:
            _serialize(conn);now=_now_ms(conn)//1000
            source=conn.execute(select(source_update_approvals).where(source_update_approvals.c.id==source_approval_id)).mappings().first()
            analysis=conn.execute(select(source_analysis_approvals).where(source_analysis_approvals.c.id==analysis_approval_id)).mappings().first()
            review=conn.execute(select(opportunity_reviews).where(opportunity_reviews.c.id==review_id)).mappings().first()
            if (not source or not analysis or not review or source['approved_by']!=approver or analysis['approved_by']!=approver
                    or review['owner_id']!=source['owner_id']):raise AccessDenied('Original owner source/program review required')
            from .opportunity_review import OpportunityReview
            helper=OpportunityReview(self.engine);program=helper.inventory._program(conn,source['owner_id'],platform_id)
            snapshot=helper._snapshot(conn,{'id':source['owner_id'],'role':'owner'},platform_id,program['snapshot_id'])
            published=snapshot['payload']['program']['policy']
            if type(published) is not str or published.count(sharing_clause)!=1:raise AccessDenied('Unique exact published sharing clause required')
            start=published.index(sharing_clause)
            config=dict(version=1,**{k:source['configuration'][k] for k in ('program_id','project','branch')},
                asset_id=digest(['gitlab-public-source',source['configuration']['project'],source['configuration']['branch']]),
                method='passive_go_model_hypothesis',rules=rules,provider=provider,model=model,destination_origin=ORIGIN,
                profile_sha256=profile_sha256(),key_sha256=key_sha256,input_microunits_per_million=input_microunits_per_million,
                output_microunits_per_million=output_microunits_per_million,fixed_microunits=fixed_microunits,
                pricing_reference_sha256=hashlib.sha256(text(pricing_reference,2000).encode()).hexdigest(),
                max_jobs=max_jobs,max_cost_microunits=max_cost_microunits,max_input_bytes=max_input_bytes,
                source_binding_sha256=source['binding_sha256'],analysis_binding_sha256=analysis['binding_sha256'],
                platform='hackerone',platform_id=text(platform_id,100),review_id=review_id,scope_id=text(scope_id,100),
                inventory_context_sha256=inventory_context_sha256,sharing_clause_start=start,sharing_clause_end=start+len(sharing_clause),
                sharing_clause_sha256=hashlib.sha256(sharing_clause.encode()).hexdigest(),maximum_rules_age_seconds=maximum_rules_age_seconds,
                model_egress_approved=True,source_advice_retention_approved=True,input_token_count_approved=True,
                published_source_and_sharing_rules_reviewed=True,minimal_audit_retention_approved=True)
            row=dict(id=str(uuid.uuid4()),source_approval_id=source_approval_id,analysis_approval_id=analysis_approval_id,
                budget_id=budget_id,owner_id=source['owner_id'],approved_by=approver,request_key=text(request_key,200),
                configuration=config,expires_at=int(expires_at.timestamp()),active=True,created_at=now)
            row['binding_sha256']=binding(row);_structure(row)
            worst=max(1,rated_cost(config,ModelRequest.max_input_tokens,ModelRequest.max_output_tokens))
            if not now<row['expires_at']<=now+30*86400 or worst>max_cost_microunits:raise ValueError('Finite policy expiry and per-job maximum must fit overall cap')
            if conn.execute(select(policies.c.id).where(policies.c.owner_id!=row['owner_id'],
                    policies.c.configuration['key_sha256'].as_string()==key_sha256)).first():raise AccessDenied('Provider credential cannot be implicitly shared across owners')
            created=conn.execute(conflict_insert(conn,policies).values(**row).on_conflict_do_nothing(
                index_elements=[policies.c.owner_id,policies.c.request_key]).returning(policies.c.id)).scalar_one_or_none()
            stored=conn.execute(select(policies).where(policies.c.owner_id==row['owner_id'],policies.c.request_key==row['request_key'])).mappings().one()
            if stored['binding_sha256']!=row['binding_sha256'] or binding(stored)!=row['binding_sha256'] or not stored['active']:
                raise AccessDenied('Standing policy cannot change, refill or reactivate')
            _policy(conn,stored['id'])
            if created:audit(conn,approver,'source_model_schedule_approved',created)
            return stored['id']

    def revoke(self,approver,identifier):
        from .source_model import SourceModelAnalysis
        with self.engine.begin() as conn:
            _serialize(conn);SourceModelAnalysis._account(conn,approver,('owner',))
            if conn.execute(update(policies).where(policies.c.id==identifier,policies.c.approved_by==approver)
                    .values(active=False)).rowcount!=1:raise AccessDenied('Original standing-policy owner required')
            audit(conn,approver,'source_model_schedule_revoked',identifier)

    def prepare(self,identifier):
        from .source_model import SourceModelAnalysis
        service=SourceModelAnalysis(self.engine);created=[]
        with self.engine.begin() as conn:
            _serialize(conn);policy,config,now,count,total=_policy(conn,identifier)
            maximum=max(1,rated_cost(config,ModelRequest.max_input_tokens,ModelRequest.max_output_tokens))
            if count>=config['max_jobs'] or total+maximum>config['max_cost_microunits']:return []
            candidates=conn.execute(select(source_analysis_jobs).where(source_analysis_jobs.c.approval_id==policy['analysis_approval_id'],
                source_analysis_jobs.c.owner_id==policy['owner_id'],source_analysis_jobs.c.state=='succeeded')
                .order_by(source_analysis_jobs.c.created_at,source_analysis_jobs.c.id).limit(1001)).mappings().all()
            if len(candidates)>1000:raise AccessDenied('Bounded finite passive-analysis history required')
            for candidate in candidates:
                source=completed_source(conn,policy['owner_id'],candidate['id'])
                if not source:continue
                if source['program_id']!=config['program_id'] or source['payload']['asset_id']!=config['asset_id']:
                    raise AccessDenied('Owned exact passive source asset required')
                for index,finding in enumerate(source['payload']['findings']):
                    if finding.get('rule_id') not in config['rules']:continue
                    try:request,evidence,_=build_request(source['payload'],finding)
                    except ValueError:continue
                    observed=observation_commitment(finding)
                    occurrence=occurrence_hash(policy['owner_id'],config,observed)
                    if conn.execute(select(occurrences.c.id).where(occurrences.c.owner_id==policy['owner_id'],
                            occurrences.c.occurrence_sha256==occurrence)).first():continue
                    if count>=config['max_jobs'] or total+maximum>config['max_cost_microunits']:return created
                    oid=str(uuid.uuid4());expiry=min(policy['expires_at'],source['_retained_source']['retained_until'])
                    approval=service.approve(policy['approved_by'],candidate['id'],policy['budget_id'],
                        **{k:config[k] for k in ('provider','model','input_microunits_per_million','output_microunits_per_million',
                            'fixed_microunits','max_input_bytes')},destination=config['destination_origin'],
                        pricing_reference='standing-policy:'+config['pricing_reference_sha256'],
                        policy_reference='standing-policy:'+policy['binding_sha256'],expires_at=datetime.fromtimestamp(expiry,timezone.utc),
                        request_key=PREFIX+oid,max_calls=1,model_egress_approved=True,source_advice_retention_approved=True,
                        input_token_count_approved=True,connection=conn)
                    conn.execute(insert(occurrences).values(id=oid,policy_id=identifier,owner_id=policy['owner_id'],source_analysis_id=candidate['id'],
                        snapshot_id=candidate['snapshot_id'],observation_index=index,occurrence_sha256=occurrence,
                        request_sha256=request.request_sha256,source_sha256=digest(source['payload']),evidence_sha256=evidence,observation_sha256=observed,
                        maximum_microunits=maximum,approval_id=approval,created_at=now))
                    job=service.enqueue({'id':policy['owner_id'],'role':conn.execute(select(users.c.role).where(users.c.id==policy['owner_id'])).scalar_one()},
                        approval,observation_indexes=[index],connection=conn)[0]
                    conn.execute(update(occurrences).where(occurrences.c.id==oid).values(job_id=job));created.append(job);count+=1;total+=maximum
            return created

    def run_once(self,identifier,provider,*,checkpoint=None):
        from .source_model import SourceModelAnalysis
        if checkpoint is not None:checkpoint()
        self.prepare(identifier)
        with self.engine.connect() as conn:
            policy,config,now,_,_=_policy(conn,identifier)
            if (not isinstance(provider,CountedResponsesProvider) or provider.model_id!=config['model']
                    or getattr(provider,'_expected_key_sha256',None)!=config['key_sha256']):raise AccessDenied('Exact standing counted provider/key required')
            row=conn.execute(select(occurrences).join(source_model_jobs,source_model_jobs.c.id==occurrences.c.job_id).where(
                occurrences.c.policy_id==identifier,source_model_jobs.c.state=='queued',source_model_jobs.c.attempts==0)
                .order_by(occurrences.c.created_at,occurrences.c.id).limit(1)).mappings().first()
        if not row:return False
        return SourceModelAnalysis(self.dispatch_engine).run_once(row['approval_id'],provider,job_id=row['job_id'],checkpoint=checkpoint)


def hold_after_restore(conn):
    return conn.execute(update(policies).where(policies.c.active.is_(True)).values(active=False)).rowcount


def backup_check(conn):
    """No copied rule/source/advice text: validate minimal immutable audit links.

    Policies explicitly approve minimal audit retention; an expired/revoked
    policy never authorizes dispatch, but its hashes/cost commitments survive
    backup/restore so replay cannot reset prior finite allowance.
    """
    if conn.execute(select(source_model_approvals.c.id).outerjoin(occurrences,occurrences.c.approval_id==source_model_approvals.c.id)
            .where(source_model_approvals.c.request_key.like(PREFIX+'%'),occurrences.c.id.is_(None)).limit(1)).first():
        raise ValueError('Scheduled model approval lacks its durable policy occurrence')
    rows=list(conn.execute(select(policies).order_by(policies.c.id).limit(1001)).mappings())
    if len(rows)>1000:raise ValueError('Bounded schedule policy audit inventory required')
    by_id={r['id']:r for r in rows}
    for row in rows:
        config=_structure(row)
        source=conn.execute(select(source_update_approvals).where(source_update_approvals.c.id==row['source_approval_id'])).mappings().first()
        analysis=conn.execute(select(source_analysis_approvals).where(source_analysis_approvals.c.id==row['analysis_approval_id'])).mappings().first()
        if (not source or not analysis or source_binding(source)!=config['source_binding_sha256']
                or source_binding(analysis)!=config['analysis_binding_sha256'] or analysis['source_approval_id']!=source['id']
                or any(source['configuration'][k]!=config[k] for k in ('program_id','project','branch'))
                or any((r['owner_id'],r['approved_by'])!=(row['owner_id'],row['approved_by']) for r in (source,analysis))):
            raise ValueError('Schedule policy source approval audit differs')
    counts={};totals={};count=0
    for row in conn.execute(select(occurrences).order_by(occurrences.c.id).execution_options(yield_per=50)).mappings():
        count+=1
        if count>20000:raise ValueError('Bounded schedule occurrence audit inventory required')
        policy=by_id.get(row['policy_id'])
        if not policy:raise ValueError('Schedule occurrence parent missing')
        config=policy['configuration']
        for key in ('id','policy_id','owner_id','source_analysis_id','snapshot_id','approval_id','job_id'):_uuid(row[key])
        if (any(not _sha(row[k]) for k in ('occurrence_sha256','request_sha256','source_sha256','evidence_sha256','observation_sha256'))
                or row['owner_id']!=policy['owner_id'] or row['occurrence_sha256']!=occurrence_hash(row['owner_id'],config,row['observation_sha256'])
                or type(row['maximum_microunits']) is not int or row['maximum_microunits']!=max(1,rated_cost(config,ModelRequest.max_input_tokens,ModelRequest.max_output_tokens))
                or type(row['observation_index']) is not int or not 0<=row['observation_index']<1000):
            raise ValueError('Schedule occurrence immutable commitments differ')
        job=conn.execute(select(source_model_jobs).where(source_model_jobs.c.id==row['job_id'])).mappings().first()
        approval=conn.execute(select(source_model_approvals).where(source_model_approvals.c.id==row['approval_id'])).mappings().first()
        if (not job or not approval or approval['request_key']!=PREFIX+row['id']
                or approval['budget_id']!=policy['budget_id'] or approval['expires_at']>policy['expires_at']
                or any(job[k]!=row[k] for k in ('owner_id','approval_id','source_analysis_id','snapshot_id','observation_index','request_sha256','source_sha256'))
                or any(approval[k]!=policy[k] for k in ('owner_id','approved_by','budget_id'))):
            raise ValueError('Schedule occurrence derived job/accounting identity differs')
        counts[policy['id']]=counts.get(policy['id'],0)+1;totals[policy['id']]=totals.get(policy['id'],0)+row['maximum_microunits']
        if counts[policy['id']]>config['max_jobs'] or totals[policy['id']]>config['max_cost_microunits']:
            raise ValueError('Schedule finite commitments exceed immutable policy')
    return {'policies_checked':len(rows),'occurrences_checked':count,'source_payload_copied':False}
