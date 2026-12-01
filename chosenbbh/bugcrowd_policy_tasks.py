"""Durable, minimized inbox links; current status is derived from owned policy.

The task never stores policy text or approves a research method. Every read
rechecks retained source authority and the current human planning assessment.
"""
import hashlib
import uuid
from sqlalchemy import select
from .accounts import AccessDenied, audit
from .database import records
from .persistence import conflict_insert

ACTION='bugcrowd_policy_review'
VERSION='bugcrowd-policy-review-task-v1'
FIELDS={'version','action_type','platform','source_run_id','source_payload_sha256',
    'source_expires_at','testing_authorized','submission_authorized'}


def identity(owner,program, *, platform="bugcrowd"):
    reference=platform+'-policy-review:'+hashlib.sha256(program.encode()).hexdigest()
    identifier=str(uuid.uuid5(uuid.NAMESPACE_URL,'chosenbbh:'+owner+':'+reference))
    return identifier,reference


def publish(conn,owner,row, *, platform="bugcrowd"):
    program=row["payload"]["program"]["id"] if platform=="bugcrowd" else row["payload"]["program_id"]
    identifier,reference=identity(owner,program,platform=platform)
    prior=conn.execute(select(records).where(records.c.id==identifier)).mappings().first()
    if prior and (prior['owner_id']!=owner or prior['program_id']!=reference or prior['kind']!='action'):
        raise AccessDenied('Policy inbox identity differs')
    payload={'version':platform+'-policy-review-task-v1','action_type':platform+'_policy_review','platform':platform,
        'source_run_id':row['run_id'],'source_payload_sha256':row['payload_sha256'],
        'source_expires_at':row['expires_at'],'testing_authorized':False,'submission_authorized':False}
    conn.execute(conflict_insert(conn,records).values(id=identifier,owner_id=owner,
        program_id=reference,kind='action',payload=payload,created_at=row['recorded_at'])
        .on_conflict_do_update(index_elements=[records.c.id],set_={'payload':payload}))
    audit(conn,owner,platform+'_policy_inbox_updated',identifier)


def backfill(engine, *, limit=100, platform='bugcrowd'):
    """Recover missing inbox links from retained sources without platform reads.

    Rank all retained history before filtering availability so a redacted newer
    observation never resurrects an older policy. Existing decisions stay intact.
    """
    from sqlalchemy import func
    from .database import (bugcrowd_policies as policies, discovery_requests as receipts,
        discovery_approvals as approvals, users, operation_controls, system_controls)
    from .bugcrowd_policies import BugcrowdPolicies
    from .discovery_access import DiscoveryAccess, _now_ms
    from .migrations import require_current
    if type(limit) is not int or not 1 <= limit <= 1000 or platform not in ('bugcrowd','intigriti'):
        raise ValueError('Bounded inbox maintenance limit required')
    service_type=BugcrowdPolicies;program_field='identity'
    if platform=='intigriti':
        from .database import intigriti_policies as policies
        from .intigriti_policies import IntigritiPolicies
        service_type=IntigritiPolicies;program_field='program_id'
    require_current(engine)
    ranked=select(policies.c.run_id,func.row_number().over(
        partition_by=(policies.c.owner_id,receipts.c.request[program_field].as_string()),
        order_by=(receipts.c.reserved_at_ms.desc(),policies.c.run_id)).label('position'))\
        .join(receipts,receipts.c.run_id==policies.c.run_id).where(
            receipts.c.owner_id==policies.c.owner_id,
            receipts.c.request['resource'].as_string()=='program').subquery()
    existing=select(records.c.id).where(records.c.owner_id==policies.c.owner_id,
        records.c.kind=='action',records.c.payload['action_type'].as_string()==platform+'_policy_review',
        records.c.payload['source_run_id'].as_string()==policies.c.run_id).exists()
    approver=users.alias('inbox_backfill_approver')
    with engine.connect() as conn:
        if not conn.execute(select(system_controls.c.id).where(system_controls.c.id=='global',
                system_controls.c.emergency_stopped.is_(False))).first():
            return 0
        candidates=list(conn.execute(select(policies.c.run_id,policies.c.owner_id,users.c.role)
            .join(ranked,ranked.c.run_id==policies.c.run_id).join(users,users.c.id==policies.c.owner_id)
            .join(approvals,approvals.c.id==policies.c.approval_id)
            .join(approver,approver.c.id==approvals.c.approved_by)
            .join(operation_controls,operation_controls.c.owner_id==policies.c.owner_id)
            .where(ranked.c.position==1,policies.c.redacted_at.is_(None),
                policies.c.expires_at>_now_ms(conn)//1000,users.c.active.is_(True),
                users.c.role.in_(('owner','researcher')),approvals.c.owner_id==policies.c.owner_id,
                approvals.c.active.is_(True),approvals.c.expires_at>_now_ms(conn)//1000,
                approver.c.active.is_(True),approver.c.role=='owner',operation_controls.c.paused.is_(False),~existing)
            .order_by(policies.c.recorded_at,policies.c.run_id).limit(limit)).mappings())
    service=service_type(engine);count=0
    for candidate in candidates:
        actor={'id':candidate['owner_id'],'role':candidate['role']}
        try:
            row,_=service._observation(actor,candidate['run_id'])
            with engine.begin() as conn:
                approval=DiscoveryAccess(engine)._allowed(conn,actor['id'],row['approval_id'],lock=True)
                service._current_authority(conn,actor,row,approval)
                program=row['payload']['program']['id'] if platform=='bugcrowd' else row['payload']['program_id']
                if service._latest_run(conn,actor['id'],program)!=row['run_id']:
                    continue
                identifier,_=identity(actor['id'],program,platform=platform)
                prior=conn.execute(select(records.c.payload).where(records.c.id==identifier)).scalar_one_or_none()
                if type(prior) is dict and prior.get('source_run_id')==row['run_id']:
                    continue
                publish(conn,actor['id'],row,platform=platform)
                count+=1
        except (AccessDenied,ValueError):
            continue
    return count


def project(engine,actor,record, *, platform="bugcrowd"):
    """Return actionable owned observations or a minimal held task, never a grant."""
    from .bugcrowd_policies import BugcrowdPolicies
    from .bugcrowd_policy_review import BugcrowdPolicyReview
    from .database import discovery_approvals
    if platform=="intigriti":
        from .intigriti_policies import IntigritiPolicies as BugcrowdPolicies
        from .intigriti_policy_review import IntigritiPolicyReview as BugcrowdPolicyReview
    version=platform+"-policy-review-task-v1"; action=platform+"_policy_review"
    name={"bugcrowd":"Bugcrowd","intigriti":"Intigriti"}[platform]
    base={'version':version,'action_type':action,'platform':platform,
        'title':'Review '+name+' program policy','status':'held','source_available':False,
        'testing_authorized':False,'submission_authorized':False,
        'what_is_needed':'Review the latest retained program restrictions and choose a planning decision.',
        'why':'Observed program metadata alone does not permit research.',
        'how_to_proceed':'Open the retained policy, inspect exclusions and program/core terms, then consider, defer or exclude.',
        'cost':'No paid service is activated by this review.',
        'blocker':'Current owned policy and human planning review are required before method approval.',
        'continuation':'Other independently authorized work may continue.',
        'reason':'policy_unavailable_or_uncertain'}
    result=dict(record,payload=base)
    payload=record['payload']
    try:
        if (record['owner_id']!=actor['id'] or actor['role'] not in ('owner','researcher')
                or type(payload) is not dict or set(payload)!=FIELDS
                or payload['version']!=version or payload['action_type']!=action or payload['platform']!=platform
                or payload['testing_authorized'] is not False or payload['submission_authorized'] is not False):
            return result
        policies=BugcrowdPolicies(engine);reviews=BugcrowdPolicyReview(engine)
        row,freshness=policies._observation(actor,payload['source_run_id'])
        program=row['payload']['program']['id'] if platform=='bugcrowd' else row['payload']['program_id']
        identifier,reference=identity(actor['id'],program,platform=platform)
        if (identifier!=record['id'] or reference!=record['program_id'] or record['kind']!='action'
                or payload['source_payload_sha256']!=row['payload_sha256']
                or type(payload['source_expires_at']) is not int or payload['source_expires_at']!=row['expires_at']
                or freshness['status']!='recently_collected'):
            return result
        state=reviews.status(actor,program)
        current,age=policies._observation(actor,row['run_id'])
        # Check the head before the final authority/frontier fence, including
        # the no-review path where status itself does not inspect source reads.
        if reviews.status(actor,program)!=state:return result
        with engine.connect() as conn:
            latest=conn.execute(select(records.c.payload).where(records.c.id==record['id'],
                records.c.owner_id==actor['id'])).scalar_one_or_none()
            approval=conn.execute(select(discovery_approvals).where(
                discovery_approvals.c.id==row['approval_id'])).mappings().one()
            age=policies._freshness(conn,actor['id'],current,86400)
            policies._current_authority(conn,actor,current,approval)
            if (latest!=payload or policies._latest_run(conn,actor['id'],program)!=row['run_id']
                    or current['payload_sha256']!=row['payload_sha256'] or age['status']!='recently_collected'):
                return result
        status={'reviewed_for_planning':'reviewed_for_planning','defer':'deferred','exclude':'excluded'}.get(state['status'],'open')
        base.update(status=status,source_available=True,reason='human_planning_review_required' if status=='open' else 'human_planning_decision_recorded',
            policy_summary=policies._summary(current),review_id=state['review_id'],review_state=state['status'],
            review_available_until=min(current['expires_at'],age['oldest_collected_at']+86401))
        if status!='open':base['blocker']='A recorded planning decision grants no testing or submission permission.'
    except (AccessDenied,ValueError,TypeError,KeyError):
        return result
    return result
