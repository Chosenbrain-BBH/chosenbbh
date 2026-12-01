"""Read current, paid retained-source hypotheses; never dispatch or grant work."""
import json
import re
from sqlalchemy import select,text
from .accounts import AccessDenied
from .database import (source_model_jobs as jobs,source_model_approvals as approvals,
    source_model_attempts as attempts,source_model_usage_receipts as receipts,
    spending_reservations,users)
from .discovery_access import _now_ms
from .model_billing import rated_cost
from .reasoning import parse_advice
from .source_evidence_retention import digest

# Explicit columns are also the opt-in API grant contract. Leases, attempt
# response hashes and unused operational fields never become advice-reader ACLs.
READ_COLUMNS={
    'source_model_jobs':('id','approval_id','owner_id','source_record_id','source_analysis_id',
        'snapshot_id','source_sha256','manifest_sha256','observation_index','request_sha256',
        'binding_sha256','state','created_at','payload','expires_at','redacted_at'),
    'source_model_approvals':('id','source_analysis_id','snapshot_id','budget_id','owner_id',
        'approved_by','request_key','configuration','binding_sha256','expires_at','active','created_at'),
    'source_model_attempts':('id','job_id','approval_id','reservation_id','request_sha256',
        'network_started_at','count_started_at','input_tokens_counted','count_response_sha256',
        'generation_started_at','advice_sha256'),
    'source_model_usage_receipts':('id','attempt_id','reservation_id','approval_id','request_sha256',
        'input_tokens','output_tokens','rated_microunits','receipt_reference'),
}
MAX_RESULTS=50


def readable(conn):
    """A pre-opt-in API sees no advice and never queries unavailable columns."""
    if conn.dialect.name!='postgresql':return True
    expressions=[];parameters={}
    for index,(table,column) in enumerate((table,column) for table,columns in READ_COLUMNS.items() for column in columns):
        expressions.append("has_column_privilege(current_user,quote_ident(current_schema())||'.'||quote_ident(:table"+
            str(index)+"),:column"+str(index)+",'SELECT')")
        parameters['table'+str(index)]=table;parameters['column'+str(index)]=column
    return conn.execute(text('SELECT '+' AND '.join(expressions)),parameters).scalar_one() is True


def validated(service,conn,actor,*,history=False,identifiers=None,limit=MAX_RESULTS):
    """Shared exact results validator; history requires no running-work controls."""
    from .source_model import VERSION
    if actor.get('role') not in ('owner','researcher'):return []
    if type(limit) is not int or not 1<=limit<=MAX_RESULTS:raise ValueError('Bounded advice history required')
    service._account(conn,actor['id'],(actor['role'],))
    columns=[jobs.c[name] for name in READ_COLUMNS[jobs.name]] if history else list(jobs.c)
    query=select(*columns).where(jobs.c.owner_id==actor['id'],jobs.c.state=='succeeded',jobs.c.redacted_at.is_(None))
    if identifiers is not None:query=query.where(jobs.c.source_record_id.in_(identifiers))
    result=[]
    for row in conn.execute(query.order_by(jobs.c.created_at.desc(),jobs.c.id).limit(limit)).mappings():
        try:
            approval,source,request,evidence,binding,_=service._material(conn,row,running=not history)
            payload=row['payload']
            fields={'version','source_record_id','snapshot_id','observation_index','request_sha256',
                'binding_sha256','receipt_id','advice','interpretation_status','validation_performed',
                'report_eligible','training_truth','automatic_execution_authorized','cost_verification'}
            if (type(payload) is not dict or set(payload)!=fields or payload['version']!=VERSION
                    or payload['source_record_id']!=source['id'] or payload['snapshot_id']!=row['snapshot_id']
                    or payload['observation_index']!=row['observation_index']
                    or payload['request_sha256']!=request.request_sha256 or payload['binding_sha256']!=binding
                    or payload['interpretation_status']!='unverified_model_hypothesis'
                    or payload['cost_verification']!='usage_rated_estimate_not_invoice_reconciled'
                    or any(payload[flag] is not False for flag in ('validation_performed','report_eligible',
                        'training_truth','automatic_execution_authorized'))):continue
            advice=parse_advice(json.dumps(payload['advice']),evidence)
            paid=conn.execute(select(*(receipts.c[name] for name in READ_COLUMNS[receipts.name]),
                attempts.c.network_started_at.label('_network_started_at'),
                attempts.c.count_started_at.label('_count_started_at'),
                attempts.c.input_tokens_counted.label('_input_tokens_counted'),
                attempts.c.count_response_sha256.label('_count_response_sha256'),
                attempts.c.generation_started_at.label('_generation_started_at')).join(attempts,attempts.c.id==receipts.c.attempt_id)
                .join(spending_reservations,spending_reservations.c.id==receipts.c.reservation_id).where(
                    receipts.c.id==payload['receipt_id'],receipts.c.approval_id==approval['id'],
                    receipts.c.request_sha256==request.request_sha256,attempts.c.job_id==row['id'],
                    attempts.c.request_sha256==request.request_sha256,attempts.c.approval_id==approval['id'],
                    attempts.c.generation_started_at.is_not(None),attempts.c.advice_sha256==digest(payload['advice']),
                    attempts.c.reservation_id==receipts.c.reservation_id,
                    spending_reservations.c.request_sha256==request.request_sha256,
                    spending_reservations.c.actual_microunits==receipts.c.rated_microunits,
                    spending_reservations.c.receipt_reference==receipts.c.receipt_reference,
                    spending_reservations.c.budget_id==approval['budget_id'],spending_reservations.c.state=='settled')).mappings().first()
            if (not paid or paid['rated_microunits']!=rated_cost(approval['configuration'],paid['input_tokens'],paid['output_tokens'])):continue
            if (type(paid['_network_started_at']) is not int or type(paid['_generation_started_at']) is not int
                    or not 0<=paid['_network_started_at']<=paid['_generation_started_at']):continue
            if approval['configuration']['input_token_count_approved']:
                if (paid['_count_started_at']!=paid['_network_started_at']
                        or type(paid['_input_tokens_counted']) is not int or not 1<=paid['_input_tokens_counted']<=request.max_input_tokens
                        or type(paid['_count_response_sha256']) is not str or len(paid['_count_response_sha256'])!=64
                        or any(c not in '0123456789abcdef' for c in paid['_count_response_sha256'])):continue
            elif (paid['_generation_started_at']!=paid['_network_started_at'] or any(paid[k] is not None
                    for k in ('_count_started_at','_input_tokens_counted','_count_response_sha256'))):continue
            if history:
                latest=conn.execute(select(*columns).where(jobs.c.id==row['id'],
                    jobs.c.owner_id==actor['id'])).mappings().first()
                if latest is None or dict(latest)!=dict(row):continue
                again,again_source,again_request,again_evidence,again_binding,_=service._material(conn,latest,running=False)
                if (again['binding_sha256']!=approval['binding_sha256'] or again_source['id']!=source['id']
                        or again_request.request_sha256!=request.request_sha256 or again_binding!=binding
                        or again_evidence!=evidence):continue
                approval=again;source=again_source
            retained_until=min(row['expires_at'],approval['expires_at'],source['_retained_source']['retained_until'])
            if retained_until<=_now_ms(conn)//1000:continue
        except (AccessDenied,ValueError,KeyError,TypeError):continue
        result.append({'job':dict(row),'program_id':source['program_id'],'advice':advice,'retained_until':retained_until})
    return result


def current(conn,actor,*,identifiers=None,limit=MAX_RESULTS):
    """Owner-scoped safe projection; unavailable ACLs return an empty view."""
    if actor.get('role') not in ('owner','researcher'):return []
    if identifiers is not None:
        if (type(identifiers) is not list or len(identifiers)>20
                or any(type(identifier) is not str or re.fullmatch(
                    '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',identifier) is None for identifier in identifiers)):
            raise ValueError('Bounded exact source identifiers required')
        if not identifiers:return []
    if not readable(conn):return []
    from .source_model import SourceModelAnalysis
    service=SourceModelAnalysis(conn.engine)
    result=[]
    for checked in validated(service,conn,actor,history=True,identifiers=identifiers,limit=limit):
        row=checked['job']
        result.append({'analysis_id':row['id'],'source_record_id':row['source_record_id'],
            'observation_index':row['observation_index'],'program_id':checked['program_id'],
            'source_sha256':row['source_sha256'],'request_sha256':row['request_sha256'],
            'binding_sha256':row['binding_sha256'],'created_at':row['created_at'],
            'retained_until':checked['retained_until'],'advice':checked['advice'],
            'interpretation_status':'unverified_model_hypothesis','validation_performed':False,
            'report_eligible':False,'training_truth':False,'automatic_execution_authorized':False,
            'cost_verification':'usage_rated_estimate_not_invoice_reconciled'})
    now=_now_ms(conn)//1000
    return [row for row in result if row['retained_until']>now]


def related(conn,result,finding,*,identifiers):
    """Exact source snapshot/request only; old advice cannot retarget a new source."""
    role=conn.execute(select(users.c.role).where(users.c.id==result['owner_id'],
        users.c.active.is_(True),users.c.role.in_(('owner','researcher')))).scalar_one_or_none()
    if role is None:return []
    from .go_reasoning import build_request
    try:
        request,_,binding=build_request(result,finding)
        source_sha256=digest(result)
    except (ValueError,KeyError,TypeError):return []
    matches=[]
    for row in current(conn,{'id':result['owner_id'],'role':role},identifiers=identifiers):
        if (row['program_id']!=result['program_id'] or row['source_sha256']!=source_sha256
                or row['request_sha256']!=request.request_sha256 or row['binding_sha256']!=binding):continue
        matches.append({'analysis_id':row['analysis_id'],'source_id':row['source_record_id'],
            'request_sha256':row['request_sha256'],'same_source_snapshot':True,
            'disposition':row['advice']['disposition'],'missing_evidence':row['advice']['missing_evidence'],
            'verification_status':'unverified_model_hypothesis','validation_performed':False,
            'report_eligible':False,'training_truth':False,'automatic_execution_authorized':False})
        if len(matches)==3:break
    return matches
