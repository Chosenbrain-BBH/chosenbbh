"""Current reviewed policy constraints on separately approved controlled reads."""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import (yeswehack_validation_scope_bindings as bindings,
    validation_scope_bindings, intigriti_validation_scope_bindings, bugcrowd_validation_scope_bindings,
    yeswehack_policy_reviews as reviews, yeswehack_policy_review_heads as heads, users)
from .yeswehack_policy_review import YesWeHackPolicyReview
from .yeswehack_scope_matching import require_mapping
from .discovery_access import _digest, _now_ms
from .opportunity_review import _text
from .validation import METHOD
from .intigriti_scope_bindings import IntigritiScopeBindings

FIELDS={'platform','review_id','url_scope_observation_ids','scope_rules','method_policy_reference',
    'restrictions_reviewed','automated_controlled_read_permitted','exact_url_scope_confirmed','researcher_access_confirmed'}
ACKS=('restrictions_reviewed','automated_controlled_read_permitted','exact_url_scope_confirmed','researcher_access_confirmed')
VERSION='yeswehack-reviewed-https-controlled-read-v1'

def prepare(conn,engine,owner_id,program_id,plan,reference):
    if (type(reference) is not dict or set(reference)!=FIELDS or reference['platform']!='yeswehack'
            or any(reference[k] is not True for k in ACKS)
            or type(reference['review_id']) is not str or len(reference['review_id'])!=36
            or type(reference['url_scope_observation_ids']) is not dict):
        raise AccessDenied('Exact YesWeHack scope, account access and method review required')
    _text(reference['method_policy_reference'])
    row=conn.execute(select(reviews).join(heads,heads.c.review_id==reviews.c.id).where(
        reviews.c.id==reference['review_id'],reviews.c.owner_id==owner_id,reviews.c.program_id==program_id,
        heads.c.owner_id==owner_id,heads.c.program_id==program_id)).mappings().first()
    if row is None:raise AccessDenied('Current owned YesWeHack human review required')
    row=YesWeHackPolicyReview._integrity(row)
    if not row['active'] or row['redacted_at'] is not None or row['expires_at']<=_now_ms(conn)//1000:
        raise AccessDenied('YesWeHack planning review held or expired')
    actor={'id':owner_id,'role':conn.execute(select(users.c.role).where(users.c.id==owner_id)).scalar_one()}
    service=YesWeHackPolicyReview(engine);status=service.status(actor,program_id)
    if status.get('review_id')!=row['id'] or status['consider_for_planning'] is not True:
        raise AccessDenied('Fresh current YesWeHack planning assessment required')
    context=service.policies.review_context(actor,status['current_policy_run_id'])
    if context['context_sha256']!=row['payload']['context_sha256']:
        raise AccessDenied('YesWeHack policy changed during interpretation')
    require_mapping(plan,reference['url_scope_observation_ids'],context,reference['scope_rules'],status['selected_scope_observation_ids'])
    latest=service.status(actor,program_id)
    if latest.get('review_id')!=row['id'] or latest['consider_for_planning'] is not True or latest.get('current_policy_run_id')!=status['current_policy_run_id']:
        raise AccessDenied('YesWeHack review or read frontier changed')
    return dict(reference,version=VERSION,method=METHOD,policy_context_sha256=context['context_sha256'],
        review_payload_sha256=row['payload_sha256'],expires_at=row['expires_at'])

def require(conn,engine,approval):
    row=conn.execute(select(bindings).where(bindings.c.authorization_id==approval['id'])).mappings().first()
    if row is None:return
    for other in (validation_scope_bindings,intigriti_validation_scope_bindings,bugcrowd_validation_scope_bindings):
        if conn.execute(select(other.c.authorization_id).where(other.c.authorization_id==approval['id'])).first():
            raise AccessDenied('Ambiguous validation scope platform')
    payload=row['payload']
    try:
        valid=(row['redacted_at'] is None and row['expires_at']>_now_ms(conn)//1000
            and row['owner_id']==approval['owner_id'] and type(payload) is dict
            and set(payload)==FIELDS|{'version','method','policy_context_sha256','review_payload_sha256','expires_at','validation_binding_sha256'}
            and _digest(payload)==row['payload_sha256'] and row['review_id']==payload['review_id']
            and payload['validation_binding_sha256']==approval['binding_sha256']
            and row['expires_at']==min(payload['expires_at'],approval['expires_at']))
        reference={k:payload[k] for k in FIELDS}
    except (KeyError,TypeError,ValueError):valid=False
    if not valid:raise AccessDenied('YesWeHack scope binding unavailable or changed')
    current=prepare(conn,engine,approval['owner_id'],approval['program_id'],approval['plan'],reference)
    if dict(current,validation_binding_sha256=approval['binding_sha256'])!=payload:
        raise AccessDenied('YesWeHack scope context changed')

class YesWeHackScopeBindings(IntigritiScopeBindings):
    bindings=bindings
    reviews=reviews
    platform='yeswehack'
