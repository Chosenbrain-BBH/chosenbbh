"""Current receipt/review-bound HTTPS scope for separate controlled-read grants."""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import (bugcrowd_validation_scope_bindings as bindings,
    validation_scope_bindings, intigriti_validation_scope_bindings,
    bugcrowd_policy_reviews as reviews, bugcrowd_policy_review_heads as heads, users)
from .bugcrowd_policy import identity
from .bugcrowd_policy_review import BugcrowdPolicyReview
from .bugcrowd_scope_matching import require_mapping
from .discovery_access import _digest, _now_ms
from .opportunity_review import _text
from .validation import METHOD
from .intigriti_scope_bindings import IntigritiScopeBindings

FIELDS={'platform','review_id','engagement_id','url_target_references','scope_rules',
    'method_policy_reference','restrictions_reviewed','automated_controlled_read_permitted',
    'exact_url_scope_confirmed','researcher_access_confirmed'}
ACKS=('restrictions_reviewed','automated_controlled_read_permitted',
    'exact_url_scope_confirmed','researcher_access_confirmed')
VERSION='bugcrowd-reviewed-https-controlled-read-v1'


def prepare(conn,engine,owner_id,program_id,plan,reference):
    if (type(reference) is not dict or set(reference)!=FIELDS or reference['platform']!='bugcrowd'
            or any(reference[key] is not True for key in ACKS)):
        raise AccessDenied('Exact Bugcrowd scope, access and controlled-method review required')
    identity(reference['review_id']);identity(reference['engagement_id']);_text(reference['method_policy_reference'])
    row=conn.execute(select(reviews).join(heads,heads.c.review_id==reviews.c.id).where(
        reviews.c.id==reference['review_id'],reviews.c.owner_id==owner_id,reviews.c.program_id==program_id,
        heads.c.owner_id==owner_id,heads.c.program_id==program_id)).mappings().first()
    if row is None:raise AccessDenied('Current owned Bugcrowd human review required')
    row=BugcrowdPolicyReview._integrity(row)
    if not row['active'] or row['redacted_at'] is not None or row['expires_at']<=_now_ms(conn)//1000:
        raise AccessDenied('Bugcrowd planning review held or expired')
    actor={'id':owner_id,'role':conn.execute(select(users.c.role).where(users.c.id==owner_id)).scalar_one()}
    service=BugcrowdPolicyReview(engine);status=service.status(actor,program_id)
    if status['review_id']!=row['id'] or status['consider_for_planning'] is not True:
        raise AccessDenied('Fresh current Bugcrowd planning assessment required')
    current,_=service.policies._observation(actor,status['current_policy_run_id'])
    context=service._context(current)
    if context!=row['payload']['context_sha256']:
        raise AccessDenied('Bugcrowd policy context changed during interpretation')
    require_mapping(plan,reference['url_target_references'],current['payload'],reference['engagement_id'],
        reference['scope_rules'],status['selected_targets'])
    # Recheck the latest head/read frontier after interpreting the full graph.
    latest=service.status(actor,program_id)
    if (latest['review_id']!=row['id'] or latest['consider_for_planning'] is not True
            or latest.get('current_policy_run_id')!=status['current_policy_run_id']):
        raise AccessDenied('Bugcrowd review or read frontier changed')
    return dict(reference,version=VERSION,method=METHOD,policy_context_sha256=context,
        review_payload_sha256=row['payload_sha256'],expires_at=row['expires_at'])


def require(conn,engine,approval):
    row=conn.execute(select(bindings).where(bindings.c.authorization_id==approval['id'])).mappings().first()
    if row is None:return
    for other in (validation_scope_bindings,intigriti_validation_scope_bindings):
        if conn.execute(select(other.c.authorization_id).where(other.c.authorization_id==approval['id'])).first():
            raise AccessDenied('Ambiguous validation scope platform')
    payload=row['payload']
    try:
        valid=(row['redacted_at'] is None and row['expires_at']>_now_ms(conn)//1000
            and row['owner_id']==approval['owner_id'] and type(payload) is dict
            and set(payload)==FIELDS|{'version','method','policy_context_sha256','review_payload_sha256',
                'expires_at','validation_binding_sha256'}
            and _digest(payload)==row['payload_sha256'] and row['review_id']==payload['review_id']
            and payload['validation_binding_sha256']==approval['binding_sha256']
            and row['expires_at']==min(payload['expires_at'],approval['expires_at']))
        reference={field:payload[field] for field in FIELDS}
    except (KeyError,TypeError,ValueError):valid=False
    if not valid:raise AccessDenied('Bugcrowd scope binding unavailable or changed')
    current=prepare(conn,engine,approval['owner_id'],approval['program_id'],approval['plan'],reference)
    if dict(current,validation_binding_sha256=approval['binding_sha256'])!=payload:
        raise AccessDenied('Bugcrowd scope context changed')


class BugcrowdScopeBindings(IntigritiScopeBindings):
    bindings=bindings
    reviews=reviews
    platform='bugcrowd'
