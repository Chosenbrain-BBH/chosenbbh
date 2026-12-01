"""Receipt/review-bound exact URL checks for independently approved controlled reads."""
from sqlalchemy import select, update, or_
from .accounts import AccessDenied, audit
from .database import (intigriti_validation_scope_bindings as bindings,
    validation_scope_bindings as legacy, intigriti_policy_reviews as reviews,
    intigriti_policy_review_heads as heads, validation_authorizations as approvals, users)
from .discovery_access import _digest, _now_ms
from .intigriti_policy_review import IntigritiPolicyReview
from .opportunity_review import _text
from .validation import METHOD
from .migrations import require_current

FIELDS = {'platform', 'review_id', 'url_domain_ids', 'method_policy_reference',
    'restrictions_reviewed', 'automated_controlled_read_permitted', 'exact_url_scope_confirmed'}


def reference_fields(payload):
    return FIELDS | ({'scope_rules'} if 'scope_rules' in payload else set())


def prepare(conn, engine, owner_id, program_id, plan, reference):
    if (type(reference) is not dict or set(reference) != reference_fields(reference) or reference['platform'] != 'intigriti'
            or any(reference[key] is not True for key in
                ('restrictions_reviewed','automated_controlled_read_permitted','exact_url_scope_confirmed'))
            or type(reference['review_id']) is not str or type(reference['url_domain_ids']) is not dict):
        raise AccessDenied('Exact Intigriti scope and method review required')
    _text(reference['method_policy_reference'])
    urls = {plan['owner_url'],plan['peer_url']}
    if set(reference['url_domain_ids']) != urls:
        raise AccessDenied('Both exact controlled URLs require domain references')
    row = conn.execute(select(reviews).join(heads,heads.c.review_id==reviews.c.id).where(
        reviews.c.id==reference['review_id'],reviews.c.owner_id==owner_id,reviews.c.program_id==program_id,
        heads.c.owner_id==owner_id,heads.c.program_id==program_id)).mappings().first()
    if not row:raise AccessDenied('Current owned policy assessment required')
    row=IntigritiPolicyReview._integrity(row)
    if not row['active'] or row['redacted_at'] is not None or row['expires_at']<=_now_ms(conn)//1000:
        raise AccessDenied('Policy review held or expired')
    actor={'id':owner_id,'role':conn.execute(select(users.c.role).where(users.c.id==owner_id)).scalar_one()}
    service=IntigritiPolicyReview(engine); status=service.status(actor,program_id)
    if status['review_id'] != row['id'] or status['consider_for_planning'] is not True:
        raise AccessDenied('Fresh current policy planning assessment required')
    policy=service.policies.detail(actor,status['current_policy_run_id'])
    domains={domain['id']:domain for domain in policy['program']['domains']['content'] or []}
    version = 'intigriti-exact-url-controlled-read-v1'
    if 'scope_rules' in reference:
        from .intigriti_scope_matching import validate_rules, require_mapping
        rules = reference['scope_rules']
        validate_rules(rules)
        if set(rules) != set(domains) or any(rules[key]['endpoint'] != domains[key]['endpoint'] for key in domains):
            raise AccessDenied('Every observed asset requires its exact reviewed interpretation')
        require_mapping(plan, reference['url_domain_ids'], rules, status['selected_domain_ids'])
        version = 'intigriti-reviewed-https-scope-v2'
    else:
        for url, identifier in reference['url_domain_ids'].items():
            if (type(identifier) is not str or identifier not in status['selected_domain_ids']
                    or identifier not in domains or domains[identifier]['endpoint'] != url):
                raise AccessDenied('Only exactly observed and selected URL endpoints can bind this method')
    return dict(reference,version=version,method=METHOD,
        policy_context_sha256=service._context(policy),review_payload_sha256=row['payload_sha256'],
        expires_at=row['expires_at'])


def require(conn, engine, approval):
    row=conn.execute(select(bindings).where(bindings.c.authorization_id==approval['id'])).mappings().first()
    if row is None:return
    if conn.execute(select(legacy.c.authorization_id).where(legacy.c.authorization_id==approval['id'])).first():
        raise AccessDenied('Ambiguous validation scope platform')
    payload=row['payload']
    try:
        valid=(row['redacted_at'] is None and row['expires_at']>_now_ms(conn)//1000
            and row['owner_id']==approval['owner_id'] and type(payload) is dict
            and _digest(payload)==row['payload_sha256'] and row['review_id']==payload['review_id']
            and payload['validation_binding_sha256']==approval['binding_sha256']
            and row['expires_at']==min(payload['expires_at'],approval['expires_at']))
        reference={key:payload[key] for key in reference_fields(payload)}
    except (KeyError,ValueError,TypeError):valid=False
    if not valid:raise AccessDenied('Intigriti scope binding unavailable or changed')
    current=prepare(conn,engine,approval['owner_id'],approval['program_id'],approval['plan'],reference)
    if dict(current,validation_binding_sha256=approval['binding_sha256']) != payload:
        raise AccessDenied('Intigriti scope context changed')


class IntigritiScopeBindings:
    bindings=bindings
    reviews=reviews
    platform='intigriti'
    def __init__(self,engine):self.engine=engine

    def expire(self,limit=100):
        require_current(self.engine)
        if type(limit) is not int or not 1<=limit<=1000:raise ValueError('Bounded scope maintenance required')
        bindings=self.bindings;reviews=self.reviews
        with self.engine.begin() as conn:
            now=_now_ms(conn)//1000
            rows=list(conn.execute(select(bindings.c.authorization_id,bindings.c.owner_id)
                .join(reviews,reviews.c.id==bindings.c.review_id).join(approvals,approvals.c.id==bindings.c.authorization_id)
                .where(bindings.c.redacted_at.is_(None),or_(bindings.c.expires_at<=now,
                    reviews.c.active.is_(False),reviews.c.redacted_at.is_not(None),approvals.c.active.is_(False)))
                .order_by(bindings.c.expires_at,bindings.c.authorization_id).limit(limit)).all())
            changed=0
            for identifier,owner in rows:
                count=conn.execute(update(bindings).where(bindings.c.authorization_id==identifier,
                    bindings.c.redacted_at.is_(None)).values(payload={},redacted_at=now)).rowcount
                if count:
                    conn.execute(update(approvals).where(approvals.c.id==identifier).values(active=False))
                    changed+=count; audit(conn,owner,self.platform+'_validation_scope_redacted',identifier)
            return changed
