"""Explicit exact-URL scope provenance for owner-approved controlled validation.

Remote policy text is never interpreted as permission. This binding adds live
inventory checks to an existing explicit method approval; it cannot create one.
"""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import (opportunity_reviews as reviews, opportunity_review_heads as heads,
    validation_scope_bindings as bindings, users)
from .discovery_access import _now_ms
from .opportunities import _integrity
from .opportunity_review import OpportunityReview, _text
from .validation import METHOD


def prepare(conn, engine, owner_id, program_id, plan, reference):
    if isinstance(reference, dict) and reference.get('platform') == 'intigriti':
        from .intigriti_scope_bindings import prepare as prepare_intigriti
        return prepare_intigriti(conn, engine, owner_id, program_id, plan, reference)
    if isinstance(reference,dict) and reference.get('platform')=='bugcrowd':
        from .bugcrowd_scope_bindings import prepare as prepare_bugcrowd
        return prepare_bugcrowd(conn,engine,owner_id,program_id,plan,reference)
    if isinstance(reference,dict) and reference.get('platform')=='yeswehack':
        from .yeswehack_scope_bindings import prepare as prepare_yeswehack
        return prepare_yeswehack(conn,engine,owner_id,program_id,plan,reference)
    from .inventory_retention import check
    check(conn, owner_id, required=True, collection=True)
    if (not isinstance(reference, dict) or set(reference) != {
            'review_id', 'url_scope_ids', 'method_policy_reference', 'restrictions_reviewed'}
            or reference['restrictions_reviewed'] is not True
            or not isinstance(reference['review_id'], str)
            or not isinstance(reference['url_scope_ids'], dict)):
        raise AccessDenied('Exact scope review and explicit method restriction assessment required')
    _text(reference['method_policy_reference'])
    urls = {plan['owner_url'], plan['peer_url']}
    if set(reference['url_scope_ids']) != urls:
        raise AccessDenied('Both exact validation URLs require scope bindings')
    row = conn.execute(select(reviews).join(heads, heads.c.review_id == reviews.c.id).where(
        reviews.c.id == reference['review_id'], reviews.c.owner_id == owner_id,
        reviews.c.platform_id == program_id, heads.c.owner_id == owner_id,
        heads.c.platform_id == program_id)).mappings().first()
    if not row:
        raise AccessDenied('Current owned planning assessment required')
    row = _integrity(dict(row))
    if (not row['active'] or row['payload']['decision'] != 'consider_for_planning'
            or row['payload']['expires_at'] <= _now_ms(conn) // 1000):
        raise AccessDenied('Planning assessment is held, expired or ineligible')
    service = OpportunityReview(engine)
    actor = {'id':owner_id, 'role':conn.execute(select(users.c.role).where(users.c.id == owner_id)).scalar_one()}
    service._actor(conn, actor)
    program = service.inventory._program(conn, owner_id, program_id)
    snapshot = service._snapshot(conn, actor, program_id, program['snapshot_id'])
    context = service._context(conn, actor, program_id, snapshot)
    if (not context['current'] or not context['recent']
            or context['sha256'] != row['payload']['inventory_context_sha256']):
        raise AccessDenied('Scope review differs from current fresh inventory')
    scopes = {scope['platform_id']:scope for scope in context['scopes']}
    rules = row['payload'].get('scope_rules')
    if rules is not None:
        from .hackerone_scope_matching import require_mapping
        require_mapping(plan,reference['url_scope_ids'],context['scopes'],rules,row['payload']['scope_ids'])
    for url, identifier in reference['url_scope_ids'].items():
        if (not isinstance(identifier, str) or identifier not in row['payload']['scope_ids']
                or identifier not in scopes):
            raise AccessDenied('Exact URL scope was not selected in the assessment')
        scope = scopes[identifier]
        if (scope['eligible_for_submission'] is not True or rules is None and (
                scope['asset_type'] != 'URL' or scope['asset_identifier'] != url)):
            raise AccessDenied('Only exact advertised URL assets can bind this method')
    result = dict(reference, version='exact-url-controlled-read-scope-v1', method=METHOD,
        inventory_context_sha256=context['sha256'], review_payload_sha256=row['payload_sha256'])
    if rules is not None:
        from .discovery_access import _digest
        result.update(version='hackerone-reviewed-https-scope-v2',scope_rules_sha256=_digest(rules))
    return result


def require(conn, engine, approval):
    from .intigriti_scope_bindings import require as require_intigriti
    require_intigriti(conn, engine, approval)
    from .bugcrowd_scope_bindings import require as require_bugcrowd
    require_bugcrowd(conn,engine,approval)
    from .yeswehack_scope_bindings import require as require_yeswehack
    require_yeswehack(conn,engine,approval)
    row = conn.execute(select(bindings).where(bindings.c.authorization_id == approval['id'])).mappings().first()
    if row is None:
        return  # Independent controlled plans retain their separately reviewed provenance.
    row = _integrity(dict(row))
    payload = row['payload']
    if (row['owner_id'] != approval['owner_id'] or row['review_id'] != payload['review_id']
            or payload['validation_binding_sha256'] != approval['binding_sha256']):
        raise AccessDenied('Validation scope binding differs')
    reference = {key:payload[key] for key in ('review_id', 'url_scope_ids', 'method_policy_reference', 'restrictions_reviewed')}
    current = prepare(conn, engine, approval['owner_id'], approval['program_id'], approval['plan'], reference)
    if dict(current, validation_binding_sha256=approval['binding_sha256']) != payload:
        raise AccessDenied('Validation scope context changed')
