"""Current HackerOne inventory provenance for a separately approved delivery.

This establishes advertised scope eligibility, never API or testing permission.
Those permissions remain explicit in the reviewed finding and delivery grant.
"""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import opportunity_reviews, opportunity_review_heads, discovery_approvals
from .opportunity_review import OpportunityReview
from .opportunities import _integrity
from .discovery_access import _digest, _now_ms, _binding, _configuration


def require_inventory(conn, engine, actor, payload, metadata):
    program_id = payload['program_id']
    if program_id != metadata['platform_program_id']:
        raise AccessDenied('Delivery program differs from reviewed finding')
    service = OpportunityReview(engine)
    service._actor(conn, actor)
    row = conn.execute(select(opportunity_reviews).join(opportunity_review_heads,
        opportunity_review_heads.c.review_id == opportunity_reviews.c.id).where(
        opportunity_reviews.c.owner_id == actor['id'],
        opportunity_reviews.c.platform_id == program_id,
        opportunity_review_heads.c.owner_id == actor['id'],
        opportunity_review_heads.c.platform_id == program_id)).mappings().first()
    if row is None:
        raise AccessDenied('Current owned program review required for live delivery')
    row = _integrity(dict(row))
    review = row['payload']
    if (not row['active'] or review['decision'] != 'consider_for_planning'
            or review['policy_and_restrictions_reviewed'] is not True
            or review['expires_at'] <= _now_ms(conn)//1000):
        raise AccessDenied('Current program review is held or expired')
    program = service.inventory._program(conn, actor['id'], program_id)
    snapshot = service._snapshot(conn, actor, program_id, program['snapshot_id'])
    context = service._context(conn, actor, program_id, snapshot)
    source = conn.execute(select(discovery_approvals).where(
        discovery_approvals.c.id == snapshot['payload']['approval_id'],
        discovery_approvals.c.owner_id == actor['id'])).mappings().first()
    if source is None or not source['active']:
        raise AccessDenied('Delivery inventory credential provenance unavailable')
    _configuration(source['configuration'])
    source_binding = _binding(source['owner_id'],source['approved_by'],source['configuration'],source['expires_at'])
    if (source_binding != source['binding_sha256']
            or source_binding != snapshot['payload']['approval_binding_sha256']
            or source['configuration']['credential_identifier_sha256'] != metadata['credential_identifier_sha256']):
        raise AccessDenied('Delivery inventory belongs to a different credential identity')
    scope_id = str(metadata['structured_scope_id'])
    if (not context['current'] or not context['recent']
            or context['sha256'] != review['inventory_context_sha256']
            or snapshot['payload']['program']['handle'] != metadata['team_handle']
            or scope_id not in review['scope_ids']):
        raise AccessDenied('Delivery inventory or selected program scope differs')
    scopes = [s for s in context['scopes'] if s['platform_id'] == scope_id]
    if len(scopes) != 1:
        raise AccessDenied('Exact advertised delivery scope unavailable')
    scope = scopes[0]
    rules=review.get('scope_rules')
    if rules is not None:
        from .hackerone_scope_matching import require_asset
        require_asset(payload['asset'],scope_id,context['scopes'],rules,review['scope_ids'])
    if (scope['eligible_for_submission'] is not True
            or rules is None and (scope['asset_type'] != 'URL' or scope['asset_identifier'] != payload['asset'])
            or review['selected_scope_sha256'].get(scope_id) != _digest(scope)):
        raise AccessDenied('Delivery asset differs from reviewed eligible URL scope')
    return {'version':'hackerone-delivery-inventory-binding-v1',
        'review_id':row['id'], 'review_payload_sha256':row['payload_sha256'], 'inventory_context_sha256':context['sha256'],
        'scope_sha256':_digest(scope), 'credential_identifier_sha256':metadata['credential_identifier_sha256'], 'program_platform_id':program_id,
        'structured_scope_id':scope_id, 'scope_asset':payload['asset']}
