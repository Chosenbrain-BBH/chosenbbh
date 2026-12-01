"""Trusted local engineering consent provisioning; no provider dispatch."""
from datetime import datetime
import json
import time
from sqlalchemy import select
from .accounts import AccessDenied
from .database import spending_budgets
from .engineering_configuration import _owner, _private_json
from .engineering_generation import EngineeringGeneration, EngineeringModelRequest
from .engineering import EngineeringDrafts
from .engineering_openai import EngineeringResponsesProvider, EngineeringCountedResponsesProvider
from .improvements import digest
from .model_billing import rated_cost


def _review(engine, grant_path, *, approval_required, expected_owner_id=None):
    expected_actor = _owner(engine, expected_owner_id) if expected_owner_id is not None else None
    value = _private_json(grant_path)
    fields = {'version', 'owner_id', 'repository', 'request_path', 'budget_id',
        'provider', 'model', 'destination', 'policy_reference', 'maximum_microunits',
        'expires_at', 'provider_profile', 'source_transfer_and_draft_retention_approved'}
    if (not isinstance(value, dict) or set(value) != fields
            or type(value['version']) is not int or value['version'] != 1
            or type(value['source_transfer_and_draft_retention_approved']) is not bool
            or approval_required and value['source_transfer_and_draft_retention_approved'] is not True
            or not isinstance(value['provider_profile'], dict) or not value['provider_profile']):
        raise ValueError('Exact reviewed private engineering grant required')
    if expected_actor is not None and value['owner_id'] != expected_actor['id']:
        raise AccessDenied('Owned engineering consent unavailable')
    actor = expected_actor or _owner(engine, value['owner_id'])
    request = EngineeringDrafts(engine).verify(actor, value['repository'], _private_json(value['request_path']))
    profile = value['provider_profile']
    # Only implemented, reviewed adapter contracts are provisionable here.
    # The internal generation interface remains provider independent.
    if value['provider'] != 'openai':
        raise ValueError('Reviewed operator engineering adapter unavailable')
    def no_counter(*args):
        raise AssertionError('Consent review must not invoke a token counter')
    options = dict(key_path='/unused-engineering-review-key', pricing=profile.get('pricing'),
        max_input_tokens=profile.get('max_input_tokens'), max_output_tokens=profile.get('max_output_tokens'),
        expected_key_sha256=profile.get('credential_sha256'),
        timeout_seconds=profile.get('timeout_seconds'))
    if profile.get('version') == 'engineering-openai-counted-responses-v1':
        provider = EngineeringCountedResponsesProvider(value['model'], **options)
    elif profile.get('version') == 'engineering-openai-responses-v1':
        provider = EngineeringResponsesProvider(value['model'], input_token_upper_bound=no_counter,
            token_counter_reference=profile.get('token_counter_reference'), **options)
    else:
        raise ValueError('Reviewed operator engineering profile unavailable')
    if digest(profile) != digest(provider.approval_profile) or value['destination'] != provider.destination_origin:
        raise ValueError('Engineering profile differs from the supported reviewed adapter')
    provider.encode(EngineeringModelRequest(json.dumps(request, sort_keys=True, allow_nan=False),
        request['request_sha256'], value['maximum_microunits'], timeout_seconds=provider.timeout_seconds))
    return value, actor, request, provider


def review_engineering(engine, grant_path, *, expected_owner_id=None):
    """Inspect a proposed disclosure without recording consent or exposing bodies."""
    value, actor, request, provider = _review(engine, grant_path, approval_required=False, expected_owner_id=expected_owner_id)
    service = EngineeringGeneration(engine)
    now = int(time.time())
    with engine.connect() as conn:
        service.drafts.proposals._active(conn, actor)
        source = service.drafts.proposals._source(conn, actor, request['source_record_id'],
            expected_sha256=request['source_sha256'])
        budget = conn.execute(select(spending_budgets).where(
            spending_budgets.c.id == value['budget_id'], spending_budgets.c.owner_id == actor['id'],
            spending_budgets.c.approved_by == actor['id'], spending_budgets.c.program_id == source['program_id'],
            spending_budgets.c.provider == value['provider'], spending_budgets.c.model == value['model'])).mappings().first()
        if budget is None:
            raise AccessDenied('Owned engineering review budget unavailable')
        remaining = max(0, budget['limit_microunits']-budget['spent_microunits']-budget['held_microunits'])
        funding = {'observed_at':now,
            'state':'revoked' if not budget['active'] else 'expired' if budget['expires_at'] <= now else 'active',
            'expires_at':budget['expires_at'], 'limit_microunits':budget['limit_microunits'],
            'spent_microunits':budget['spent_microunits'], 'held_microunits':budget['held_microunits'],
            'remaining_microunits':remaining,
            'proposed_cap_fits_remaining':value['maximum_microunits'] <= remaining}
    return {'version':'engineering-consent-preview-v1',
        'review_sha256':digest({'grant':value, 'request_sha256':request['request_sha256']}),
        'owner_id':actor['id'],
        'source_record_id':request['source_record_id'], 'request_sha256':request['request_sha256'],
        'source_sha256':request['source_sha256'], 'baseline_commit':request['baseline_commit'],
        'files':[{'path':row['path'], 'expected_sha256':row['expected_sha256']} for row in request['files']],
        'provider':value['provider'], 'model':value['model'], 'destination_origin':provider.destination_origin,
        'expires_at':value['expires_at'], 'policy_reference':value['policy_reference'],
        'provider_profile_sha256':digest(provider.approval_profile), 'budget_id':value['budget_id'],
        'maximum_microunits':value['maximum_microunits'],
        'bounded_quote_microunits':rated_cost(provider.pricing, provider.max_input_tokens, provider.max_output_tokens),
        'currency':'USD', 'unit':'microunits', 'budget_validation_performed':False,
        'budget_scope_verified':True, 'funding_snapshot':funding,
        'permission_created':False, 'dispatch_started':False,
        'candidate_execution_authorized':False, 'production_change_authorized':False}


def approve_engineering(engine, grant_path, request_key, *, review_sha256, expected_owner_id=None, owner_consent=False):
    if type(owner_consent) is not bool or owner_consent and expected_owner_id is None:
        raise ValueError('Explicit authenticated owner consent required')
    value, actor, request, provider = _review(engine, grant_path,
        approval_required=not owner_consent, expected_owner_id=expected_owner_id)
    if (not isinstance(review_sha256, str) or review_sha256 !=
            digest({'grant':value, 'request_sha256':request['request_sha256']})):
        raise ValueError('Engineering grant or request changed since review')
    approval = EngineeringGeneration(engine).approve(actor, value['repository'], request,
        budget_id=value['budget_id'], provider=value['provider'], model=value['model'],
        destination=value['destination'], policy_reference=value['policy_reference'],
        maximum_microunits=value['maximum_microunits'],
        expires_at=datetime.fromisoformat(value['expires_at']), request_key=request_key,
        provider_profile=value['provider_profile'])
    return {'approval_id':approval, 'dispatch_started':False,
        'candidate_execution_authorized':False, 'production_change_authorized':False}


def engineering_status(engine, owner_id):
    """Return the same bounded private metadata projection used by the owner API."""
    return EngineeringGeneration(engine).summary(_owner(engine, owner_id))


def revoke_engineering(engine, owner_id, approval_id):
    """Withdraw owned permission without requesting or replaying generation."""
    EngineeringGeneration(engine).revoke(_owner(engine, owner_id), approval_id)
    return {'approval_id':approval_id, 'active':False, 'dispatch_started':False}
