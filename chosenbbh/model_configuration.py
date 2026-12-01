"""Owner-reviewed local model worker configuration; no HTTP credential input.

Configuration validation performs database/private-file reads, not network calls.
Only the fixed counted Responses adapter can be selected by this format.
"""
import hashlib
import json
from pathlib import Path
import uuid
import re
from sqlalchemy import select
from .accounts import AccessDenied
from .database import model_egress_approvals
from .migrations import require_current
from .model_billing import ModelPrices
from .model_dispatch import ProviderBinding, RequestedModelFactory
from .openai_provider import (
    CountedResponsesProvider, DAYBREAK_BLUE_MODEL, DAYBREAK_BLUE_PROGRAM,
    ORIGIN, read_private_file, load_private_key,
)
from .reasoning import _no_duplicate_keys


def _uuid(value):
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise ValueError('Invalid model configuration reference') from None
    return value


def load_model_factory(engine, path):
    """Load one immutable reviewed snapshot; revalidate live grants at dispatch."""
    require_current(engine)
    try:
        value = json.loads(read_private_file(path, 65536), object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Private model configuration unavailable') from None
    if (not isinstance(value, dict) or set(value) != {'version', 'activation_approved', 'bindings'}
            or type(value['version']) is not int or value['version'] != 1
            or value['activation_approved'] is not True or not isinstance(value['bindings'], list)
            or not 1 <= len(value['bindings']) <= 100):
        raise ValueError('Exact reviewed model configuration required')
    fields = {'owner_id', 'approved_by', 'authorization_id', 'price_policy_id', 'model', 'key_path'}
    bindings, credential_owners = {}, {}
    prices = ModelPrices(engine)
    for item in value['bindings']:
        if not isinstance(item, dict):
            raise ValueError('Exact tenant binding fields required; no inline keys or endpoints')
        daybreak = item.get('model') == DAYBREAK_BLUE_MODEL
        expected_fields = fields | {'cyber_access_program'} if daybreak else fields
        if set(item) != expected_fields or daybreak and item['cyber_access_program'] != DAYBREAK_BLUE_PROGRAM:
            raise ValueError('Exact tenant binding fields required; no inline keys or endpoints')
        for field in ('owner_id', 'approved_by', 'authorization_id', 'price_policy_id'):
            _uuid(item[field])
        if (not isinstance(item['model'], str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,199}', item['model'])
                or not isinstance(item['key_path'], str) or not 1 <= len(item['key_path']) <= 4096):
            raise ValueError('Invalid model or private key reference')
        if item['price_policy_id'] in bindings:
            raise ValueError('Duplicate model policy binding')
        with engine.begin() as conn:
            # Review is possible while paused/stopped, but never with inactive,
            # expired, mismatched or incompatible underlying permission.
            policy = prices._require(conn, item['price_policy_id'], 'openai', item['model'], ORIGIN, running=False)
            authorization = conn.execute(select(model_egress_approvals.c.authorization_id).where(
                model_egress_approvals.c.id == policy['egress_id'])).scalar_one()
        if (policy['owner_id'] != item['owner_id'] or policy['approved_by'] != item['approved_by']
                or authorization != item['authorization_id']):
            raise AccessDenied('Configured model tenant/approver unavailable')
        key = load_private_key(Path(item['key_path']))
        fingerprint = hashlib.sha256(key.encode()).hexdigest()
        previous = credential_owners.get(fingerprint)
        if previous is not None and previous != item['owner_id']:
            raise ValueError('A provider credential cannot be shared implicitly across tenants')
        credential_owners[fingerprint] = item['owner_id']
        provider = CountedResponsesProvider(item['model'], key_path=item['key_path'],
            expected_key_sha256=fingerprint,
            cyber_access_program=item['cyber_access_program'] if daybreak else None)
        bindings[item['price_policy_id']] = ProviderBinding(item['owner_id'], item['authorization_id'], provider)
    return RequestedModelFactory(engine, bindings)
