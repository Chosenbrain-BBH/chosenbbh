"""Private engineering startup snapshot; loading never dispatches a model.

Operators supply reviewed token counters explicitly. Configuration cannot name
Python modules, arbitrary destinations or inline credentials. Neither the file's
activation flag nor a credential grants disclosure or spending permission.
"""
from dataclasses import dataclass, field
import hashlib
import hmac
import json
from sqlalchemy import select
from .accounts import AccessDenied
from .database import users, engineering_attempts
from .engineering import EngineeringDrafts
from .engineering_generation import EngineeringGeneration
from .engineering_openai import EngineeringResponsesProvider, EngineeringCountedResponsesProvider
from .migrations import require_current
from .model_configuration import _uuid
from .openai_provider import read_private_file, load_private_key
from .reasoning import _no_duplicate_keys


@dataclass(frozen=True)
class ReviewedEngineeringCounter:
    reference: str
    count: object = field(repr=False)


@dataclass(frozen=True)
class ConfiguredEngineering:
    engine: object = field(repr=False)
    owner_id: str
    approval_id: str
    repository: str = field(repr=False)
    request_json: str = field(repr=False)
    provider: object = field(repr=False)

    def run_once(self):
        """Worker step: observe durable attempts without replaying provider work.

        The generator still arbitrates concurrent first dispatches atomically.
        Errors propagate; callers must not interpret them as a completed draft.
        """
        require_current(self.engine)
        actor = _owner(self.engine, self.owner_id)
        with self.engine.connect() as conn:
            recorded = conn.execute(select(engineering_attempts.c.id,
                engineering_attempts.c.state, engineering_attempts.c.proposal_id).where(
                engineering_attempts.c.owner_id == actor['id'],
                engineering_attempts.c.approval_id == self.approval_id)).mappings().first()
        if recorded is not None:
            return {'outcome':'already_attempted', 'attempt_id':recorded['id'],
                'state':recorded['state'], 'proposal_id':recorded['proposal_id'],
                'dispatch_performed':False, 'automatic_retry_authorized':False,
                'candidate_execution_authorized':False, 'production_change_authorized':False}
        result = self.generate()
        return {'outcome':'draft_recorded', 'attempt_id':result['attempt_id'],
            'state':'completed', 'proposal_id':result['proposal']['id'],
            'dispatch_performed':True, 'automatic_retry_authorized':False,
            'candidate_execution_authorized':False, 'production_change_authorized':False}

    def generate(self):
        # Reload account authority and revalidate original evidence/Git/funding.
        actor = _owner(self.engine, self.owner_id)
        return EngineeringGeneration(self.engine).generate(actor, self.repository,
            json.loads(self.request_json), self.approval_id, self.provider)


def _owner(engine, owner_id):
    with engine.connect() as conn:
        actor = conn.execute(select(users.c.id, users.c.role).where(users.c.id == owner_id,
            users.c.active.is_(True), users.c.role == 'owner')).mappings().first()
    if actor is None:
        raise AccessDenied('Configured engineering owner unavailable')
    return dict(actor)


def _private_json(path):
    try:
        return json.loads(read_private_file(path, 65536), object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Private engineering configuration or request unavailable') from None


def load_engineering(engine, path, *, counters=None):
    """Validate a live owned binding without network calls or new approvals."""
    require_current(engine)
    return _load_engineering_value(engine, _private_json(path), counters=counters)


def _load_engineering_value(engine, value, *, counters=None):
    """Load the already-read snapshot, without rereading its configuration file."""
    fields = {'version', 'activation_approved', 'owner_id', 'approval_id', 'repository',
        'request_path', 'model', 'key_path', 'key_sha256', 'counter_id', 'pricing',
        'max_input_tokens', 'max_output_tokens'}
    if (not isinstance(value, dict) or type(value.get('version')) is not int
            or value['version'] not in (1, 2, 3)
            or set(value) != (fields if value['version'] == 1 else
                fields-{'counter_id'}|({'timeout_seconds'} if value['version']==3 else set()))
            or value['activation_approved'] is not True):
        raise ValueError('Exact reviewed engineering configuration required')
    for name in ('owner_id', 'approval_id'):
        _uuid(value[name])
    for name in ('repository', 'request_path', 'key_path'):
        if not isinstance(value[name], str) or not 1 <= len(value[name]) <= 4096:
            raise ValueError('Private engineering path reference required')
    options = dict(key_path=value['key_path'], expected_key_sha256=value['key_sha256'],
        pricing=value['pricing'], max_input_tokens=value['max_input_tokens'],
        max_output_tokens=value['max_output_tokens'])
    if value['version']==3:
        if type(value['timeout_seconds']) is not int or not 30<=value['timeout_seconds']<=120:
            raise ValueError('Reviewed bounded engineering startup deadline required')
        options['timeout_seconds']=value['timeout_seconds']
    if value['version'] in (2,3):
        provider = EngineeringCountedResponsesProvider(value['model'], **options)
    else:
        if (not isinstance(counters, dict) or not isinstance(value['counter_id'], str)
                or not 1 <= len(value['counter_id']) <= 200):
            raise ValueError('Explicit reviewed token-counter registry required')
        counter = counters.get(value['counter_id'])
        if not isinstance(counter, ReviewedEngineeringCounter) or not callable(counter.count):
            raise ValueError('Configured engineering token counter unavailable')
        provider = EngineeringResponsesProvider(value['model'], input_token_upper_bound=counter.count,
            token_counter_reference=counter.reference, **options)
    actor = _owner(engine, value['owner_id'])
    request = EngineeringDrafts(engine).verify(actor, value['repository'], _private_json(value['request_path']))
    service = EngineeringGeneration(engine)
    with engine.begin() as conn:
        approval = service._live(conn, actor, value['approval_id'], request, provider)
        maximum = approval['binding']['maximum_microunits']
    from .engineering_generation import EngineeringModelRequest
    request_json = json.dumps(request, sort_keys=True, allow_nan=False)
    # Quote/profile rejection happens before key access. Do not invoke the
    # counter here: preflight does not send source data through callbacks.
    provider.encode(EngineeringModelRequest(request_json, request['request_sha256'], maximum,
        timeout_seconds=provider.timeout_seconds))
    key = load_private_key(value['key_path'])
    if not hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), value['key_sha256']):
        raise ValueError('Configured engineering credential differs from review')
    return ConfiguredEngineering(engine, actor['id'], value['approval_id'], value['repository'], request_json, provider)
