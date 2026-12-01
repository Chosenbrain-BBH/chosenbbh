"""Trusted tenant bindings for explicitly requested funded model jobs.

No provider/key/tokenizer is selected automatically. Operators supply reviewed
provider objects; public requests reference approved policy IDs only.
"""
from dataclasses import dataclass, field
from types import MappingProxyType
from sqlalchemy import select
from .accounts import AccessDenied
from .database import model_job_requests, research_jobs, model_assisted_jobs, model_egress_approvals
from .jobs import ResearchQueue
from .model_billing import ModelPrices, BudgetedModelProvider
from .model_egress import ModelEgress
from .reasoning import AdvisoryReasoner


@dataclass(frozen=True)
class ProviderBinding:
    owner_id: str
    authorization_id: str
    provider: object = field(repr=False)


class RequestedModelFactory:
    def __init__(self, engine, bindings):
        if not isinstance(bindings, dict) or not 1 <= len(bindings) <= 100:
            raise ValueError('Explicit bounded provider bindings required')
        if any(not isinstance(key, str) or not isinstance(value, ProviderBinding)
                for key, value in bindings.items()):
            raise ValueError('Invalid provider bindings')
        self.engine = engine
        self.bindings = MappingProxyType(dict(bindings))

    def __call__(self, job):
        binding = self.bindings.get(job.get('price_policy_id'))
        if binding is None:
            raise AccessDenied('Requested model configuration unavailable')
        # Supplied job dictionaries cannot select another account/key/policy.
        with self.engine.connect() as conn:
            stored = conn.execute(select(research_jobs, model_job_requests.c.price_policy_id)
                .join(model_job_requests, model_job_requests.c.job_id == research_jobs.c.id)
                .join(model_assisted_jobs, model_assisted_jobs.c.job_id == research_jobs.c.id)
                .where(research_jobs.c.id == job['id'], research_jobs.c.state == 'running',
                    research_jobs.c.lease_token == job['lease_token'],
                    model_assisted_jobs.c.lease_token == job['lease_token'])).mappings().first()
        if (not stored or stored['price_policy_id'] != job['price_policy_id']
                or stored['owner_id'] != binding.owner_id or stored['authorization_id'] != binding.authorization_id
                or job.get('owner_id') != stored['owner_id'] or job.get('authorization_id') != stored['authorization_id']):
            raise AccessDenied('Requested model tenant binding unavailable')
        grant = ResearchQueue(self.engine).check(stored['id'], job['lease_token'])
        provider = binding.provider
        policy = ModelPrices(self.engine).require(stored['price_policy_id'], provider.provider_id,
            provider.model_id, provider.destination_origin)
        with self.engine.connect() as conn:
            authorization = conn.execute(select(model_egress_approvals.c.authorization_id).where(
                model_egress_approvals.c.id == policy['egress_id'])).scalar_one()
        if policy['owner_id'] != binding.owner_id or policy['program_id'] != grant.program_id or authorization != binding.authorization_id:
            raise AccessDenied('Requested model research scope unavailable')
        funded = BudgetedModelProvider(self.engine, provider, price_policy_id=stored['price_policy_id'],
            job_id=stored['id'], lease_token=job['lease_token'])
        if grant.source_language == 'go':
            from .go_reasoning import GoAdvisoryReasoner
            reasoner = GoAdvisoryReasoner
        else:
            reasoner = AdvisoryReasoner
        return reasoner(funded, authorize_dispatch=ModelEgress(self.engine).gate(
            policy['egress_id'], stored['id'], job['lease_token']))
