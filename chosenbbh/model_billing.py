"""Reviewed token-rate estimates and conservative funded model dispatch.

No SDK or provider is activated. Rated usage is not a reconciled invoice.
Adapters must bound actual input/output tokens and include all billable usage.
"""
from dataclasses import replace
from datetime import datetime
import time
import uuid
from sqlalchemy import select, update, insert
from .accounts import AccessDenied, audit
from .database import (users, system_controls, operation_controls, spending_budgets as budgets,
    spending_reservations as reservations, model_egress_approvals as egress,
    model_egress_attempts as attempts, repository_authorizations as repositories,
    model_price_policies as prices, model_usage_receipts as receipts, model_funded_attempts as funded,
    model_network_attempts as network_attempts)
from .model_egress import ModelEgress
from .migrations import require_current
from .persistence import conflict_insert
from .reasoning import ModelRequest, ModelResponse, profile_sha256, destination_origin
from .model_profiles import language, profile
from .spending import Spending, text, amount


def rate(value):
    if type(value) is not int or not 0 <= value <= 10**9:
        raise ValueError('Rates must be integer USD microunits per million tokens')


def rated_cost(policy, input_tokens, output_tokens):
    for count in (input_tokens, output_tokens):
        if type(count) is not int or not 0 <= count <= 1000000:
            raise ValueError('Invalid provider-reported billable token count')
    return policy['fixed_microunits'] + sum((count * policy[key] + 999999) // 1000000
        for count, key in ((input_tokens, 'input_microunits_per_million'),
                           (output_tokens, 'output_microunits_per_million')))


class ModelPrices:
    def __init__(self, engine):
        self.engine = engine

    def _locked(self, conn, budget_id, egress_id, *, running):
        candidate = conn.execute(select(budgets).where(budgets.c.id == budget_id)).mappings().first()
        data = conn.execute(select(egress).where(egress.c.id == egress_id)).mappings().first()
        if not candidate or not data or candidate['owner_id'] != data['owner_id']:
            raise AccessDenied('Funding and transfer permission unavailable')
        owner = candidate['owner_id']
        global_lock = update(system_controls).where(system_controls.c.id == 'global')
        if running:
            global_lock = global_lock.where(system_controls.c.emergency_stopped.is_(False))
        if conn.execute(global_lock.values(emergency_stopped=system_controls.c.emergency_stopped)).rowcount != 1:
            raise AccessDenied('Model funding is stopped')
        control = update(operation_controls).where(operation_controls.c.owner_id == owner)
        if running:
            control = control.where(operation_controls.c.paused.is_(False))
        if conn.execute(control.values(paused=operation_controls.c.paused)).rowcount != 1:
            raise AccessDenied('Model funding is paused or unavailable')
        accounts = {owner: ('owner', 'researcher'), candidate['approved_by']: ('owner',), data['approved_by']: ('owner',)}
        for account, roles in sorted(accounts.items()):
            if conn.execute(update(users).where(users.c.id == account, users.c.active.is_(True),
                    users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                raise AccessDenied('Model funding requires active approving accounts')
        repository = conn.execute(update(repositories).where(repositories.c.id == data['authorization_id'],
            repositories.c.owner_id == owner, repositories.c.approved_by == data['approved_by'],
            repositories.c.active.is_(True)).values(active=True).returning(*repositories.c)).mappings().first()
        data = conn.execute(update(egress).where(egress.c.id == egress_id, egress.c.active.is_(True))
            .values(active=True).returning(*egress.c)).mappings().first()
        budget = conn.execute(update(budgets).where(budgets.c.id == budget_id, budgets.c.active.is_(True))
            .values(active=True).returning(*budgets.c)).mappings().first()
        now = int(time.time())
        if (not repository or not data or not budget or repository['expires_at'] <= now
                or data['expires_at'] <= now or budget['expires_at'] <= now
                or data['profile_sha256'] != profile(language(conn, data['authorization_id']))[0]
                or (data['program_id'], data['provider'], data['model']) !=
                   (budget['program_id'], budget['provider'], budget['model']) or budget['currency'] != 'USD'):
            raise AccessDenied('Model funding scope, profile or expiry unavailable')
        return budget, data

    def approve(self, approver_id, *, budget_id, egress_id, input_microunits_per_million,
                output_microunits_per_million, fixed_microunits, pricing_reference, expires_at, request_key):
        require_current(self.engine)
        rate(input_microunits_per_million)
        rate(output_microunits_per_million)
        amount(fixed_microunits, zero=True)
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None or expires_at.timestamp() <= time.time():
            raise ValueError('Price approval expiry must be future and timezone aware')
        fields = dict(budget_id=budget_id, egress_id=egress_id, approved_by=approver_id,
            input_microunits_per_million=input_microunits_per_million,
            output_microunits_per_million=output_microunits_per_million, fixed_microunits=fixed_microunits,
            pricing_reference=text(pricing_reference, 2000), expires_at=int(expires_at.timestamp()),
            profile_sha256=profile_sha256())
        maximum = max(1, rated_cost(fields, ModelRequest.max_input_tokens, ModelRequest.max_output_tokens))
        amount(maximum)
        identifier = str(uuid.uuid4())
        request_key = text(request_key, 200)
        with self.engine.begin() as conn:
            budget, data = self._locked(conn, budget_id, egress_id, running=False)
            fields['profile_sha256'] = data['profile_sha256']
            if (budget['approved_by'] != approver_id or fields['expires_at'] <= int(time.time())
                    or fields['expires_at'] > min(budget['expires_at'], data['expires_at'])
                    or maximum > budget['limit_microunits']):
                raise AccessDenied('Price approval exceeds original funding permission')
            fields['owner_id'] = budget['owner_id']
            conn.execute(conflict_insert(conn, prices).values(id=identifier, request_key=request_key, active=True,
                **fields).on_conflict_do_nothing(index_elements=[prices.c.owner_id, prices.c.request_key]))
            row = conn.execute(select(prices).where(prices.c.owner_id == budget['owner_id'],
                prices.c.request_key == request_key)).mappings().one()
            if not row['active'] or any(row[key] != value for key, value in fields.items()):
                raise AccessDenied('Price approval key cannot change or reactivate terms')
            if row['id'] == identifier:
                audit(conn, approver_id, 'model_price_policy_approved', identifier)
            return row['id']

    def require(self, policy_id, provider, model, origin):
        with self.engine.begin() as conn:
            return self._require(conn, policy_id, provider, model, origin)

    def _require(self, conn, policy_id, provider, model, origin, *, running=True):
        """Same locks/checks inside the job's atomic publication transaction."""
        candidate = conn.execute(select(prices).where(prices.c.id == policy_id)).mappings().first()
        if not candidate:
            raise AccessDenied('Model pricing unavailable')
        budget, data = self._locked(conn, candidate['budget_id'], candidate['egress_id'], running=running)
        row = conn.execute(update(prices).where(prices.c.id == policy_id, prices.c.active.is_(True))
            .values(active=True).returning(*prices.c)).mappings().first()
        if (not row or row['expires_at'] <= int(time.time()) or row['profile_sha256'] != data['profile_sha256']
                or row['approved_by'] != budget['approved_by']
                or row['owner_id'] != budget['owner_id'] or row['budget_id'] != budget['id']
                or row['egress_id'] != data['id']
                or (data['provider'], data['model'], data['destination_origin']) !=
                   (provider, model, destination_origin(origin))):
            raise AccessDenied('Model pricing context unavailable')
        return dict(row, program_id=budget['program_id'])

    def revoke(self, approver_id, policy_id):
        with self.engine.begin() as conn:
            if conn.execute(update(users).where(users.c.id == approver_id, users.c.active.is_(True),
                    users.c.role == 'owner').values(active=True)).rowcount != 1:
                raise AccessDenied('Price revocation requires the active approving owner')
            if conn.execute(update(prices).where(prices.c.id == policy_id, prices.c.approved_by == approver_id)
                    .values(active=False)).rowcount != 1:
                raise AccessDenied('Model pricing unavailable')
            audit(conn, approver_id, 'model_price_policy_revoked', policy_id)

    def history(self, actor):
        if actor['role'] == 'reviewer':
            return {'policies': [], 'usage': [], 'network_attempts': []}
        with self.engine.connect() as conn:
            policies = conn.execute(select(prices).where(prices.c.owner_id == actor['id'])).mappings().all()
            usage = conn.execute(select(receipts).join(prices, prices.c.id == receipts.c.price_policy_id)
                .where(prices.c.owner_id == actor['id']).order_by(receipts.c.created_at.desc()).limit(200)).mappings().all()
            phases = conn.execute(select(network_attempts).join(funded,
                funded.c.egress_attempt_id == network_attempts.c.egress_attempt_id).join(prices,
                prices.c.id == funded.c.price_policy_id).where(prices.c.owner_id == actor['id'])
                .order_by(network_attempts.c.created_at.desc()).limit(200)).mappings().all()
            return {'policies': [dict(row) for row in policies], 'usage': [dict(row) for row in usage],
                'network_attempts': [dict(row) for row in phases],
                'cost_verification': 'usage_rated_estimate_not_invoice_reconciled'}


class BudgetedModelProvider:
    """Trusted adapter wrapper. Settlement precedes advice parsing/publication."""
    def __init__(self, engine, provider, *, price_policy_id, job_id, lease_token):
        self.engine, self.provider = engine, provider
        self.price_policy_id, self.job_id, self.lease_token = price_policy_id, job_id, lease_token
        self.provider_id, self.model_id = provider.provider_id, provider.model_id
        self.destination_origin = destination_origin(provider.destination_origin)
        self.prices, self.spending, self.egress = ModelPrices(engine), Spending(engine), ModelEgress(engine)

    def complete(self, request, *, checkpoint):
        policy = self.prices.require(self.price_policy_id, self.provider_id, self.model_id, self.destination_origin)
        with self.engine.connect() as conn:
            attempt = conn.execute(select(attempts).where(attempts.c.approval_id == policy['egress_id'],
                attempts.c.job_id == self.job_id, attempts.c.lease_token == self.lease_token,
                attempts.c.request_sha256 == request.request_sha256)).mappings().first()
        if not attempt:
            raise AccessDenied('Funded model call requires its persisted transfer reservation')
        with self.engine.connect() as conn:
            if conn.execute(select(funded.c.egress_attempt_id).where(funded.c.egress_attempt_id == attempt['id'])).first():
                raise AccessDenied('Transfer attempt is already bound to funding; do not replay')
        def live():
            checkpoint()
            self.prices.require(self.price_policy_id, self.provider_id, self.model_id, self.destination_origin)
            self.egress.check(attempt['id'], policy['egress_id'], self.job_id, self.lease_token,
                policy['owner_id'], policy['program_id'], self.provider_id, self.model_id, self.destination_origin, request)
        live()
        maximum = max(1, rated_cost(policy, request.max_input_tokens, request.max_output_tokens))
        reservation = self.spending.reserve(policy['owner_id'], policy['budget_id'],
            request_key='model:'+self.job_id+':'+request.request_sha256,
            request_sha256=request.request_sha256, maximum_microunits=maximum)
        # Both transfer identity and spending reservation are unique. A losing
        # speculative insert must handle either constraint without replay.
        with self.engine.begin() as conn:
            bound = conn.execute(conflict_insert(conn, funded).values(egress_attempt_id=attempt['id'],
                reservation_id=reservation, price_policy_id=self.price_policy_id, created_at=int(time.time()))
                .on_conflict_do_nothing().returning(funded.c.egress_attempt_id)).scalar_one_or_none()
        if bound is None:
            # A competing reservation may remain unstarted. Never cancel a shared
            # reservation here: the winning wrapper may be about to start it.
            raise AccessDenied('Transfer attempt cannot acquire another funding binding')
        live()
        self.spending.begin_attempt(policy['owner_id'], reservation)
        def funded_live():
            live()
            with self.engine.connect() as conn:
                held = conn.execute(select(reservations.c.id).where(reservations.c.id == reservation,
                    reservations.c.budget_id == policy['budget_id'], reservations.c.state == 'started',
                    reservations.c.request_sha256 == request.request_sha256)).first()
                if not held:
                    raise AccessDenied('Model spending reservation is no longer started')
        funded_live()
        remote_count = getattr(self.provider, 'requires_remote_count', False)
        if type(remote_count) is not bool:
            raise ValueError('Invalid provider counting mode')
        def before_network_attempt(phase):
            if phase not in {'input_token_count', 'generation'} or phase == 'input_token_count' and not remote_count:
                raise AccessDenied('Unapproved model network phase')
            funded_live()
            with self.engine.begin() as conn:
                if phase == 'generation' and remote_count:
                    counted = conn.execute(select(network_attempts.c.input_tokens).where(
                        network_attempts.c.egress_attempt_id == attempt['id'],
                        network_attempts.c.phase == 'input_token_count')).scalar_one_or_none()
                    if counted is None or counted > request.max_input_tokens:
                        raise AccessDenied('Generation requires a recorded bounded input count')
                inserted = conn.execute(conflict_insert(conn, network_attempts).values(
                    egress_attempt_id=attempt['id'], phase=phase, created_at=int(time.time()))
                    .on_conflict_do_nothing(index_elements=[network_attempts.c.egress_attempt_id,
                        network_attempts.c.phase]).returning(network_attempts.c.phase)).scalar_one_or_none()
                if inserted is None:
                    raise AccessDenied('Model network phase cannot replay')
        def record_input_count(count, digest):
            if (type(count) is not int or not 1 <= count <= 1000000 or not isinstance(digest, str)
                    or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest)):
                raise ValueError('Invalid minimized model input count')
            # Retain a known count even after revocation; this starts no request.
            with self.engine.begin() as conn:
                if conn.execute(update(network_attempts).where(
                        network_attempts.c.egress_attempt_id == attempt['id'],
                        network_attempts.c.phase == 'input_token_count', network_attempts.c.input_tokens.is_(None))
                        .values(input_tokens=count, response_sha256=digest)).rowcount != 1:
                    raise AccessDenied('Input count cannot change or lack its attempted phase')
        if remote_count:
            response = self.provider.complete(request, checkpoint=funded_live,
                before_network_attempt=before_network_attempt, record_input_count=record_input_count)
        else:
            before_network_attempt('generation')
            response = self.provider.complete(request, checkpoint=funded_live)
        # Do not perform a post-response live check until known usage is accounted:
        # revoke/stop must prevent publication, not erase incurred usage estimates.
        def quarantine():
            with self.engine.begin() as conn:
                conn.execute(update(prices).where(prices.c.id == self.price_policy_id).values(active=False))
                audit(conn, policy['owner_id'], 'model_price_policy_quarantined', self.price_policy_id)
        try:
            if (not isinstance(response, ModelResponse) or response.provider_id != self.provider_id
                    or response.model_id != self.model_id or response.request_sha256 != request.request_sha256):
                raise ValueError('Model response identity cannot establish billable usage')
            reference = text(response.receipt_reference, 2000)
            actual = rated_cost(policy, response.input_tokens, response.output_tokens)
            amount(actual, zero=True)
        except ValueError:
            quarantine()
            raise
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            self.spending._settle(conn, policy['owner_id'], reservation, actual_microunits=actual,
                receipt_reference=reference)
            conn.execute(insert(receipts).values(id=identifier, reservation_id=reservation,
                price_policy_id=self.price_policy_id, egress_attempt_id=attempt['id'],
                request_sha256=request.request_sha256, input_tokens=response.input_tokens,
                output_tokens=response.output_tokens, rated_microunits=actual,
                receipt_reference=reference, created_at=int(time.time())))
            audit(conn, policy['owner_id'], 'model_usage_estimate_recorded', identifier)
        if response.input_tokens > request.max_input_tokens or response.output_tokens > request.max_output_tokens:
            quarantine()
            raise ValueError('Provider-reported use exceeds approved token limits')
        live()
        metadata = {'reservation_id': reservation, 'price_policy_id': self.price_policy_id,
            'receipt_id': identifier, 'rated_microunits': actual, 'currency': 'USD',
            'verification': 'usage_rated_estimate_not_invoice_reconciled'}
        return replace(response, cost_metadata=metadata)
