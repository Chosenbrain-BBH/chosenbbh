"""One-use, explicitly permitted and budgeted engineering provider dispatch.

Trusted operators supply a reviewed provider adapter. No provider, key, paid
service or permission is selected automatically. Adapters must invoke the
checkpoint immediately before every possible data transfer, enforce the request
bounds, and report charges accurately. This module never executes candidate code.
"""
from dataclasses import dataclass
from datetime import datetime
import json
import re
import time
import uuid
from sqlalchemy import select, update
from .accounts import AccessDenied, audit
from .database import (engineering_approvals as approvals, engineering_attempts as attempts,
    spending_reservations as reservations, spending_budgets as budgets)
from .engineering import EngineeringDrafts, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES
from .improvements import digest
from .migrations import require_current
from .persistence import conflict_insert
from .reasoning import destination_origin
from .spending import Spending, amount, text

VERSION = 'permitted-engineering-generation-v1'


def profile_digest(profile):
    if profile is None:
        return None
    if not isinstance(profile, dict) or not profile:
        raise ValueError('Explicit engineering provider profile required')
    encoded = json.dumps(profile, sort_keys=True, allow_nan=False).encode()
    if len(encoded) > 8192:
        raise ValueError('Engineering provider profile exceeds limit')
    return digest(profile)


@dataclass(frozen=True)
class EngineeringModelRequest:
    request_json: str
    request_sha256: str
    maximum_microunits: int
    max_input_bytes: int = MAX_REQUEST_BYTES
    max_output_bytes: int = MAX_RESPONSE_BYTES
    timeout_seconds: int = 30


@dataclass(frozen=True)
class EngineeringModelReply:
    text: str
    charged_microunits: int
    receipt_reference: str


class EngineeringGeneration:
    def __init__(self, engine):
        self.engine = engine
        self.drafts = EngineeringDrafts(engine)
        self.spending = Spending(engine)

    def approve(self, actor, repository, request, *, budget_id, provider, model, destination,
            policy_reference, maximum_microunits, expires_at, request_key, provider_profile=None):
        """Explicit owner consent for exact code/evidence transfer and retention."""
        require_current(self.engine)
        request = self.drafts.verify(actor, repository, request)
        amount(maximum_microunits)
        if (not isinstance(expires_at, datetime) or expires_at.tzinfo is None
                or not int(time.time()) < int(expires_at.timestamp()) <= 2147483647):
            raise ValueError('Future timezone-aware engineering consent expiry required')
        binding = {'version':VERSION, 'request_sha256':request['request_sha256'],
            'source_sha256':request['source_sha256'], 'baseline_commit':request['baseline_commit'],
            'provider':text(provider, 100), 'model':text(model, 200),
            'destination_origin':destination_origin(destination),
            'policy_reference':text(policy_reference, 2000), 'maximum_microunits':maximum_microunits,
            'purpose':'engineering_code_and_evidence_transfer_and_draft_retention',
            'candidate_execution_authorized':False, 'production_change_authorized':False}
        if provider_profile is not None:
            binding['provider_profile_sha256'] = profile_digest(provider_profile)
            # Store the reviewed non-secret profile for later accounting review.
            binding['provider_profile'] = json.loads(json.dumps(provider_profile, allow_nan=False))
        request_key = text(request_key, 200)
        identifier = str(uuid.uuid4())
        expires = int(expires_at.timestamp())
        with self.engine.begin() as conn:
            budget = self.spending._live(conn, actor['id'], budget_id)
            self.drafts.proposals._active(conn, actor)
            source = self.drafts.proposals._source(conn, actor, request['source_record_id'],
                expected_sha256=request['source_sha256'])
            if (budget['approved_by'] != actor['id'] or budget['program_id'] != source['program_id']
                    or (budget['provider'], budget['model']) != (binding['provider'], binding['model'])
                    or expires > budget['expires_at'] or maximum_microunits > budget['limit_microunits']):
                raise AccessDenied('Engineering consent exceeds original owned funding scope')
            created = conn.execute(conflict_insert(conn, approvals).values(id=identifier, owner_id=actor['id'],
                source_record_id=source['id'], budget_id=budget_id, request_key=request_key, binding=binding,
                active=True, expires_at=expires, created_at=int(time.time())).on_conflict_do_nothing(
                    index_elements=[approvals.c.owner_id, approvals.c.request_key]).returning(approvals.c.id)).scalar_one_or_none()
            row = conn.execute(select(approvals).where(approvals.c.owner_id == actor['id'],
                approvals.c.request_key == request_key)).mappings().one()
            if (not row['active'] or row['budget_id'] != budget_id or row['source_record_id'] != source['id']
                    or row['expires_at'] != expires or digest(row['binding']) != digest(binding)):
                raise AccessDenied('Engineering consent key cannot change or reactivate permission')
            if created:
                audit(conn, actor['id'], 'engineering_generation_approved', row['id'])
            return row['id']

    def _live(self, conn, actor, approval_id, request, provider):
        candidate = conn.execute(select(approvals).where(approvals.c.id == approval_id,
            approvals.c.owner_id == actor['id'])).mappings().first()
        if not candidate:
            raise AccessDenied('Owned engineering consent unavailable')
        budget = self.spending._live(conn, actor['id'], candidate['budget_id'])
        self.drafts.proposals._active(conn, actor)
        row = conn.execute(update(approvals).where(approvals.c.id == approval_id,
            approvals.c.active.is_(True)).values(active=True).returning(*approvals.c)).mappings().first()
        if not row or row['expires_at'] <= int(time.time()):
            raise AccessDenied('Engineering consent expired or revoked')
        binding = row['binding']
        source = self.drafts.proposals._source(conn, actor, row['source_record_id'],
            expected_sha256=binding['source_sha256'])
        if (binding['version'] != VERSION or binding['purpose'] != 'engineering_code_and_evidence_transfer_and_draft_retention'
                or binding['candidate_execution_authorized'] is not False or binding['production_change_authorized'] is not False
                or binding['request_sha256'] != request['request_sha256']
                or row['source_record_id'] != request['source_record_id']
                or binding['source_sha256'] != request['source_sha256']
                or binding['baseline_commit'] != request['baseline_commit']
                or budget['approved_by'] != actor['id'] or budget['program_id'] != source['program_id']
                or (budget['provider'], budget['model']) != (binding['provider'], binding['model'])
                or (provider.provider_id, provider.model_id, destination_origin(provider.destination_origin)) !=
                    (binding['provider'], binding['model'], binding['destination_origin'])
                or binding.get('provider_profile_sha256') != profile_digest(getattr(provider, 'approval_profile', None))
                or binding.get('provider_profile_sha256') != profile_digest(binding.get('provider_profile'))
                or row['expires_at'] > budget['expires_at']):
            raise AccessDenied('Engineering source, provider or funding binding changed')
        return row

    def generate(self, actor, repository, request, approval_id, provider):
        """Dispatch once, settle charges, then publish a gated proposal and bundle."""
        require_current(self.engine)
        request = self.drafts.verify(actor, repository, request)
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            approval = self._live(conn, actor, approval_id, request, provider)
            if conn.execute(select(attempts.c.id).where(attempts.c.approval_id == approval_id)).first():
                raise AccessDenied('Engineering dispatch already recorded; automatic replay forbidden')
            binding = approval['binding']
            reservation = self.spending._reserve(conn, actor['id'], approval['budget_id'],
                request_key='engineering:'+identifier, request_sha256=request['request_sha256'],
                maximum_microunits=binding['maximum_microunits'])
            created = conn.execute(conflict_insert(conn, attempts).values(id=identifier, approval_id=approval_id,
                owner_id=actor['id'], reservation_id=reservation, state='reserved',
                created_at=int(time.time())).on_conflict_do_nothing(
                    index_elements=[attempts.c.approval_id]).returning(attempts.c.id)).scalar_one_or_none()
            if not created:
                raise AccessDenied('Engineering dispatch already recorded; automatic replay forbidden')
            audit(conn, actor['id'], 'engineering_generation_reserved', identifier)

        def gate(conn):
            self._live(conn, actor, approval_id, request, provider)
            attempt = conn.execute(select(attempts).where(attempts.c.id == identifier,
                attempts.c.owner_id == actor['id'], attempts.c.state == 'dispatched')).mappings().first()
            if not attempt or attempt['reservation_id'] != reservation:
                raise AccessDenied('Engineering attempt is held or unavailable')

        def checkpoint():
            self.drafts.verify(actor, repository, request)
            with self.engine.begin() as conn:
                gate(conn)

        def before_network_attempt(phase):
            if phase not in ('input_token_count', 'generation'):
                raise ValueError('Exact engineering provider phase required')
            self.drafts.verify(actor, repository, request)
            with self.engine.begin() as conn:
                gate(conn)
                row = conn.execute(select(attempts.c.result).where(
                    attempts.c.id == identifier).with_for_update()).scalar_one()
                progress = dict(row or {})
                phases = list(progress.get('network_phases', []))
                expected = 'input_token_count' if not phases else 'generation'
                if (phase != expected or len(phases) >= 2
                        or phase == 'generation' and 'input_tokens' not in progress):
                    raise AccessDenied('Engineering network phase already used or unavailable')
                progress['network_phases'] = phases + [phase]
                conn.execute(update(attempts).where(attempts.c.id == identifier).values(result=progress))
                audit(conn, actor['id'], 'engineering_'+phase+'_attempted', identifier)

        def record_input_count(count, receipt_sha256):
            if (type(count) is not int or not 1 <= count <= 1000000
                    or not isinstance(receipt_sha256, str)
                    or re.fullmatch('[0-9a-f]{64}', receipt_sha256) is None):
                raise ValueError('Exact engineering input-count receipt required')
            with self.engine.begin() as conn:
                gate(conn)
                progress = dict(conn.execute(select(attempts.c.result).where(
                    attempts.c.id == identifier).with_for_update()).scalar_one() or {})
                if progress.get('network_phases') != ['input_token_count'] or 'input_tokens' in progress:
                    raise AccessDenied('Engineering input count already recorded or unavailable')
                progress.update(input_tokens=count, input_count_receipt_sha256=receipt_sha256)
                conn.execute(update(attempts).where(attempts.c.id == identifier).values(result=progress))
                audit(conn, actor['id'], 'engineering_input_count_recorded', identifier)

        try:
            self.spending.begin_attempt(actor['id'], reservation)
            with self.engine.begin() as conn:
                self._live(conn, actor, approval_id, request, provider)
                if conn.execute(update(attempts).where(attempts.c.id == identifier,
                        attempts.c.state == 'reserved').values(state='dispatched')).rowcount != 1:
                    raise AccessDenied('Engineering dispatch unavailable')
            checkpoint()
            provider_request = EngineeringModelRequest(
                json.dumps(request, sort_keys=True, allow_nan=False), request['request_sha256'],
                binding['maximum_microunits'])
            if hasattr(provider,'timeout_seconds'):
                timeout=provider.timeout_seconds
                if type(timeout) is not int or not 30<=timeout<=120:
                    raise ValueError('Reviewed bounded provider deadline required')
                provider_request=EngineeringModelRequest(provider_request.request_json,
                    provider_request.request_sha256,provider_request.maximum_microunits,
                    timeout_seconds=timeout)
            if getattr(provider, 'requires_remote_count', False):
                reply = provider.complete(provider_request, checkpoint=checkpoint,
                    before_network_attempt=before_network_attempt, record_input_count=record_input_count)
            else:
                reply = provider.complete(provider_request, checkpoint=checkpoint)
            if not isinstance(reply, EngineeringModelReply):
                raise ValueError('Typed engineering provider reply required')
            # Record known charges even if consent expired/revoked during I/O.
            self.spending.settle(actor['id'], reservation, actual_microunits=reply.charged_microunits,
                receipt_reference=reply.receipt_reference)
            if reply.charged_microunits > binding['maximum_microunits']:
                raise AccessDenied('Engineering provider exceeded approved call maximum')
            checkpoint()
            def complete(conn, proposal, bundle):
                # Commit generated files and the proposal/action/audit together.
                # Known provider charges remain in their earlier settlement.
                gate(conn)
                progress = dict(conn.execute(select(attempts.c.result).where(
                    attempts.c.id == identifier).with_for_update()).scalar_one() or {})
                progress.update(bundle=bundle, request_sha256=request['request_sha256'],
                    charge_verification='adapter_reported_not_invoice_reconciled',
                    candidate_execution_authorized=False, production_change_authorized=False)
                changed = conn.execute(update(attempts).where(attempts.c.id == identifier,
                    attempts.c.state == 'dispatched', attempts.c.reservation_id == reservation).values(
                    state='completed', proposal_id=proposal['id'], result=progress,
                    finished_at=int(time.time())))
                if changed.rowcount != 1:
                    raise AccessDenied('Engineering completion unavailable')
                audit(conn, actor['id'], 'engineering_generation_completed', identifier)
            result = self.drafts.accept(actor, repository, request, reply.text,
                'engineering:'+identifier, publication_gate=gate, publication_complete=complete)
            return dict(result, attempt_id=identifier)
        except Exception:
            with self.engine.begin() as conn:
                progress = dict(conn.execute(select(attempts.c.result).where(
                    attempts.c.id == identifier).with_for_update()).scalar_one() or {})
                progress.update(error_code='generation_failed_or_uncertain', automatic_retry_authorized=False)
                changed = conn.execute(update(attempts).where(attempts.c.id == identifier,
                    attempts.c.state.in_(['preparing', 'reserved', 'dispatched'])).values(state='failed_or_uncertain',
                        result=progress,
                        finished_at=int(time.time())))
                if changed.rowcount:
                    audit(conn, actor['id'], 'engineering_generation_failed_or_uncertain', identifier)
                elif conn.execute(select(attempts.c.state).where(attempts.c.id == identifier,
                        attempts.c.owner_id == actor['id'])).scalar_one_or_none() == 'completed':
                    audit(conn, actor['id'], 'engineering_generation_result_delivery_failed', identifier)
            raise

    def revoke(self, actor, approval_id):
        with self.engine.begin() as conn:
            self.drafts.proposals._active(conn, actor, lock=True)
            if conn.execute(update(approvals).where(approvals.c.id == approval_id,
                    approvals.c.owner_id == actor['id']).values(active=False)).rowcount != 1:
                raise AccessDenied('Owned engineering consent unavailable')
            audit(conn, actor['id'], 'engineering_generation_revoked', approval_id)

    def history(self, actor, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded engineering history required')
        with self.engine.connect() as conn:
            self.drafts.proposals._active(conn, actor)
            return {'approvals':[dict(row) for row in conn.execute(select(approvals).where(
                approvals.c.owner_id == actor['id']).order_by(approvals.c.created_at.desc()).limit(limit)).mappings()],
                'attempts':[dict(row) for row in conn.execute(select(attempts).where(
                attempts.c.owner_id == actor['id']).order_by(attempts.c.created_at.desc()).limit(limit)).mappings()]}

    def summary(self, actor, limit=50):
        """Owner control facts without source bundles, credentials or raw receipts."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded engineering summary required')
        now = int(time.time())
        with self.engine.connect() as conn:
            self.drafts.proposals._active(conn, actor)
            permissions = []
            for row in conn.execute(select(approvals).where(approvals.c.owner_id == actor['id'])
                    .order_by(approvals.c.created_at.desc(), approvals.c.id).limit(limit)).mappings():
                binding = row['binding']
                permissions.append({'id':row['id'], 'source_record_id':row['source_record_id'],
                    'state':'revoked' if not row['active'] else 'expired' if row['expires_at'] <= now else 'active',
                    'expires_at':row['expires_at'], 'created_at':row['created_at'],
                    'provider':binding['provider'], 'model':binding['model'],
                    'destination_origin':binding['destination_origin'],
                    'maximum_microunits':binding['maximum_microunits'],
                    'profile_bound':binding.get('provider_profile_sha256') is not None})
            query = select(attempts.c.id, attempts.c.approval_id, attempts.c.proposal_id,
                attempts.c.state, attempts.c.created_at, attempts.c.finished_at,
                reservations.c.state.label('accounting_state'), reservations.c.maximum_microunits,
                reservations.c.actual_microunits).select_from(attempts.outerjoin(reservations,
                    reservations.c.id == attempts.c.reservation_id).outerjoin(budgets,
                    budgets.c.id == reservations.c.budget_id)).where(attempts.c.owner_id == actor['id'],
                    (budgets.c.owner_id == actor['id']) | (attempts.c.reservation_id.is_(None)))
            runs = [dict(row) for row in conn.execute(query.order_by(attempts.c.created_at.desc(),
                attempts.c.id).limit(limit)).mappings()]
            return {'version':'engineering-control-summary-v1', 'observed_at':now,
                'approvals':permissions, 'attempts':runs, 'currency':'USD', 'unit':'microunits',
                'cost_verification':'adapter_reported_or_rated_not_invoice_reconciled',
                'permission_state_is_dispatch_eligibility':False,
                'candidate_execution_authorized':False, 'production_change_authorized':False}


def hold_after_restore(conn):
    conn.execute(update(approvals).values(active=False))
    conn.execute(update(attempts).where(attempts.c.state.in_(['preparing', 'reserved', 'dispatched']))
        .values(state='held_after_restore'))
