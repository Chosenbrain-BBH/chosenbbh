"""Private human financial-source assessments, never automatic ledger postings.

Reviews bind one exact retained observation and its consent/provenance. Human
attestations remain distinguishable from independently verified bank/account data.
No network, currency conversion, totals, spending or submission occurs here.
"""
import re
import uuid
from sqlalchemy import select, insert, update, delete, or_
from .accounts import AccessDenied, audit
from .database import (users, system_controls, operation_controls,
    discovery_approvals as approvals, financial_collections as collections,
    financial_source_reviews as reviews, financial_source_review_heads as heads)
from .discovery_access import _digest, _key, _sha, _now_ms
from .financial_observations import FinancialObservations
from .migrations import require_current

VERSION = 'human-financial-source-review-v1'
DECISIONS = {'award_confirmed_by_user', 'payment_received_by_user', 'excluded', 'needs_context'}
STATES = {'reviewed', 'superseded', 'revoked', 'expired', 'held_after_restore'}
IMMUTABLE = ('id', 'owner_id', 'run_id', 'approval_id', 'approval_binding_sha256',
    'source_payload_sha256', 'object_sha256', 'account_scope_sha256', 'resource', 'object_identity',
    'request_key', 'input_sha256', 'payload_sha256', 'created_at', 'expires_at')


def _reference(value):
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError()
    except (ValueError, AttributeError, TypeError):
        raise ValueError('Canonical financial source/review reference required') from None
    return value


def _identity(resource, observation):
    value = observation['platform_id'] if resource == 'earnings' else observation['reference_sha256']
    if value is None:
        raise AccessDenied('Stable financial observation identity required')
    return value


def _inputs(*, run_id, object_sha256, decision, currency, account_ownership_reviewed,
            recipient_amount_reviewed, receipt_reviewed, evidence_sha256, rationale,
            retention_seconds, audit_metadata_retention_approved, expected_current_review):
    _reference(run_id); _sha(object_sha256)
    if expected_current_review is not None:
        _reference(expected_current_review)
    if not isinstance(decision,str):
        raise ValueError('Financial decision required')
    positive = decision in {'award_confirmed_by_user', 'payment_received_by_user'}
    if (decision not in DECISIONS or type(retention_seconds) is not int
            or not 3600 <= retention_seconds <= 30*86400 or audit_metadata_retention_approved is not True
            or not isinstance(rationale, str) or not 1 <= len(rationale.strip()) <= 2000
            or any(ord(c) < 32 and c not in '\n\t' for c in rationale) or '\x7f' in rationale
            or any(type(v) is not bool for v in (account_ownership_reviewed, recipient_amount_reviewed, receipt_reviewed))):
        raise ValueError('Complete bounded financial-source review required')
    if positive:
        if (not isinstance(currency, str) or not re.fullmatch('[A-Z]{3}', currency)
                or not account_ownership_reviewed or not recipient_amount_reviewed
                or receipt_reviewed != (decision == 'payment_received_by_user')):
            raise ValueError('Separate ownership, recipient amount, currency and receipt review required')
        _sha(evidence_sha256)
    elif (currency is not None or evidence_sha256 is not None or account_ownership_reviewed
            or recipient_amount_reviewed or receipt_reviewed):
        raise ValueError('Unresolved/excluded observations cannot assert financial verification')
    return dict(version=VERSION, run_id=run_id, object_sha256=object_sha256, decision=decision,
        currency=currency, account_ownership_reviewed=account_ownership_reviewed,
        recipient_amount_reviewed=recipient_amount_reviewed, receipt_reviewed=receipt_reviewed,
        evidence_sha256=evidence_sha256, rationale=rationale.strip(), retention_seconds=retention_seconds,
        audit_metadata_retention_approved=True, expected_current_review=expected_current_review)


def _integrity(row):
    try:
        if (row['state'] not in STATES or row['resource'] not in {'earnings','payouts'}
                or _digest({key:row[key] for key in IMMUTABLE}) != row['binding_sha256']):
            raise ValueError()
        if row['redacted_at'] is None:
            payload = row['payload']
            if (set(payload) != {'input','observation','amount_microunits'}
                    or _digest(payload) != row['payload_sha256']
                    or _digest(payload['input']) != row['input_sha256']
                    or _inputs(**{k:v for k,v in payload['input'].items() if k != 'version'}) != payload['input']
                    or payload['input']['run_id'] != row['run_id']
                    or payload['input']['object_sha256'] != row['object_sha256']
                    or _digest(payload['observation']) != row['object_sha256']
                    or _identity(row['resource'],payload['observation']) != row['object_identity']):
                raise ValueError()
            _claim(row['resource'],payload['observation'],payload['input'])
            if payload['amount_microunits'] != payload['observation']['amount_microunits']:
                raise ValueError()
        elif row['payload'] != {}:
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        raise AccessDenied('Financial assessment commitment differs') from None
    return dict(row)


def _claim(resource, observation, inputs):
    decision = inputs['decision']
    if decision in {'excluded','needs_context'}:
        return
    if ((resource == 'earnings') != (decision == 'award_confirmed_by_user')
            or observation['amount_microunits'] is None or observation['amount_microunits'] < 0
            or (resource == 'payouts' and (inputs['currency'] != observation['amount_currency']
                or observation['amount_microunits'] == 0))):
        raise ValueError('Assessment does not match the observed resource, amount or currency')


class FinancialReview:
    def __init__(self, engine):
        self.engine = engine
        self.sources = FinancialObservations(engine)

    def _actor(self, conn, actor, lock=False):
        if lock:
            # Corrections and metadata review remain available while stopped.
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            conn.execute(update(operation_controls).where(operation_controls.c.owner_id == actor['id'])
                .values(paused=operation_controls.c.paused))
            conn.execute(update(users).where(users.c.id == actor['id']).values(active=users.c.active))
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.active.is_(True), users.c.role == actor['role'],
                users.c.role.in_(['owner','researcher']))).first():
            raise AccessDenied('Owned financial assessments unavailable')

    def _source(self, conn, actor, run_id, lock=False):
        source = conn.execute(select(collections).where(collections.c.run_id == run_id,
            collections.c.owner_id == actor['id'])).mappings().first()
        if not source:
            raise AccessDenied('Owned retained financial source required')
        approval = conn.execute(select(approvals).where(approvals.c.id == source['approval_id'])).mappings().one()
        if lock:
            conn.execute(update(users).where(users.c.id == approval['approved_by']).values(active=users.c.active))
            conn.execute(update(approvals).where(approvals.c.id == approval['id']).values(active=approvals.c.active))
            conn.execute(update(collections).where(collections.c.run_id == run_id).values(recorded_at=collections.c.recorded_at))
        retained = list(self.sources._retained(conn, actor, 1, run_id=run_id))
        if not retained:
            raise AccessDenied('Retained financial source or consent unavailable')
        return retained[0], dict(approval)

    def _view(self, conn, actor, row):
        row = _integrity(row)
        now = _now_ms(conn)//1000
        head = conn.execute(select(heads).where(heads.c.review_id == row['id'])).mappings().first()
        if head and any(head[key] != row[key] for key in ('owner_id','account_scope_sha256','resource','object_identity')):
            raise AccessDenied('Financial assessment pointer differs')
        available = row['redacted_at'] is None and row['expires_at'] > now
        if available:
            try:
                source, approval = self._source(conn, actor, row['run_id'])
            except AccessDenied:
                available = False
            else:
                if (source['payload_sha256'] != row['source_payload_sha256']
                        or approval['binding_sha256'] != row['approval_binding_sha256']
                        or source['approval_id'] != row['approval_id']):
                    raise AccessDenied('Financial assessment source commitment differs')
        return dict(row, payload=row['payload'] if available else {}, assessment_available=available,
            current_review_reference=row['id'] if head else None,
            assessment_current=bool(available and head and row['state']=='reviewed'),
            verification_basis='human_review_of_selected_source_and_external_evidence',
            selected_source_only=True, current_platform_state_independently_verified=False,
            account_identity_independently_verified=False, bank_receipt_independently_verified=False,
            financial_ledger_posting_authorized=False, account_history_complete_verified=False,
            earnings_total=None, received_payments_total=None, net_realized_profit=None,
            training_truth=False, external_requests_performed=False)

    def review(self, actor, *, request_key, **values):
        require_current(self.engine); _key(request_key)
        inputs = _inputs(**values)
        with self.engine.begin() as conn:
            self._actor(conn, actor, lock=True)
            prior = conn.execute(select(reviews).where(reviews.c.owner_id == actor['id'],
                reviews.c.request_key == request_key)).mappings().first()
            if prior:
                _integrity(prior)
                if prior['input_sha256'] != _digest(inputs):
                    raise ValueError('Financial assessment replay cannot change reviewed content')
                return self._view(conn,actor,prior)
            source, approval = self._source(conn, actor, inputs['run_id'], lock=True)
            matches = [item for item in source['payload']['objects'] if _digest(item)==inputs['object_sha256']]
            if len(matches) != 1:
                raise AccessDenied('Exactly one committed financial observation required')
            observation = matches[0]; resource=source['payload']['resource']
            _claim(resource,observation,inputs)
            identity = _identity(resource, observation)
            config = approval['configuration']
            scope = _digest({'owner_id':actor['id'], 'platform':'hackerone',
                'account_reference':config['account_reference'],
                'credential_identifier_sha256':config['credential_identifier_sha256']})
            current = conn.execute(select(heads).where(heads.c.owner_id == actor['id'],
                heads.c.account_scope_sha256 == scope, heads.c.resource == resource,
                heads.c.object_identity == identity)).mappings().first()
            if (current['review_id'] if current else None) != inputs['expected_current_review']:
                raise ValueError('Financial assessment changed; review its current reference')
            if current:
                previous = conn.execute(select(reviews).where(reviews.c.id==current['review_id'])).mappings().one()
                _integrity(previous)
                if (previous['state'] != 'reviewed' or any(previous[key] != current[key]
                        for key in ('owner_id','account_scope_sha256','resource','object_identity'))):
                    raise AccessDenied('Financial correction pointer differs')
                conn.execute(update(reviews).where(reviews.c.id==previous['id']).values(state='superseded'))
                conn.execute(delete(heads).where(heads.c.review_id==previous['id']))
            final_source, final_approval = self._source(conn, actor, inputs['run_id'])
            if (final_source['payload_sha256'] != source['payload_sha256']
                    or final_approval['binding_sha256'] != approval['binding_sha256']):
                raise AccessDenied('Financial source changed before assessment publication')
            now = _now_ms(conn)//1000
            payload = {'input':inputs, 'observation':observation, 'amount_microunits':observation['amount_microunits']}
            row = dict(id=str(uuid.uuid4()), owner_id=actor['id'], run_id=source['run_id'],
                approval_id=approval['id'], approval_binding_sha256=approval['binding_sha256'],
                source_payload_sha256=source['payload_sha256'], object_sha256=inputs['object_sha256'],
                account_scope_sha256=scope, resource=resource, object_identity=identity,
                request_key=request_key, input_sha256=_digest(inputs), payload=payload,
                payload_sha256=_digest(payload), created_at=now,
                expires_at=min(now+inputs['retention_seconds'],source['expires_at'],approval['expires_at']),
                state='reviewed', redacted_at=None)
            row['binding_sha256'] = _digest({key:row[key] for key in IMMUTABLE})
            conn.execute(insert(reviews).values(**row))
            conn.execute(insert(heads).values(owner_id=actor['id'], account_scope_sha256=scope,
                resource=resource, object_identity=identity, review_id=row['id']))
            audit(conn, actor['id'],'financial_source_assessed',row['id'])
            return self._view(conn,actor,row)

    def history(self, actor, *, run_id=None, object_sha256=None, limit=20):
        require_current(self.engine)
        if run_id is not None: _reference(run_id)
        if object_sha256 is not None:
            _sha(object_sha256)
            if run_id is None: raise ValueError('Selected source required for object history')
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded financial assessment history required')
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            query=select(reviews).outerjoin(heads,heads.c.review_id==reviews.c.id).where(reviews.c.owner_id==actor['id'])
            if object_sha256 is not None:
                source, approval=self._source(conn,actor,run_id)
                matches=[item for item in source['payload']['objects'] if _digest(item)==object_sha256]
                if len(matches)!=1: raise AccessDenied('Exactly one retained financial observation required')
                config=approval['configuration'];resource=source['payload']['resource']
                scope=_digest({'owner_id':actor['id'],'platform':'hackerone',
                    'account_reference':config['account_reference'],
                    'credential_identifier_sha256':config['credential_identifier_sha256']})
                query=query.where(reviews.c.account_scope_sha256==scope,reviews.c.resource==resource,
                    reviews.c.object_identity==_identity(resource,matches[0]))
            elif run_id is not None:
                query=query.where(reviews.c.run_id==run_id)
            rows=conn.execute(query.order_by(heads.c.review_id.is_not(None).desc(),
                reviews.c.created_at.desc(),reviews.c.id).limit(limit)).mappings().all()
            return [self._view(conn,actor,row) for row in rows]

    def revoke(self, actor, review_id):
        require_current(self.engine); _reference(review_id)
        with self.engine.begin() as conn:
            self._actor(conn,actor,lock=True)
            row = conn.execute(select(reviews).where(reviews.c.id==review_id,
                reviews.c.owner_id==actor['id'])).mappings().first()
            if not row: raise AccessDenied('Owned financial assessment unavailable')
            _integrity(row)
            changed = conn.execute(update(reviews).where(reviews.c.id==review_id,
                reviews.c.state.in_(['reviewed','held_after_restore'])).values(state='revoked')).rowcount
            conn.execute(delete(heads).where(heads.c.review_id==review_id))
            if changed: audit(conn,actor['id'],'financial_source_assessment_revoked',review_id)

    def expire(self, limit=100):
        require_current(self.engine)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('Bounded financial assessment retention maintenance required')
        with self.engine.begin() as conn:
            conn.execute(update(system_controls).where(system_controls.c.id=='global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            now=_now_ms(conn)//1000
            owner=users.alias('financial_review_owner'); approver=users.alias('financial_review_approver')
            rows=conn.execute(select(reviews).join(approvals,approvals.c.id==reviews.c.approval_id)
                .join(collections,collections.c.run_id==reviews.c.run_id)
                .join(owner,owner.c.id==reviews.c.owner_id).join(approver,approver.c.id==approvals.c.approved_by)
                .where(reviews.c.redacted_at.is_(None),or_(reviews.c.expires_at<=now,
                    collections.c.expires_at<=now, collections.c.redacted_at.is_not(None),
                    approvals.c.active.is_(False), approvals.c.expires_at<=now,
                    owner.c.active.is_(False),owner.c.role.notin_(['owner','researcher']),
                    approver.c.active.is_(False),approver.c.role!='owner'))
                .order_by(reviews.c.expires_at,reviews.c.id).limit(limit)).mappings().all()
            for row in rows:
                conn.execute(update(reviews).where(reviews.c.id==row['id']).values(payload={},redacted_at=now,
                    state='expired' if row['state']=='reviewed' else row['state']))
                conn.execute(delete(heads).where(heads.c.review_id==row['id']))
                audit(conn,row['owner_id'],'financial_source_assessment_redacted',row['id'])
            return len(rows)


def hold_after_restore(conn):
    conn.execute(update(reviews).where(reviews.c.state=='reviewed').values(state='held_after_restore'))
    conn.execute(delete(heads))
