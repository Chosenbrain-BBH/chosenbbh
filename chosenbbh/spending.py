"""Owner-approved lifetime spending caps and conservative uncertain-call accounting.

Internal worker/operator interface. This module never contacts or activates a provider.
USD microunits are exact integers, not floating-point currency conversions.
"""
from datetime import datetime
import time
import uuid
from sqlalchemy import select, update, insert
from .accounts import AccessDenied, audit
from .database import (users, team_memberships, operation_controls,
    system_controls, spending_budgets as budgets,
    spending_reservations as reservations)
from .migrations import require_current
from .persistence import conflict_insert


def amount(value, *, zero=False):
    if type(value) is not int or not (0 if zero else 1) <= value <= 10**12:
        raise ValueError('Cost must be bounded integer USD microunits')


def text(value, limit):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= limit:
        raise ValueError('A bounded cost provenance reference is required')
    return value.strip()


class Spending:
    def __init__(self, engine):
        self.engine = engine

    @staticmethod
    def _same_team(conn, approver_id, owner_id):
        if owner_id == approver_id:
            return True
        return conn.execute(select(team_memberships.c.user_id).where(
            team_memberships.c.owner_id == approver_id,
            team_memberships.c.user_id == owner_id,
            team_memberships.c.active.is_(True))).first() is not None

    def approve(self, approver_id, owner_id, *, program_id, provider, model, policy_reference,
                limit_microunits, expires_at, request_key):
        require_current(self.engine)
        amount(limit_microunits)
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
            raise ValueError('Budget expiry must be in the future with timezone')
        expires_epoch = int(expires_at.timestamp())
        if not int(time.time()) < expires_epoch <= 2_147_483_647:
            raise ValueError('Budget expiry must fit the database clock and remain in the future')
        fields = dict(owner_id=owner_id, approved_by=approver_id, program_id=text(program_id,200),
            provider=text(provider,100), model=text(model,200), policy_reference=text(policy_reference,2000),
            currency='USD', limit_microunits=limit_microunits, expires_at=expires_epoch)
        request_key = text(request_key,200)
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            conn.execute(conflict_insert(conn, operation_controls).values(owner_id=owner_id, paused=False,
                daily_run_limit=10).on_conflict_do_nothing(index_elements=[operation_controls.c.owner_id]))
            conn.execute(update(operation_controls).where(operation_controls.c.owner_id == owner_id).values(
                daily_run_limit=operation_controls.c.daily_run_limit))
            accounts = {owner_id:('owner','researcher'), approver_id:('owner',)}
            for account_id, roles in sorted(accounts.items()):
                if conn.execute(update(users).where(users.c.id == account_id, users.c.active.is_(True),
                        users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                    raise AccessDenied('Budget requires active approving owner and research account')
            if not self._same_team(conn, approver_id, owner_id):
                raise AccessDenied('Budget account must belong to the approving owner team')
            conn.execute(conflict_insert(conn,budgets).values(id=identifier, request_key=request_key,
                held_microunits=0, spent_microunits=0, active=True, **fields).on_conflict_do_nothing(
                    index_elements=[budgets.c.owner_id,budgets.c.request_key]))
            row = conn.execute(select(budgets).where(budgets.c.owner_id == owner_id,
                budgets.c.request_key == request_key)).mappings().one()
            if any(row[key] != value for key,value in fields.items()) or not row['active']:
                raise AccessDenied('Approval key cannot change or reactivate a budget')
            if row['id'] == identifier:
                audit(conn,approver_id,'spending_budget_approved',identifier)
            return row['id']

    def carry_forward(self, approver_id, budget_id, *, expires_at, policy_reference):
        """Retire an expired cap and retain only its unused allowance.

        Trusted owner operation, never automatic replenishment. Scope, currency
        and account stay fixed. Uncertain/in-flight reservations must first be
        reconciled through existing accounting; no holds are refunded here.
        One deterministic successor prevents double allocation on retry.
        """
        require_current(self.engine)
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
            raise ValueError('Timezone-aware successor expiry required')
        expiry = int(expires_at.timestamp())
        now = int(time.time())
        if not now < expiry <= min(now + 31 * 86400, 2_147_483_647):
            raise ValueError('Successor window must be bounded to 31 days')
        reference = text(policy_reference, 2000)
        key = 'carry-forward:' + text(budget_id, 36)
        with self.engine.begin() as conn:
            candidate = conn.execute(select(budgets).where(budgets.c.id == budget_id)).mappings().first()
            if not candidate or candidate['approved_by'] != approver_id:
                raise AccessDenied('Original approving owner required')
            for account, roles in sorted({candidate['owner_id']: ('owner', 'researcher'),
                                         approver_id: ('owner',)}.items()):
                if conn.execute(update(users).where(users.c.id == account,
                        users.c.active.is_(True), users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                    raise AccessDenied('Active approving and research accounts required')
            if not self._same_team(conn, approver_id, candidate['owner_id']):
                raise AccessDenied('Budget account must remain in the approving owner team')
            row = conn.execute(select(budgets).where(budgets.c.id == budget_id).with_for_update()).mappings().one()
            pending = conn.execute(select(reservations.c.id).where(reservations.c.budget_id == budget_id,
                reservations.c.state.in_(('reserved', 'started'))).limit(1)).first()
            remaining = row['limit_microunits'] - row['spent_microunits']
            if (row['expires_at'] > now or row['held_microunits'] != 0 or pending or remaining <= 0
                    or row['spent_microunits'] < 0):
                raise AccessDenied('Expired reconciled budget with unused balance required')
            fields = dict(owner_id=row['owner_id'], approved_by=approver_id,
                program_id=row['program_id'], provider=row['provider'], model=row['model'],
                currency=row['currency'], policy_reference=reference,
                limit_microunits=remaining, expires_at=expiry)
            existing = conn.execute(select(budgets).where(budgets.c.owner_id == row['owner_id'],
                budgets.c.request_key == key)).mappings().first()
            if existing:
                if row['active'] or any(existing[k] != v for k, v in fields.items()) or not existing['active']:
                    raise AccessDenied('Successor commitment cannot change or reactivate')
                return existing['id']
            if not row['active']:
                raise AccessDenied('Revoked budget cannot regain spending authority')
            identifier = str(uuid.uuid4())
            conn.execute(update(budgets).where(budgets.c.id == budget_id).values(active=False))
            conn.execute(insert(budgets).values(id=identifier, request_key=key,
                held_microunits=0, spent_microunits=0, active=True, **fields))
            audit(conn, approver_id, 'expired_budget_retired_for_carry_forward', budget_id)
            audit(conn, approver_id, 'unused_budget_balance_carried_forward', identifier)
            return identifier

    def _live(self,conn,owner_id,budget_id):
        if conn.execute(update(system_controls).where(system_controls.c.id == 'global',
                system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount != 1:
            raise AccessDenied('Spending is emergency stopped')
        if conn.execute(update(operation_controls).where(operation_controls.c.owner_id == owner_id,
                operation_controls.c.paused.is_(False)).values(paused=False)).rowcount != 1:
            raise AccessDenied('Spending is paused')
        candidate = conn.execute(select(budgets).where(budgets.c.id == budget_id,
            budgets.c.owner_id == owner_id)).mappings().first()
        if not candidate:
            raise AccessDenied('Budget unavailable')
        accounts = {owner_id:('owner','researcher'), candidate['approved_by']:('owner',)}
        for account_id,roles in sorted(accounts.items()):
            if conn.execute(update(users).where(users.c.id == account_id,users.c.active.is_(True),
                    users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                raise AccessDenied('Budget account unavailable')
        if not self._same_team(conn, candidate['approved_by'], owner_id):
            raise AccessDenied('Budget team authority is unavailable')
        row = conn.execute(update(budgets).where(budgets.c.id == budget_id,budgets.c.owner_id == owner_id,
            budgets.c.active.is_(True)).values(active=True).returning(*budgets.c)).mappings().first()
        if not row or row['expires_at'] <= int(time.time()):
            raise AccessDenied('Budget unavailable')
        return row

    def reserve(self,owner_id,budget_id,*,request_key,request_sha256,maximum_microunits):
        with self.engine.begin() as conn:
            return self._reserve(conn, owner_id, budget_id, request_key=request_key,
                request_sha256=request_sha256, maximum_microunits=maximum_microunits)

    def _reserve(self,conn,owner_id,budget_id,*,request_key,request_sha256,maximum_microunits):
        """Reserve inside the caller's atomic, durable operation transaction."""
        amount(maximum_microunits)
        request_key = text(request_key,200)
        if (not isinstance(request_sha256,str) or len(request_sha256)!=64
                or any(c not in '0123456789abcdef' for c in request_sha256)):
            raise ValueError('Request provenance requires SHA-256')
        budget = self._live(conn,owner_id,budget_id)
        old = conn.execute(select(reservations).where(reservations.c.budget_id==budget_id,
            reservations.c.request_key==request_key)).mappings().first()
        if old:
            if old['request_sha256']!=request_sha256 or old['maximum_microunits']!=maximum_microunits:
                raise ValueError('Reservation key refers to different cost/request')
            return old['id']
        if budget['spent_microunits']+budget['held_microunits']+maximum_microunits>budget['limit_microunits']:
            raise AccessDenied('Approved spending cap exhausted')
        identifier=str(uuid.uuid4())
        conn.execute(insert(reservations).values(id=identifier,budget_id=budget_id,request_key=request_key,
            request_sha256=request_sha256,maximum_microunits=maximum_microunits,state='reserved',created_at=int(time.time())))
        conn.execute(update(budgets).where(budgets.c.id==budget_id).values(
            held_microunits=budgets.c.held_microunits+maximum_microunits))
        audit(conn,owner_id,'spending_reserved',identifier)
        return identifier

    def begin_attempt(self,owner_id,reservation_id):
        with self.engine.begin() as conn:
            candidate=conn.execute(select(reservations).where(reservations.c.id==reservation_id)).mappings().first()
            if not candidate:
                raise AccessDenied('Reservation unavailable')
            budget=self._live(conn,owner_id,candidate['budget_id'])
            changed=conn.execute(update(reservations).where(reservations.c.id==reservation_id,
                reservations.c.state=='reserved').values(state='started'))
            if changed.rowcount!=1:
                raise AccessDenied('Attempt already started or terminal; do not replay')
            audit(conn,owner_id,'spending_attempt_started',reservation_id)
            return {'provider':budget['provider'],'model':budget['model'],'program_id':budget['program_id'],
                'currency':'USD','maximum_microunits':candidate['maximum_microunits']}

    def settle(self,owner_id,reservation_id,*,actual_microunits,receipt_reference):
        """Record provider-reported cost even after revocation/stop; never hide overruns.

        No automatic uncertain-call refunds or retries. Receipt reference is not
        an independently verified invoice; reconciliation remains required.
        """
        amount(actual_microunits,zero=True)
        receipt_reference=text(receipt_reference,2000)
        with self.engine.begin() as conn:
            self._settle(conn, owner_id, reservation_id, actual_microunits=actual_microunits,
                receipt_reference=receipt_reference)

    def _settle(self, conn, owner_id, reservation_id, *, actual_microunits, receipt_reference):
        """Internal transaction hook for atomic usage-receipt publication."""
        amount(actual_microunits, zero=True)
        receipt_reference = text(receipt_reference, 2000)
        candidate=conn.execute(select(reservations).where(reservations.c.id==reservation_id)).mappings().first()
        if not candidate:
            raise AccessDenied('Reservation unavailable')
        budget=conn.execute(update(budgets).where(budgets.c.id==candidate['budget_id'],budgets.c.owner_id==owner_id)
            .values(active=budgets.c.active).returning(*budgets.c)).mappings().first()
        if not budget:
            raise AccessDenied('Reservation unavailable')
        row=conn.execute(select(reservations).where(reservations.c.id==reservation_id)).mappings().one()
        if row['state']=='settled':
            if row['actual_microunits']!=actual_microunits or row['receipt_reference']!=receipt_reference:
                raise ValueError('Settlement cannot change its recorded receipt')
            return
        if row['state']!='started':
            raise ValueError('Only a started attempt can record a provider receipt')
        overrun=actual_microunits>row['maximum_microunits']
        conn.execute(update(reservations).where(reservations.c.id==reservation_id).values(state='settled',
            actual_microunits=actual_microunits,receipt_reference=receipt_reference))
        conn.execute(update(budgets).where(budgets.c.id==budget['id']).values(
            held_microunits=budgets.c.held_microunits-row['maximum_microunits'],
            spent_microunits=budgets.c.spent_microunits+actual_microunits,
            active=False if overrun else budget['active']))
        audit(conn,owner_id,'spending_overrun_budget_disabled' if overrun else 'spending_receipt_recorded',reservation_id)

    def cancel_unstarted(self,owner_id,reservation_id):
        """Release only work proven never started; unknown calls keep their hold."""
        with self.engine.begin() as conn:
            candidate=conn.execute(select(reservations).where(reservations.c.id==reservation_id)).mappings().first()
            if not candidate:
                raise AccessDenied('Reservation unavailable')
            budget=conn.execute(update(budgets).where(budgets.c.id==candidate['budget_id'],budgets.c.owner_id==owner_id)
                .values(active=budgets.c.active).returning(*budgets.c)).mappings().first()
            if not budget:
                raise AccessDenied('Reservation unavailable')
            row=conn.execute(update(reservations).where(reservations.c.id==reservation_id,
                reservations.c.state=='reserved').values(state='cancelled').returning(*reservations.c)).mappings().first()
            if not row:
                raise AccessDenied('Started/terminal work cannot be refunded as unstarted')
            conn.execute(update(budgets).where(budgets.c.id==budget['id']).values(
                held_microunits=budgets.c.held_microunits-row['maximum_microunits']))
            audit(conn,owner_id,'spending_unstarted_cancelled',reservation_id)

    def revoke(self,approver_id,budget_id):
        with self.engine.begin() as conn:
            if conn.execute(update(users).where(users.c.id==approver_id,users.c.active.is_(True),
                    users.c.role=='owner').values(active=True)).rowcount!=1:
                raise AccessDenied('Revocation requires active approving owner')
            owned = conn.execute(select(budgets.c.id).where(budgets.c.id == budget_id,
                budgets.c.approved_by == approver_id)).first()
            if not owned:
                raise AccessDenied('Budget unavailable')
            removed = conn.execute(update(budgets).where(budgets.c.id == budget_id,
                budgets.c.approved_by == approver_id, budgets.c.active.is_(True)).values(active=False))
            if removed.rowcount:
                audit(conn,approver_id,'spending_budget_revoked',budget_id)

    def approved_history(self, actor):
        if actor['role'] != 'owner':
            raise AccessDenied('Budget approval history requires owner')
        with self.engine.connect() as conn:
            return [dict(row) for row in conn.execute(select(budgets).where(
                budgets.c.approved_by == actor['id']).order_by(budgets.c.expires_at.desc(),
                budgets.c.id).limit(200)).mappings()]

    def history(self,actor,*,limit=200,budget_offset=0,reservation_offset=0):
        if (type(limit) is not int or not 1 <= limit <= 200
                or any(type(value) is not int or not 0 <= value <= 1000000
                       for value in (budget_offset,reservation_offset))):
            raise ValueError('Bounded spending history page required')
        page = dict(limit=limit,budget_offset=budget_offset,reservation_offset=reservation_offset,
                    more_budgets_available=False,more_reservations_available=False)
        if actor['role']=='reviewer':
            return {'budgets':[],'reservations':[], 'unit':'USD_microunits',
                'cost_verification':'provider_reported_or_usage_rated_not_invoice_reconciled', 'earnings':None, **page}
        with self.engine.connect() as conn:
            owned=conn.execute(select(budgets).where(budgets.c.owner_id==actor['id'])
                .order_by(budgets.c.expires_at.desc(),budgets.c.id)
                .offset(budget_offset).limit(limit+1)).mappings().all()
            entries=conn.execute(select(reservations).join(budgets,budgets.c.id==reservations.c.budget_id)
                .where(budgets.c.owner_id==actor['id']).order_by(reservations.c.created_at.desc(),reservations.c.id)
                .offset(reservation_offset).limit(limit+1)).mappings().all()
            page.update(more_budgets_available=len(owned)>limit,more_reservations_available=len(entries)>limit)
            return {'budgets':[dict(row) for row in owned[:limit]],'reservations':[dict(row) for row in entries[:limit]],
                'unit':'USD_microunits', 'cost_verification':'provider_reported_or_usage_rated_not_invoice_reconciled', 'earnings':None, **page}
