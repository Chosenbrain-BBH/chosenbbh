"""Persisted owner permission for minimized model input; no provider activation."""
from datetime import datetime
import time
import uuid
from sqlalchemy import select, update, insert, func
from .accounts import AccessDenied, audit
from .database import (users, system_controls, operation_controls, repository_authorizations as repositories,
    research_jobs as jobs, model_assisted_jobs, model_egress_approvals as approvals, model_egress_attempts as attempts)
from .migrations import require_current
from .persistence import conflict_insert
from .reasoning import (DispatchPermit, destination_origin, profile_sha256, validate_request)
from .spending import text
from .model_profiles import language, profile


class ModelEgress:
    def __init__(self, engine):
        self.engine = engine

    def approve(self, approver_id, authorization_id, *, provider, model, destination,
                policy_reference, expires_at, request_key, max_input_bytes=8000, max_calls_per_job=2,
                source_language='python'):
        require_current(self.engine)
        if (type(max_input_bytes) is not int or not 1024 <= max_input_bytes <= 16000
                or type(max_calls_per_job) is not int or not 1 <= max_calls_per_job <= 20):
            raise ValueError('Invalid model data-transfer limits')
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None or expires_at.timestamp() <= time.time():
            raise ValueError('Egress expiry must be future and timezone aware')
        fields = dict(authorization_id=authorization_id, approved_by=approver_id,
            provider=text(provider, 100), model=text(model, 200), destination_origin=destination_origin(destination),
            profile_sha256=profile(source_language)[0], policy_reference=text(policy_reference, 2000),
            expires_at=int(expires_at.timestamp()), max_input_bytes=max_input_bytes, max_calls_per_job=max_calls_per_job)
        request_key = text(request_key, 200)
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            candidate = conn.execute(select(repositories).where(repositories.c.id == authorization_id)).mappings().first()
            if not candidate or candidate['approved_by'] != approver_id:
                raise AccessDenied('Egress requires the original repository approving owner')
            if language(conn, authorization_id) != source_language:
                raise AccessDenied('Explicit model profile differs from repository language')
            owner = candidate['owner_id']
            conn.execute(update(operation_controls).where(operation_controls.c.owner_id == owner).values(
                paused=operation_controls.c.paused))
            self._accounts(conn, owner, approver_id)
            repository = conn.execute(update(repositories).where(repositories.c.id == authorization_id,
                repositories.c.approved_by == approver_id, repositories.c.active.is_(True)).values(active=True)
                .returning(*repositories.c)).mappings().first()
            now = int(time.time())
            if not repository or repository['expires_at'] <= now or fields['expires_at'] <= now or fields['expires_at'] > repository['expires_at']:
                raise AccessDenied('Egress exceeds current repository permission')
            fields.update(owner_id=owner, program_id=repository['program_id'])
            conn.execute(conflict_insert(conn, approvals).values(id=identifier, request_key=request_key,
                active=True, **fields).on_conflict_do_nothing(index_elements=[approvals.c.owner_id, approvals.c.request_key]))
            row = conn.execute(select(approvals).where(approvals.c.owner_id == owner,
                approvals.c.request_key == request_key)).mappings().one()
            if not row['active'] or any(row[key] != value for key, value in fields.items()):
                raise AccessDenied('Egress approval key cannot change or reactivate permission')
            if row['id'] == identifier:
                audit(conn, approver_id, 'model_egress_approved', identifier)
            return row['id']

    @staticmethod
    def _accounts(conn, owner, approver):
        roles = {owner: ('owner', 'researcher'), approver: ('owner',)}
        for account, allowed in sorted(roles.items()):
            if conn.execute(update(users).where(users.c.id == account, users.c.active.is_(True),
                    users.c.role.in_(allowed)).values(active=True)).rowcount != 1:
                raise AccessDenied('Egress requires active research and approving accounts')

    def _live(self, conn, approval_id, job_id, token, owner, program, provider, model, origin, request):
        if conn.execute(update(system_controls).where(system_controls.c.id == 'global',
                system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount != 1:
            raise AccessDenied('Model egress is emergency stopped')
        if conn.execute(update(operation_controls).where(operation_controls.c.owner_id == owner,
                operation_controls.c.paused.is_(False)).values(paused=False)).rowcount != 1:
            raise AccessDenied('Model egress is paused')
        candidate = conn.execute(select(approvals).where(approvals.c.id == approval_id,
            approvals.c.owner_id == owner)).mappings().first()
        if not candidate:
            raise AccessDenied('Model egress permission unavailable')
        self._accounts(conn, owner, candidate['approved_by'])
        repository = conn.execute(update(repositories).where(repositories.c.id == candidate['authorization_id'],
            repositories.c.owner_id == owner, repositories.c.approved_by == candidate['approved_by'],
            repositories.c.active.is_(True)).values(active=True).returning(*repositories.c)).mappings().first()
        row = conn.execute(update(approvals).where(approvals.c.id == approval_id, approvals.c.active.is_(True))
            .values(active=True).returning(*approvals.c)).mappings().first()
        job = conn.execute(update(jobs).where(jobs.c.id == job_id, jobs.c.owner_id == owner,
            jobs.c.state == 'running', jobs.c.lease_token == token).values(state='running')
            .returning(*jobs.c)).mappings().first()
        marker = conn.execute(select(model_assisted_jobs).where(model_assisted_jobs.c.job_id == job_id,
            model_assisted_jobs.c.lease_token == token)).first()
        now = int(time.time())
        current_profile, current_validator = profile(language(conn, candidate['authorization_id']))
        if (not repository or not row or not job or not marker or row['expires_at'] <= now
                or repository['expires_at'] <= now or job['lease_until'] <= now
                or row['program_id'] != program or repository['program_id'] != program
                or job['authorization_id'] != row['authorization_id']
                or (row['provider'], row['model'], row['destination_origin']) != (provider, model, destination_origin(origin))
                or row['profile_sha256'] != current_profile):
            raise AccessDenied('Model egress context or permission unavailable')
        if current_validator(request, owner, program, repository['policy_reference']) > row['max_input_bytes']:
            raise AccessDenied('Model input exceeds approved data limit')
        return row

    def reserve(self, approval_id, job_id, token, owner, program, provider, model, origin, request):
        """Count before possible transfer. Unknown/failed dispatches never refund."""
        require_current(self.engine)
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            row = self._live(conn, approval_id, job_id, token, owner, program, provider, model, origin, request)
            if conn.execute(select(attempts.c.id).where(attempts.c.job_id == job_id,
                    attempts.c.request_sha256 == request.request_sha256)).first():
                raise AccessDenied('Model transfer attempt cannot replay')
            used = conn.execute(select(func.count()).select_from(attempts).where(attempts.c.job_id == job_id)).scalar_one()
            if used >= row['max_calls_per_job']:
                raise AccessDenied('Approved model transfer allowance exhausted')
            conn.execute(insert(attempts).values(id=identifier, approval_id=approval_id, job_id=job_id,
                lease_token=token, request_sha256=request.request_sha256, created_at=int(time.time())))
            audit(conn, owner, 'model_egress_attempt_reserved', identifier)
        context = (approval_id, job_id, token, owner, program, provider, model, origin, request)
        return DispatchPermit(approval_id, identifier, lambda: self.check(identifier, *context))

    def check(self, attempt_id, approval_id, job_id, token, owner, program, provider, model, origin, request):
        with self.engine.begin() as conn:
            self._live(conn, approval_id, job_id, token, owner, program, provider, model, origin, request)
            attempt = conn.execute(select(attempts).where(attempts.c.id == attempt_id,
                attempts.c.approval_id == approval_id, attempts.c.job_id == job_id, attempts.c.lease_token == token,
                attempts.c.request_sha256 == request.request_sha256)).first()
            if not attempt:
                raise AccessDenied('Model transfer attempt unavailable')

    def gate(self, approval_id, job_id, token):
        return lambda owner, program, provider, model, origin, request: self.reserve(
            approval_id, job_id, token, owner, program, provider, model, origin, request)

    def revoke(self, approver_id, approval_id):
        with self.engine.begin() as conn:
            if conn.execute(update(users).where(users.c.id == approver_id, users.c.active.is_(True),
                    users.c.role == 'owner').values(active=True)).rowcount != 1:
                raise AccessDenied('Egress revocation requires the active approving owner')
            if conn.execute(update(approvals).where(approvals.c.id == approval_id,
                    approvals.c.approved_by == approver_id).values(active=False)).rowcount != 1:
                raise AccessDenied('Model egress permission unavailable')
            audit(conn, approver_id, 'model_egress_revoked', approval_id)

    def history(self, actor):
        if actor['role'] == 'reviewer':
            return {'approvals': [], 'attempts': []}
        with self.engine.connect() as conn:
            owned = conn.execute(select(approvals).where(approvals.c.owner_id == actor['id'])).mappings().all()
            entries = conn.execute(select(attempts.c.id, attempts.c.approval_id, attempts.c.job_id,
                attempts.c.request_sha256, attempts.c.created_at).join(approvals, approvals.c.id == attempts.c.approval_id)
                .where(approvals.c.owner_id == actor['id']).order_by(attempts.c.created_at.desc()).limit(200)).mappings().all()
            return {'approvals': [dict(row) for row in owned], 'attempts': [dict(row) for row in entries]}
