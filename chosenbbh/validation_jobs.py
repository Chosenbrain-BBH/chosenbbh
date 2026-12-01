"""Durable controlled-validation jobs. Execution is not enabled by the static worker."""
import hashlib
import time
import uuid
from sqlalchemy import select, update, insert

from .accounts import AccessDenied, audit
from .database import (validation_jobs, validation_authorizations, validation_credential_bundles,
    records, users, system_controls, operation_controls, validation_rate_limits, validation_request_reservations)
from .jobs import ResearchQueue, JobStopped
from .validation_credentials import _verify
from .persistence import conflict_insert, save_controlled_observation


class ValidationQueue(ResearchQueue):
    job_table = validation_jobs
    authorization_table = validation_authorizations

    def approve_repository(self, *args, **kwargs):
        raise AccessDenied('Use the owner-reviewed validation registry')

    def revoke_authorization(self, *args, **kwargs):
        raise AccessDenied('Use the owner-reviewed validation registry')

    def _allowed(self, conn, job, now):
        policy, control = super()._allowed(conn, job, now)
        approver = conn.execute(select(users.c.id).where(users.c.id == policy['approved_by'],
            users.c.active.is_(True), users.c.role == 'owner')).first()
        bundle = conn.execute(select(validation_credential_bundles).where(
            validation_credential_bundles.c.authorization_id == policy['id'],
            validation_credential_bundles.c.owner_id == job['owner_id'],
            validation_credential_bundles.c.active.is_(True),
            validation_credential_bundles.c.expires_at > now)).mappings().first()
        if not approver or not bundle:
            raise JobStopped('authorization_unavailable')
        try:
            _verify(policy)
            from .scope_bindings import require
            require(conn, self.engine, policy)
        except (AccessDenied, ValueError):
            raise JobStopped('authorization_unavailable') from None
        return policy, control

    def check(self, job_id, token, *, credential_digest=None):
        now = int(time.time())
        with self.engine.connect() as conn:
            job = conn.execute(select(validation_jobs).where(validation_jobs.c.id == job_id,
                validation_jobs.c.state == 'running', validation_jobs.c.lease_token == token,
                validation_jobs.c.lease_until > now)).mappings().first()
            if not job:
                raise JobStopped('lease_or_job_unavailable')
            policy, _ = self._allowed(conn, job, now)
            if credential_digest is not None:
                ciphertext = conn.execute(select(validation_credential_bundles.c.secret_ciphertext).where(
                    validation_credential_bundles.c.authorization_id == policy['id'])).scalar_one()
                if hashlib.sha256(ciphertext.encode()).hexdigest() != credential_digest:
                    raise JobStopped('credentials_changed')
            return dict(policy)

    def reserve_request(self, job_id, token, credential_digest):
        """Reserve before DNS/connect; uncertain/failed requests are never refunded.

        Waits cooperatively between transactions, with lease/control checks every
        100ms. The owner/program bucket persists across jobs and processes.
        """
        while True:
            wait = self._reserve_once(job_id, token, credential_digest)
            if wait == 0:
                return
            self.check(job_id, token, credential_digest=credential_digest)
            time.sleep(min(wait, .1))

    def _reserve_once(self, job_id, token, credential_digest):
        now = int(time.time())
        with self.engine.begin() as conn:
            job = conn.execute(select(validation_jobs).where(validation_jobs.c.id == job_id)).mappings().first()
            if not job:
                raise JobStopped('lease_or_job_unavailable')
            if conn.execute(update(system_controls).where(system_controls.c.id == 'global',
                    system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount != 1:
                raise JobStopped('emergency_stop')
            if conn.execute(update(operation_controls).where(operation_controls.c.owner_id == job['owner_id'],
                    operation_controls.c.paused.is_(False)).values(paused=False)).rowcount != 1:
                raise JobStopped('operations_paused')
            policy = conn.execute(select(validation_authorizations).where(
                validation_authorizations.c.id == job['authorization_id'])).mappings().first()
            if not policy:
                raise JobStopped('authorization_unavailable')
            accounts = {job['owner_id']:('owner', 'researcher'), policy['approved_by']:('owner',)}
            for account_id, roles in sorted(accounts.items()):
                if conn.execute(update(users).where(users.c.id == account_id, users.c.active.is_(True),
                        users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                    raise JobStopped('authorization_unavailable')
            if conn.execute(update(validation_authorizations).where(
                    validation_authorizations.c.id == policy['id'], validation_authorizations.c.active.is_(True),
                    validation_authorizations.c.owner_id == job['owner_id'],
                    validation_authorizations.c.expires_at > now).values(active=True)).rowcount != 1:
                raise JobStopped('authorization_unavailable')
            secret = conn.execute(update(validation_credential_bundles).where(
                validation_credential_bundles.c.authorization_id == policy['id'],
                validation_credential_bundles.c.owner_id == job['owner_id'],
                validation_credential_bundles.c.active.is_(True), validation_credential_bundles.c.expires_at > now)
                .values(active=True).returning(validation_credential_bundles.c.secret_ciphertext)).scalar_one_or_none()
            if not secret or hashlib.sha256(secret.encode()).hexdigest() != credential_digest:
                raise JobStopped('credentials_changed')
            policy, _ = self._allowed(conn, job, int(time.time()))
            locked = conn.execute(update(validation_jobs).where(validation_jobs.c.id == job_id,
                validation_jobs.c.state == 'running', validation_jobs.c.lease_token == token,
                validation_jobs.c.lease_until > int(time.time())).values(state='running')
                .returning(validation_jobs.c.requests_reserved)).scalar_one_or_none()
            if locked is None:
                raise JobStopped('lease_or_job_unavailable')
            if locked >= 4:
                raise JobStopped('request_limit')
            rate = validation_rate_limits
            conn.execute(conflict_insert(conn, rate).values(owner_id=job['owner_id'],
                program_id=policy['program_id'], next_request_at_ms=0).on_conflict_do_nothing(
                    index_elements=[rate.c.owner_id, rate.c.program_id]))
            millis = int(time.time() * 1000)
            reserved = conn.execute(update(rate).where(rate.c.owner_id == job['owner_id'],
                rate.c.program_id == policy['program_id'], rate.c.next_request_at_ms <= millis)
                .values(next_request_at_ms=millis + 1000).returning(rate.c.next_request_at_ms)).first()
            if not reserved:
                next_start = conn.execute(select(rate.c.next_request_at_ms).where(
                    rate.c.owner_id == job['owner_id'], rate.c.program_id == policy['program_id'])).scalar_one()
                return max(.001, (next_start - millis) / 1000)
            conn.execute(update(validation_jobs).where(validation_jobs.c.id == job_id)
                .values(requests_reserved=locked + 1))
            conn.execute(insert(validation_request_reservations).values(job_id=job_id, ordinal=locked + 1,
                owner_id=job['owner_id'], authorization_id=policy['id'], reserved_at_ms=millis))
            return 0

    def prior_result(self, job):
        return None

    def _lock_publication(self, conn, job, now, credential_digest):
        if credential_digest is None:
            raise JobStopped('credential_version_required')
        if conn.execute(update(operation_controls).where(operation_controls.c.owner_id == job['owner_id'],
                operation_controls.c.paused.is_(False)).values(paused=False)).rowcount != 1:
            raise JobStopped('operations_paused')
        policy = conn.execute(select(validation_authorizations).where(
            validation_authorizations.c.id == job['authorization_id'])).mappings().first()
        if not policy:
            raise JobStopped('authorization_unavailable')
        accounts = {job['owner_id']:('owner', 'researcher'), policy['approved_by']:('owner',)}
        for account_id, roles in sorted(accounts.items()):
            if conn.execute(update(users).where(users.c.id == account_id, users.c.active.is_(True),
                    users.c.role.in_(roles)).values(active=True)).rowcount != 1:
                raise JobStopped('authorization_unavailable')
        if conn.execute(update(validation_authorizations).where(validation_authorizations.c.id == policy['id'],
                validation_authorizations.c.owner_id == job['owner_id'], validation_authorizations.c.active.is_(True),
                validation_authorizations.c.expires_at > now).values(active=True)).rowcount != 1:
            raise JobStopped('authorization_unavailable')
        ciphertext = conn.execute(update(validation_credential_bundles).where(
            validation_credential_bundles.c.authorization_id == policy['id'],
            validation_credential_bundles.c.owner_id == job['owner_id'],
            validation_credential_bundles.c.active.is_(True), validation_credential_bundles.c.expires_at > now)
            .values(active=True).returning(validation_credential_bundles.c.secret_ciphertext)).scalar_one_or_none()
        if not ciphertext or hashlib.sha256(ciphertext.encode()).hexdigest() != credential_digest:
            raise JobStopped('credentials_changed')

    def _publish(self, conn, job_id, job, policy, result):
        from .validation import validate_evidence
        reserved = conn.execute(select(validation_jobs.c.requests_reserved).where(validation_jobs.c.id == job_id)).scalar_one()
        validate_evidence(result, policy, reserved)
        now = int(time.time())
        conn.execute(insert(records).values(id=job_id, owner_id=job['owner_id'], program_id=policy['program_id'],
            kind='investigation', payload=result, created_at=now))
        finding_id = save_controlled_observation(conn, job_id, result)
        if result['outcome'] != 'not_reproduced' or finding_id is not None:
            action_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'chosenbbh-access-review:' + (finding_id or job_id)))
            action = {'action_type':'controlled_access_review', 'status':'open', 'investigation_id':job_id,
                'authorization_id':policy['id'], 'finding_id':finding_id, 'outcome':result['outcome'],
                'required_action':'Review reproduced behavior, privacy expectations and demonstrated impact before reporting',
                'report_eligible':False, 'submission_status':'not_submitted', 'paid_service_required':False}
            conn.execute(conflict_insert(conn, records).values(id=action_id, owner_id=job['owner_id'], program_id=policy['program_id'],
                kind='action', payload=action, created_at=now).on_conflict_do_update(
                    index_elements=[records.c.id], set_={'payload':action}))
            audit(conn, job['owner_id'], 'controlled_access_review_required', action_id)
        audit(conn, job['owner_id'], 'controlled_validation_recorded', job_id)
        from .retrospectives import save_retrospective
        save_retrospective(conn, job_id, result)

    def fail(self, job_id, token, code, *, retry=False):
        # Network work cannot be blindly replayed after an uncertain response.
        return super().fail(job_id, token, code, retry=False)
