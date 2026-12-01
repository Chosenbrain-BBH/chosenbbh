"""Durable local-research queue with authorization, leases and run quotas."""
from datetime import datetime, timezone
from pathlib import Path
import secrets
import time
import uuid

from sqlalchemy import select, insert, update, delete, case, exists
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.dialects.postgresql import insert as postgres_insert

from .accounts import AccessDenied, audit
from .database import (users, repository_authorizations as authorizations,
    operation_controls as controls, research_jobs as jobs, run_quotas as quotas, records, system_controls, analysis_cache,
    validation_jobs, model_assisted_jobs, model_job_requests, model_price_policies,
    model_egress_approvals, emergency_stop_locks, team_memberships)
from .policy import PolicyDenied
from .research import RepositoryGrant
from .persistence import save_investigation
from .database import repository_dependency_approvals, repository_authorizations, repository_language_approvals
from .database import configuration_jobs, source_analysis_jobs, source_model_jobs, scanner_jobs
from .database import (source_security_jobs,
    source_security_recheck_jobs)
from .dependency_manifests import validate_paths


class JobStopped(AccessDenied):
    pass


def backfill_emergency_stop_locks(conn) -> None:
    """Preserve a pre-upgrade global stop until every active owner clears it."""
    stopped = conn.execute(select(system_controls.c.emergency_stopped).where(
        system_controls.c.id == "global")).scalar_one_or_none()
    if stopped:
        for owner_id in conn.execute(select(users.c.id).where(
                users.c.role == "owner", users.c.active.is_(True))).scalars():
            conn.execute(insert(emergency_stop_locks).values(
                owner_id=owner_id, created_at=int(time.time())))


class ResearchQueue:
    job_table = jobs
    authorization_table = authorizations
    all_job_tables = (jobs, validation_jobs, configuration_jobs)

    def __init__(self, engine):
        self.engine = engine

    def _insert(self, table):
        return (postgres_insert if self.engine.dialect.name == "postgresql" else sqlite_insert)(table)

    @staticmethod
    def _active_authority(conn, policy):
        approved_by = policy['approved_by']
        owner_id = policy['owner_id']
        approver = conn.execute(select(users.c.id).where(
            users.c.id == approved_by, users.c.active.is_(True),
            users.c.role == 'owner')).first()
        if not approver:
            return False
        if owner_id == approved_by:
            return True
        return conn.execute(select(team_memberships.c.user_id).where(
            team_memberships.c.owner_id == approved_by,
            team_memberships.c.user_id == owner_id,
            team_memberships.c.active.is_(True))).first() is not None

    def approve_repository(self, approver_id, grant):
        """Trusted operator setup; never accepts arbitrary paths through HTTP."""
        jobs, authorizations = self.job_table, self.authorization_table
        grant.require(grant.owner_id, grant.program_id)
        if grant.dependency_manifests:
            raise PolicyDenied('Register Python approval first, then approve exact dependency manifests separately')
        if grant.max_files > 200 or grant.max_bytes > 2_000_000:
            raise PolicyDenied("Approval exceeds supported resource limits")
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            approver = conn.execute(select(users).where(users.c.id == approver_id,
                users.c.active.is_(True), users.c.role == "owner")).first()
            recipient = conn.execute(select(users).where(users.c.id == grant.owner_id,
                users.c.active.is_(True), users.c.role.in_(["owner", "researcher"]))).first()
            if not approver or not recipient:
                raise AccessDenied("Repository approval requires an active owner and research account")
            if not self._active_authority(conn, {
                    'approved_by': approver_id, 'owner_id': grant.owner_id}):
                raise AccessDenied("Repository account must belong to the approving owner team")
            conn.execute(insert(authorizations).values(id=identifier, owner_id=grant.owner_id,
                approved_by=approver_id, program_id=grant.program_id, root=str(grant.root),
                policy_reference=grant.policy_reference, expires_at=int(grant.expires_at.timestamp()),
                active=True, max_bytes=grant.max_bytes, max_files=grant.max_files))
            if grant.source_language == 'go':
                conn.execute(insert(repository_language_approvals).values(
                    authorization_id=identifier, source_language='go'))
            conn.execute(self._insert(controls).values(owner_id=grant.owner_id, paused=False,
                daily_run_limit=10).on_conflict_do_nothing(index_elements=[controls.c.owner_id]))
            audit(conn, approver_id, "repository_authorization_approved", identifier)
        return identifier

    def approve_dependency_manifests(self, approver_id, authorization_id, paths, policy_reference):
        paths = validate_paths(paths)
        if not isinstance(policy_reference, str) or not 1 <= len(policy_reference.strip()) <= 2000:
            raise ValueError('Dependency read policy reference required')
        with self.engine.begin() as conn:
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            approval = conn.execute(select(authorizations).where(authorizations.c.id == authorization_id,
                authorizations.c.approved_by == approver_id, authorizations.c.active.is_(True),
                authorizations.c.expires_at > int(time.time()))).mappings().first()
            approver = conn.execute(select(users.c.id).where(users.c.id == approver_id,
                users.c.active.is_(True), users.c.role == 'owner')).first()
            if not approval or not approver:
                raise AccessDenied('Dependency approval requires the original active repository approver')
            if conn.execute(select(repository_language_approvals.c.authorization_id).where(
                    repository_language_approvals.c.authorization_id == authorization_id)).first():
                raise PolicyDenied('Go syntax jobs do not support dependency manifests')
            if conn.execute(select(jobs.c.id).where(jobs.c.authorization_id == authorization_id,
                    jobs.c.state.in_(['queued', 'running', 'paused', 'blocked'])).limit(1)).first():
                raise ValueError('Finish or cancel pending research before adding dependency access')
            if conn.execute(select(repository_dependency_approvals.c.authorization_id).where(
                    repository_dependency_approvals.c.authorization_id == authorization_id)).first():
                raise ValueError('Dependency approval is immutable; register a new repository approval')
            conn.execute(insert(repository_dependency_approvals).values(authorization_id=authorization_id,
                approved_by=approver_id, manifest_paths=list(paths), policy_reference=policy_reference.strip(),
                active=True, created_at=int(time.time())))
            audit(conn, approver_id, 'repository_dependencies_approved', authorization_id)

    def enqueue(self, actor, authorization_id, dedupe_key, *, price_policy_id=None, _request_writer=None):
        jobs, authorizations = self.job_table, self.authorization_table
        if _request_writer is not None and (not callable(_request_writer) or jobs is not self.all_job_tables[0]):
            raise ValueError('Trusted research request writer required')
        if price_policy_id is not None:
            if jobs is not self.all_job_tables[0] or not isinstance(price_policy_id, str):
                raise AccessDenied('Model request unavailable')
            from .model_billing import ModelPrices
            with self.engine.connect() as conn:
                data = conn.execute(select(model_egress_approvals).join(model_price_policies,
                    model_price_policies.c.egress_id == model_egress_approvals.c.id).where(
                    model_price_policies.c.id == price_policy_id,
                    model_price_policies.c.owner_id == actor['id'],
                    model_egress_approvals.c.authorization_id == authorization_id)).mappings().first()
            if not data:
                raise AccessDenied('Model request unavailable')
            ModelPrices(self.engine).require(price_policy_id, data['provider'], data['model'], data['destination_origin'])
        if actor["role"] not in {"owner", "researcher"} or not 1 <= len(dedupe_key) <= 200:
            raise AccessDenied("Job request is not permitted")
        now = int(time.time())
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            if jobs is validation_jobs or self.authorization_table is repository_authorizations:
                # Serialize manual validation with allocation, and source enqueue
                # with exact dependency-scope attachment's pending-work check.
                conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                    .values(emergency_stopped=system_controls.c.emergency_stopped))
            authorization = conn.execute(select(authorizations).where(authorizations.c.id == authorization_id,
                authorizations.c.owner_id == actor["id"], authorizations.c.active.is_(True),
                authorizations.c.expires_at > now)).mappings().first()
            if not authorization:
                raise AccessDenied("Authorization unavailable")
            if not self._active_authority(conn, authorization):
                raise AccessDenied("Authorization owner is inactive or no longer controls this team")
            if price_policy_id is not None:
                from .model_profiles import language, profile
                if data['profile_sha256'] != profile(language(conn, authorization_id))[0]:
                    raise AccessDenied('Model request profile differs from repository language')
            conn.execute(self._insert(jobs).values(id=identifier, owner_id=actor["id"],
                authorization_id=authorization_id, dedupe_key=dedupe_key, state="queued", attempts=0,
                available_at=now, created_at=now).on_conflict_do_nothing(index_elements=[jobs.c.owner_id, jobs.c.dedupe_key]))
            job = conn.execute(select(jobs).where(jobs.c.owner_id == actor["id"], jobs.c.dedupe_key == dedupe_key)).mappings().one()
            if job["authorization_id"] != authorization_id:
                raise AccessDenied("Duplicate key refers to another authorization")
            if jobs is self.all_job_tables[0]:
                prior = conn.execute(select(model_job_requests.c.price_policy_id).where(
                    model_job_requests.c.job_id == job['id'])).scalar_one_or_none()
                if job['id'] != identifier and prior != price_policy_id:
                    raise AccessDenied('Duplicate key refers to different model assistance')
                if job['id'] == identifier and price_policy_id is not None:
                    conn.execute(insert(model_job_requests).values(job_id=identifier,
                        price_policy_id=price_policy_id, created_at=now))
            if jobs is validation_jobs:
                from .asset_attempts import mark
                mark(conn, authorization, job)
            if _request_writer is not None:
                _request_writer(conn, job['id'])
            if job["id"] == identifier:
                audit(conn, actor["id"], "research_job_queued", identifier)
            return job["id"]

    def _allowed(self, conn, job, now):
        jobs, authorizations = self.job_table, self.authorization_table
        system = conn.execute(select(system_controls).where(system_controls.c.id == "global")).mappings().first()
        if not system:
            raise JobStopped("authorization_unavailable")
        if system["emergency_stopped"]:
            raise JobStopped("emergency_stop")
        account = conn.execute(select(users.c.id).where(users.c.id == job["owner_id"],
            users.c.active.is_(True), users.c.role.in_(["owner", "researcher"]))).first()
        policy = conn.execute(select(authorizations).where(authorizations.c.id == job["authorization_id"],
            authorizations.c.owner_id == job["owner_id"], authorizations.c.active.is_(True),
            authorizations.c.expires_at > now)).mappings().first()
        control = conn.execute(select(controls).where(controls.c.owner_id == job["owner_id"])).mappings().first()
        if (not account or not policy or not control
                or not self._active_authority(conn, policy)):
            raise JobStopped("authorization_unavailable")
        if self.authorization_table is repository_authorizations:
            dependency = self._dependency_approval(conn, policy)
            language = conn.execute(select(repository_language_approvals.c.source_language).where(
                repository_language_approvals.c.authorization_id == policy['id'])).scalar_one_or_none()
            if language is not None and (language != 'go' or dependency):
                raise JobStopped('authorization_unavailable')
        if control["paused"]:
            raise JobStopped("operations_paused")
        return policy, control

    def _dependency_approval(self, conn, policy):
        value = conn.execute(select(repository_dependency_approvals).where(
            repository_dependency_approvals.c.authorization_id == policy['id'])).mappings().first()
        if value is not None:
            if (not value['active'] or value['approved_by'] != policy['approved_by']
                    or not conn.execute(select(users.c.id).where(users.c.id == value['approved_by'],
                        users.c.active.is_(True), users.c.role == 'owner')).first()):
                raise JobStopped('dependency_authorization_unavailable')
            try:
                validate_paths(value['manifest_paths'])
            except ValueError as exc:
                raise JobStopped('dependency_authorization_unavailable') from exc
            if not isinstance(value['policy_reference'], str) or not 1 <= len(value['policy_reference'].strip()) <= 2000:
                raise JobStopped('dependency_authorization_unavailable')
        return value

    def claim(self, *, model_assisted=False, requested_models=False, observation_only=False):
        jobs, authorizations = self.job_table, self.authorization_table
        if type(model_assisted) is not bool or model_assisted and jobs is not self.all_job_tables[0]:
            raise ValueError("Model assistance is supported only for static research jobs")
        if (type(requested_models) is not bool or requested_models and
                (not model_assisted or jobs is not self.all_job_tables[0])):
            raise ValueError('Requested model jobs require a configured model worker')
        if type(observation_only) is not bool or observation_only and not requested_models:
            raise ValueError('Stored observation jobs require requested model mode')
        now = int(time.time())
        # Recovery commits before taking account locks, avoiding opposite lock order
        # between expired-job recovery and result publication.
        with self.engine.begin() as conn:
            # Recover every job kind so an expired validation lease cannot block
            # static work when its dedicated worker is unavailable.
            for table in self.all_job_tables:
                if table is configuration_jobs:
                    # Its dedicated worker owns recovery; other claimers only
                    # inspect active configuration leases for account backpressure.
                    continue
                if table is validation_jobs:
                    conn.execute(update(table).where(table.c.state == "running", table.c.lease_until <= now)
                        .values(state="failed", error_code="lease_expired", lease_token=None, lease_until=None))
                else:
                    conn.execute(update(table).where(table.c.state == "running", table.c.lease_until <= now,
                        table.c.id.in_(select(model_assisted_jobs.c.job_id))).values(state="failed",
                        error_code="model_attempt_requires_review", lease_token=None, lease_until=None))
                    conn.execute(update(table).where(table.c.state == "running", table.c.lease_until <= now,
                        table.c.attempts >= 3).values(state="failed", error_code="attempt_limit", lease_token=None, lease_until=None))
                    conn.execute(update(table).where(table.c.state == "running", table.c.lease_until <= now,
                        table.c.attempts < 3).values(state="queued", available_at=now, error_code="lease_expired", lease_token=None, lease_until=None))
        with self.engine.begin() as conn:
            query = select(jobs).where(jobs.c.state == "queued", jobs.c.available_at <= now, jobs.c.attempts < 3)
            if observation_only:
                query = query.where(jobs.c.dedupe_key.startswith('model-observations-v1:', autoescape=True))
            if jobs is self.all_job_tables[0]:
                model_ids = select(model_job_requests.c.job_id)
                query = query.where(jobs.c.id.in_(model_ids) if requested_models else jobs.c.id.not_in(model_ids))
            candidates = conn.execute(query.order_by(jobs.c.created_at, jobs.c.id).limit(100)).mappings().all()
            for job in candidates:
                if jobs is self.all_job_tables[0] and conn.execute(select(model_assisted_jobs.c.job_id).where(
                        model_assisted_jobs.c.job_id == job["id"])).first():
                    conn.execute(update(jobs).where(jobs.c.id == job["id"], jobs.c.state == "queued").values(
                        state="failed", error_code="model_attempt_requires_review"))
                    continue
                try:
                    policy, control = self._allowed(conn, job, now)
                except JobStopped as exc:
                    state = "paused" if str(exc) in {"operations_paused", "emergency_stop"} else "blocked"
                    conn.execute(update(jobs).where(jobs.c.id == job["id"], jobs.c.state == "queued").values(state=state, error_code=str(exc)))
                    continue
                # Per-account serial execution, including across different workers.
                lock = conn.execute(update(controls).where(controls.c.owner_id == job["owner_id"],
                    controls.c.paused.is_(False)).values(paused=False))
                if lock.rowcount != 1:
                    continue
                # A limit change can commit while this worker waits for the
                # account lock. Reserve against the serialized current value.
                control = conn.execute(select(controls).where(
                    controls.c.owner_id == job["owner_id"])).mappings().one()
                busy = any(conn.execute(select(table.c.id).where(table.c.owner_id == job["owner_id"],
                    table.c.state.in_(["running", "committing"]))).first() for table in self.all_job_tables+(source_analysis_jobs,source_model_jobs,scanner_jobs))
                if busy:
                    continue
                token = secrets.token_hex(32)
                claimed = conn.execute(update(jobs).where(jobs.c.id == job["id"], jobs.c.state == "queued").values(
                    state="running", attempts=jobs.c.attempts + 1, lease_token=token, lease_until=now + 120, error_code=None))
                if claimed.rowcount != 1:
                    continue
                day = now // 86400
                conn.execute(self._insert(quotas).values(owner_id=job["owner_id"], utc_day=day, used=0)
                    .on_conflict_do_nothing(index_elements=[quotas.c.owner_id, quotas.c.utc_day]))
                reserved = conn.execute(update(quotas).where(quotas.c.owner_id == job["owner_id"], quotas.c.utc_day == day,
                    quotas.c.used < control["daily_run_limit"]).values(used=quotas.c.used + 1))
                if reserved.rowcount != 1:
                    conn.execute(update(jobs).where(jobs.c.id == job["id"]).values(state="queued",
                        attempts=jobs.c.attempts - 1, available_at=(day + 1) * 86400, lease_token=None, lease_until=None, error_code="daily_run_limit"))
                    continue
                audit(conn, job["owner_id"], "research_job_claimed", job["id"])
                if model_assisted:
                    conn.execute(self._insert(model_assisted_jobs).values(job_id=job["id"],
                        lease_token=token, started_at=now))
                claimed_job = dict(job, state="running", lease_token=token, lease_until=now + 120, attempts=job["attempts"] + 1)
                if requested_models:
                    claimed_job['price_policy_id'] = conn.execute(select(model_job_requests.c.price_policy_id)
                        .where(model_job_requests.c.job_id == job['id'])).scalar_one()
                return claimed_job
        return None

    def check(self, job_id, token):
        jobs, authorizations = self.job_table, self.authorization_table
        now = int(time.time())
        with self.engine.begin() as conn:
            job = conn.execute(select(jobs).where(jobs.c.id == job_id, jobs.c.state == "running",
                jobs.c.lease_token == token, jobs.c.lease_until > now)).mappings().first()
            if not job:
                raise JobStopped("lease_or_job_unavailable")
            policy, _ = self._allowed(conn, job, now)
            dependency = self._dependency_approval(conn, policy)
            language = conn.execute(select(repository_language_approvals.c.source_language).where(
                repository_language_approvals.c.authorization_id == policy['id'])).scalar_one_or_none()
            if language is not None and language != 'go':
                raise JobStopped('authorization_unavailable')
            if language == 'go' and dependency:
                raise JobStopped('authorization_unavailable')
            grant = RepositoryGrant(job["owner_id"], policy["program_id"], Path(policy["root"]),
                policy["policy_reference"], datetime.fromtimestamp(policy["expires_at"], timezone.utc), True,
                policy["max_bytes"], policy["max_files"],
                validate_paths(dependency['manifest_paths']) if dependency else (),
                dependency['policy_reference'] if dependency else '', language or 'python')
            if str(grant.root) != policy["root"]:
                raise JobStopped("authorization_unavailable")
            try:
                grant.require(job["owner_id"], policy["program_id"])
            except PolicyDenied as exc:
                raise JobStopped("authorization_unavailable") from exc
            # A checkpoint proves this worker is still making progress. Renew
            # only its live lease: an expired/replaced token cannot recover here.
            if job['lease_until'] <= now + 60:
                renewed = conn.execute(update(jobs).where(jobs.c.id == job_id,
                    jobs.c.state == 'running', jobs.c.lease_token == token,
                    jobs.c.lease_until > now).values(lease_until=now + 120))
                if renewed.rowcount != 1:
                    raise JobStopped('lease_or_job_unavailable')
            return grant

    def prior_result(self, job):
        jobs, authorizations = self.job_table, self.authorization_table
        with self.engine.connect() as conn:
            if job.get('price_policy_id') is not None:
                query = select(records.c.id, records.c.payload).join(jobs, jobs.c.result_record_id == records.c.id)
                query = query.join(model_job_requests, model_job_requests.c.job_id == jobs.c.id).where(
                    model_job_requests.c.price_policy_id == job['price_policy_id'], jobs.c.state == 'succeeded',
                    jobs.c.authorization_id == job['authorization_id']).order_by(records.c.created_at.desc(), records.c.id.desc()).limit(1)
            else:
                query = select(records.c.id, records.c.payload).join(analysis_cache,
                    analysis_cache.c.investigation_id == records.c.id).where(analysis_cache.c.authorization_id == job['authorization_id'])
            row = conn.execute(query.where(records.c.owner_id == job['owner_id'])).mappings().first()
            return dict(row["payload"], record_id=row["id"]) if row else None

    def finish(self, job_id, token, result, *, credential_digest=None):
        jobs, authorizations = self.job_table, self.authorization_table
        now = int(time.time())
        with self.engine.begin() as conn:
            job = conn.execute(select(jobs).where(jobs.c.id == job_id)).mappings().one()
            if conn.execute(update(system_controls).where(system_controls.c.id == "global",
                system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount != 1:
                raise JobStopped("emergency_stop")
            self._lock_publication(conn, job, now, credential_digest)
            policy, _ = self._allowed(conn, job, int(time.time()))
            if self.authorization_table is repository_authorizations:
                language = conn.execute(select(repository_language_approvals.c.source_language).where(
                    repository_language_approvals.c.authorization_id == policy['id'])).scalar_one_or_none()
                if (language is not None and language != 'go'
                        or result.get('source_language', 'python') != (language or 'python')):
                    raise JobStopped('result_authorization_mismatch')
            if (result.get("owner_id"), result.get("program_id"), result.get("policy_reference")) != (
                    job["owner_id"], policy["program_id"], policy["policy_reference"]):
                raise JobStopped("result_authorization_mismatch")
            fenced = conn.execute(update(jobs).where(jobs.c.id == job_id, jobs.c.state == "running",
                jobs.c.lease_token == token, jobs.c.lease_until > int(time.time())).values(state="committing"))
            if fenced.rowcount != 1:
                raise JobStopped("lease_or_job_unavailable")
            self._publish(conn, job_id, job, policy, result)
            conn.execute(update(jobs).where(jobs.c.id == job_id).values(state="succeeded",
                result_record_id=job_id, lease_token=None, lease_until=None))
            audit(conn, job["owner_id"], "research_job_succeeded", job_id)

    def _lock_publication(self, conn, job, now, credential_digest):
        if self.authorization_table is repository_authorizations:
            from .repository_advisories import RepositoryAdvisories
            RepositoryAdvisories(self.engine).lock_accounts(conn,job['authorization_id'])
        requested = conn.execute(select(model_job_requests.c.price_policy_id).where(
            model_job_requests.c.job_id == job['id'])).scalar_one_or_none()
        if requested is not None:
            from .model_billing import ModelPrices
            data = conn.execute(select(model_egress_approvals).join(model_price_policies,
                model_price_policies.c.egress_id == model_egress_approvals.c.id).where(
                model_price_policies.c.id == requested,
                model_egress_approvals.c.authorization_id == job['authorization_id'],
                model_price_policies.c.owner_id == job['owner_id'])).mappings().first()
            if not data:
                raise JobStopped('authorization_unavailable')
            ModelPrices(self.engine)._require(conn, requested, data['provider'], data['model'], data['destination_origin'])
        for table, condition, values in [
            (controls, (controls.c.owner_id == job["owner_id"]) & controls.c.paused.is_(False), {"paused": False}),
            (users, (users.c.id == job["owner_id"]) & users.c.active.is_(True), {"active": True}),
            (self.authorization_table, (self.authorization_table.c.id == job["authorization_id"])
                & self.authorization_table.c.active.is_(True)
                & (self.authorization_table.c.expires_at > now), {"active": True}),
        ]:
            if conn.execute(update(table).where(condition).values(**values)).rowcount != 1:
                raise JobStopped("operations_paused" if table is controls else "authorization_unavailable")

    def _publish(self, conn, job_id, job, policy, result):
        from .repository_advisories import RepositoryAdvisories
        from .database import investigation_advisory_contexts
        result,context = RepositoryAdvisories(self.engine).prepare_publication(conn,job,policy,result)
        save_investigation(conn, job_id, result)
        if context is not None:
            conn.execute(insert(investigation_advisory_contexts).values(**context))
        conn.execute(self._insert(analysis_cache).values(authorization_id=job["authorization_id"], investigation_id=job_id)
            .on_conflict_do_update(index_elements=[analysis_cache.c.authorization_id], set_={"investigation_id": job_id}))

    def fail(self, job_id, token, code, *, retry=False):
        jobs, authorizations = self.job_table, self.authorization_table
        now = int(time.time())
        with self.engine.begin() as conn:
            job = conn.execute(select(jobs).where(jobs.c.id == job_id, jobs.c.state == "running",
                jobs.c.lease_token == token)).mappings().first()
            if not job:
                return
            state = "queued" if retry and job["attempts"] < 3 else "failed"
            if code in {"operations_paused", "emergency_stop"}:
                state = "paused"
            elif code == "authorization_unavailable":
                state = "blocked"
            if jobs is self.all_job_tables[0] and conn.execute(select(model_assisted_jobs.c.job_id).where(
                    model_assisted_jobs.c.job_id == job_id)).first() and state in {"queued", "paused"}:
                state = "failed"
                code = "model_attempt_requires_review"
            conn.execute(update(jobs).where(jobs.c.id == job_id, jobs.c.lease_token == token).values(
                state=state, error_code=code, available_at=now + 30 * job["attempts"],
                attempts=job["attempts"] - 1 if state == "paused" else job["attempts"], lease_token=None, lease_until=None))
            audit(conn, job["owner_id"], "research_job_" + state, job_id)

    def pause(self, actor, paused):
        jobs, authorizations = self.job_table, self.authorization_table
        if actor["role"] not in {"owner", "researcher"}:
            raise AccessDenied("Operation control is not permitted")
        with self.engine.begin() as conn:
            # Serialize account resume with global stop changes, using the same
            # global-first lock order as job publication and funded dispatch.
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            conn.execute(self._insert(controls).values(owner_id=actor["id"], paused=paused, daily_run_limit=10)
                .on_conflict_do_nothing(index_elements=[controls.c.owner_id]))
            conn.execute(update(controls).where(controls.c.owner_id == actor["id"]).values(paused=paused))
            globally_running = conn.execute(select(system_controls.c.id).where(
                system_controls.c.id == 'global', system_controls.c.emergency_stopped.is_(False))).first()
            if not paused and globally_running:
                for table in self.all_job_tables:
                    conn.execute(update(table).where(table.c.owner_id == actor["id"], table.c.state == "paused",
                        table.c.error_code.in_(['operations_paused', 'emergency_stop']),
                        exists(select(users.c.id).where(users.c.id == table.c.owner_id,
                            users.c.active.is_(True), users.c.role.in_(['owner', 'researcher'])))).values(
                        state="queued", available_at=int(time.time()), error_code=None))
            audit(conn, actor["id"], "operations_paused" if paused else "operations_resumed", actor["id"])

    def list_repository_authorizations(self, actor):
        """Owned review metadata only; never expose server paths or grant access."""
        with self.engine.connect() as conn:
            if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                    users.c.active.is_(True), users.c.role == actor['role'],
                    users.c.role.in_(['owner', 'researcher']))).first():
                raise AccessDenied('Owned repository authorizations unavailable')
            rows = [dict(row) for row in conn.execute(select(
                authorizations.c.id, authorizations.c.program_id,
                authorizations.c.policy_reference, authorizations.c.expires_at,
                authorizations.c.active, authorizations.c.max_bytes,
                authorizations.c.max_files).where(authorizations.c.owner_id == actor['id'])
                .order_by(authorizations.c.expires_at.desc(), authorizations.c.id).limit(200)).mappings()]
        return {'authorizations': rows, 'observed_at': int(time.time()), 'limit': 200}

    def list_jobs(self, actor):
        jobs, authorizations = self.job_table, self.authorization_table
        if actor.get("role") == "reviewer":
            return []
        with self.engine.connect() as conn:
            query = select(jobs)
            if jobs is self.all_job_tables[0]:
                query = select(jobs, model_job_requests.c.price_policy_id).outerjoin(model_job_requests,
                    model_job_requests.c.job_id == jobs.c.id)
            rows = conn.execute(query.where(jobs.c.owner_id == actor["id"])
                .order_by(case((jobs.c.state.in_(['running', 'committing']), 0),
                    (jobs.c.state.in_(['queued', 'paused', 'blocked']), 1), else_=2),
                    jobs.c.created_at.desc(), jobs.c.id).limit(200)).mappings()
            return [{key: value for key, value in row.items() if key not in {"lease_token", "dedupe_key"}} for row in rows]

    def cancel(self, actor, identifier):
        jobs, authorizations = self.job_table, self.authorization_table
        if actor["role"] not in {"owner", "researcher"}:
            raise AccessDenied("Job cancellation not permitted")
        with self.engine.begin() as conn:
            changed = conn.execute(update(jobs).where(jobs.c.id == identifier, jobs.c.owner_id == actor["id"],
                jobs.c.state.in_(["queued", "running", "paused", "blocked"])).values(
                    state="cancelled", lease_token=None, lease_until=None, error_code="owner_cancelled"))
            if changed.rowcount != 1:
                raise AccessDenied("Job unavailable or already terminal")
            audit(conn, actor["id"], "research_job_cancelled", identifier)

    def revoke_authorization(self, approver_id, identifier):
        jobs, authorizations = self.job_table, self.authorization_table
        with self.engine.begin() as conn:
            changed = conn.execute(update(authorizations).where(authorizations.c.id == identifier,
                authorizations.c.approved_by == approver_id).values(active=False))
            if changed.rowcount != 1:
                raise AccessDenied("Authorization unavailable")
            audit(conn, approver_id, "repository_authorization_revoked", identifier)

    def emergency_stop(self, actor, stopped):
        jobs, authorizations = self.job_table, self.authorization_table
        if actor["role"] != "owner":
            raise AccessDenied("Global emergency controls require an owner")
        with self.engine.begin() as conn:
            if not conn.execute(select(users.c.id).where(
                    users.c.id == actor['id'], users.c.role == 'owner',
                    users.c.active.is_(True))).first():
                raise AccessDenied("Active owner required")
            if stopped:
                conn.execute(self._insert(emergency_stop_locks).values(
                    owner_id=actor['id'], created_at=int(time.time()))
                    .on_conflict_do_nothing(index_elements=[emergency_stop_locks.c.owner_id]))
            else:
                removed = conn.execute(delete(emergency_stop_locks).where(
                    emergency_stop_locks.c.owner_id == actor['id']))
                if removed.rowcount != 1:
                    raise AccessDenied("This owner has no active emergency stop")
            remaining = conn.execute(select(emergency_stop_locks.c.owner_id).limit(1)).first()
            conn.execute(update(system_controls).where(
                system_controls.c.id == "global").values(
                    emergency_stopped=remaining is not None))
            if stopped:
                now = int(time.time())
                conn.execute(update(source_security_recheck_jobs).where(
                    source_security_recheck_jobs.c.state.in_(
                        ("queued", "running"))).values(
                    state="cancelled", result=None,
                    error_code="emergency_stop", finished_at=now,
                    lease_token=None, lease_until=None))
                conn.execute(update(source_security_jobs).where(
                    source_security_jobs.c.state.in_(
                        ("queued", "running"))).values(
                    state="cancelled", result=None,
                    error_code="emergency_stop", finished_at=now,
                    lease_token=None, lease_until=None))
            if not stopped and remaining is None:
                for table in self.all_job_tables:
                    conn.execute(update(table).where(table.c.state == "paused",
                        table.c.error_code.in_(['operations_paused', 'emergency_stop']),
                        exists(select(controls.c.owner_id).where(controls.c.owner_id == table.c.owner_id,
                            controls.c.paused.is_(False))),
                        exists(select(users.c.id).where(users.c.id == table.c.owner_id,
                            users.c.active.is_(True), users.c.role.in_(['owner', 'researcher'])))).values(
                        state="queued", available_at=int(time.time()), error_code=None))
            audit(conn, actor["id"], "emergency_stop_enabled" if stopped else "emergency_stop_cleared", actor['id'])
