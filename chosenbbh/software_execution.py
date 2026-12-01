"""Durable single-use offline execution permission; no API or runner dispatch here."""
import re
import json
import time
import uuid
from sqlalchemy import select, update, insert
from .accounts import AccessDenied, audit
from .database import (software_execution_approvals as approvals,
    software_execution_attempts as attempts, operation_controls, system_controls, records, audit_events)
from .improvements import digest
from .persistence import conflict_insert
from .software_checks import SoftwareChecks
from .software_sandbox import MAX_OUTPUT

VERSION = 'software-execution-permission-v1'
PROFILE = 'offline-rootless-python-v1'


def validate_observation(binding, result):
    keys = {'version','snapshot_sha256','image','modules','reason','exit_code',
        'output_sha256','output_bytes_observed','elapsed_ms',
        'candidate_process_output_trusted','release_gates_satisfied','production_change_authorized'}
    if (not isinstance(result, dict) or set(result) != keys
            or result['version'] != 'software-offline-tests-v1'
            or result['snapshot_sha256'] != binding['candidate_snapshot_sha256']
            or result['image'] != binding['image'] or result['modules'] != binding['modules']
            or result['reason'] not in {'exited','out_of_memory','timeout','output_limit'}
            or (result['reason'] in {'exited','out_of_memory'} and
                (type(result['exit_code']) is not int or not 0 <= result['exit_code'] <= 255))
            or (result['reason'] in {'timeout','output_limit'} and result['exit_code'] is not None)
            or not isinstance(result['output_sha256'], str)
            or not re.fullmatch(r'[0-9a-f]{64}', result['output_sha256'])
            or type(result['output_bytes_observed']) is not int
            or not 0 <= result['output_bytes_observed'] <= MAX_OUTPUT+65536
            or type(result['elapsed_ms']) is not int or not 0 <= result['elapsed_ms'] <= 1000000
            or result['candidate_process_output_trusted'] is not False
            or result['release_gates_satisfied'] != []
            or result['production_change_authorized'] is not False):
        raise ValueError('Bounded untrusted offline observations required')


class SoftwareExecution:
    observation_type = "software_offline_test_observation"
    observation_version = VERSION

    def _validate_result(self, binding, result):
        validate_observation(binding, result)

    def __init__(self, engine):
        self.engine = engine
        self.checks = SoftwareChecks(engine)

    def _ready(self, conn, actor, proposal_id, *, lock=False):
        system = select(system_controls.c.emergency_stopped).where(system_controls.c.id == 'global')
        operation = select(operation_controls.c.paused).where(operation_controls.c.owner_id == actor['id'])
        # Global before account locks matches recovery's ordering. Publication
        # and begin serialize with emergency stop and owner pause on PostgreSQL.
        if lock:
            system, operation = system.with_for_update(), operation.with_for_update()
        stopped = conn.execute(system).scalar_one_or_none()
        self.checks.proposals._active(conn, actor, lock=lock)
        paused = conn.execute(operation).scalar_one_or_none()
        if stopped is not False or paused is not False:
            raise AccessDenied('Offline software execution stopped')
        proposal, artifact = self.checks._development(conn, actor, proposal_id)
        return proposal, artifact

    def _binding(self, conn, actor, proposal_id, binding, *, lock=False):
        proposal, artifact = self._ready(conn, actor, proposal_id, lock=lock)
        keys = {'version','artifact_sha256','candidate_snapshot_sha256',
                'image','modules','timeout_seconds','profile'}
        if (not isinstance(binding, dict) or set(binding) != keys
                or binding['version'] != VERSION or binding['profile'] != PROFILE
                or binding['artifact_sha256'] != digest(artifact)
                or binding['candidate_snapshot_sha256'] != artifact['workspace_manifest_sha256']
                or not isinstance(binding['candidate_snapshot_sha256'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', binding['candidate_snapshot_sha256'])
                or not isinstance(binding['image'], str)
                or not re.fullmatch(r'sha256:[0-9a-f]{64}', binding['image'])
                or type(binding['timeout_seconds']) is not int
                or not 1 <= binding['timeout_seconds'] <= 120
                or not isinstance(binding['modules'], list) or not 1 <= len(binding['modules']) <= 16
                or any(not isinstance(item, str) or not re.fullmatch(r'tests\.test_[A-Za-z0-9_]+', item)
                       for item in binding['modules'])
                or len(set(binding['modules'])) != len(binding['modules'])):
            raise ValueError('Exact offline execution binding required')
        return proposal

    def approve(self, actor, proposal_id, request_key, binding, *, expires_at, execution_consent):
        now = int(time.time())
        if (execution_consent is not True or type(expires_at) is not int
                or not now < expires_at <= now+3600
                or not isinstance(request_key, str) or not 1 <= len(request_key) <= 200
                or not request_key.strip()):
            raise ValueError('Explicit bounded offline execution consent required')
        with self.engine.begin() as conn:
            self._ready(conn, actor, proposal_id, lock=True)
            self._binding(conn, actor, proposal_id, binding)
            identifier = str(uuid.uuid4())
            created = conn.execute(conflict_insert(conn, approvals).values(id=identifier,
                owner_id=actor['id'], proposal_id=proposal_id, request_key=request_key,
                binding=binding, active=True, expires_at=expires_at, created_at=now)
                .on_conflict_do_nothing(index_elements=[approvals.c.owner_id, approvals.c.request_key])
                .returning(approvals.c.id)).scalar_one_or_none()
            row = conn.execute(select(approvals).where(approvals.c.owner_id == actor['id'],
                approvals.c.request_key == request_key)).mappings().one()
            if row['proposal_id'] != proposal_id or row['binding'] != binding or row['expires_at'] != expires_at:
                raise ValueError('Offline execution request key changed')
            if created: audit(conn, actor['id'], 'software_execution_approved', identifier)
            return dict(row)

    def _grant(self, conn, actor, identifier, binding, *, lock=False):
        row = conn.execute(select(approvals).where(approvals.c.id == identifier,
            approvals.c.owner_id == actor['id'])).mappings().first()
        if not row or not row['active'] or row['expires_at'] <= int(time.time()):
            raise AccessDenied('Owned offline execution permission unavailable')
        self._binding(conn, actor, row['proposal_id'], binding, lock=lock)
        # Revocation can commit while publication waits for the account lock.
        # Re-read under that lock rather than relying on the earlier snapshot.
        if lock:
            row = conn.execute(select(approvals).where(approvals.c.id == identifier,
                approvals.c.owner_id == actor['id'])).mappings().one()
            if not row['active'] or row['expires_at'] <= int(time.time()):
                raise AccessDenied('Offline execution permission changed')
        if row['binding'] != binding:
            raise AccessDenied('Offline execution review changed')
        return row

    def begin(self, actor, approval_id, binding):
        with self.engine.begin() as conn:
            self._grant(conn, actor, approval_id, binding, lock=True)
            identifier = str(uuid.uuid4())
            created = conn.execute(conflict_insert(conn, attempts).values(id=identifier,
                approval_id=approval_id, owner_id=actor['id'], state='running', created_at=int(time.time()))
                .on_conflict_do_nothing(index_elements=[attempts.c.approval_id])
                .returning(attempts.c.id)).scalar_one_or_none()
            if not created:
                raise AccessDenied('Offline execution already attempted; automatic replay forbidden')
            audit(conn, actor['id'], 'software_execution_started', identifier)
            return identifier

    def check(self, actor, identifier, binding):
        with self.engine.connect() as conn:
            row = conn.execute(select(attempts).where(attempts.c.id == identifier,
                attempts.c.owner_id == actor['id'], attempts.c.state == 'running')).mappings().first()
            if not row: raise AccessDenied('Owned running offline execution unavailable')
            self._grant(conn, actor, row['approval_id'], binding)

    def revoke(self, actor, identifier):
        with self.engine.begin() as conn:
            self.checks.proposals._active(conn, actor, lock=True)
            row = conn.execute(select(approvals).where(approvals.c.id == identifier,
                approvals.c.owner_id == actor['id'])).mappings().first()
            if not row: raise AccessDenied('Owned offline execution permission unavailable')
            conn.execute(update(approvals).where(approvals.c.id == identifier).values(active=False))
            conn.execute(update(attempts).where(attempts.c.approval_id == identifier,
                attempts.c.state == 'running').values(state='revoked', finished_at=int(time.time())))
            audit(conn, actor['id'], 'software_execution_revoked', identifier)

    def finish(self, actor, identifier, binding, result):
        """Publish minimized untrusted observations after cleanup and authority recheck."""
        self._validate_result(binding, result)
        # Freeze caller-owned structures before starting the publication transaction.
        result, binding = json.loads(json.dumps(result)), json.loads(json.dumps(binding))
        with self.engine.begin() as conn:
            row = conn.execute(select(attempts).where(attempts.c.id == identifier,
                attempts.c.owner_id == actor['id'], attempts.c.state == 'running')).mappings().first()
            if not row: raise AccessDenied('Offline observation publication unavailable')
            grant = self._grant(conn, actor, row['approval_id'], binding, lock=True)
            # A concurrent operator stop must also fence publication.
            row = conn.execute(select(attempts).where(attempts.c.id == identifier,
                attempts.c.owner_id == actor['id'], attempts.c.state == 'running')
                .with_for_update()).mappings().first()
            if not row: raise AccessDenied('Offline observation publication stopped')
            proposal, _ = self.checks._development(conn, actor, grant['proposal_id'])
            observation_id = str(uuid.uuid5(uuid.NAMESPACE_URL, self.observation_version+':observation:'+identifier))
            conn.execute(insert(records).values(id=observation_id, owner_id=actor['id'],
                program_id=proposal['program_id'], kind='evolution', created_at=int(time.time()),
                payload={'type':self.observation_type, 'attempt_id':identifier,
                    'approval_id':grant['id'], 'proposal_id':grant['proposal_id'], 'binding':binding,
                    'result':result, 'training_truth':False, 'release_gates_satisfied':[],
                    'production_change_authorized':False}))
            conn.execute(update(attempts).where(attempts.c.id == identifier).values(
                state='observed', finished_at=int(time.time())))
            audit(conn, actor['id'], 'software_execution_observed', identifier)
            return observation_id

    def stop(self, actor, identifier):
        """Record an operator-stopped attempt; never resurrect authority or replay."""
        with self.engine.begin() as conn:
            changed = conn.execute(update(attempts).where(attempts.c.id == identifier,
                attempts.c.owner_id == actor['id'], attempts.c.state == 'running').values(
                    state='stopped_requires_review', finished_at=int(time.time())))
            if changed.rowcount: audit(conn, actor['id'], 'software_execution_stopped', identifier)

    def cleanup_target(self, actor, identifier, *, interrupt=False):
        """Cleanup remains available after source rejection, pause or expiry."""
        with self.engine.begin() as conn:
            self.checks.proposals._active(conn, actor, lock=interrupt)
            row = conn.execute(select(attempts).where(attempts.c.id == identifier,
                attempts.c.owner_id == actor['id'])).mappings().first()
            if not row: raise AccessDenied('Owned offline cleanup attempt unavailable')
            grant = conn.execute(select(approvals).where(approvals.c.id == row['approval_id'],
                approvals.c.owner_id == actor['id'])).mappings().one()
            if interrupt:
                conn.execute(update(approvals).where(approvals.c.id == grant['id']).values(active=False))
                conn.execute(update(attempts).where(attempts.c.id == identifier,
                    attempts.c.state == 'running').values(state='interrupted_requires_cleanup',
                        finished_at=int(time.time())))
                audit(conn, actor['id'], 'software_execution_cleanup_requested', identifier)
            return dict(grant)

    def confirm_cleanup(self, actor, identifier):
        with self.engine.begin() as conn:
            self.checks.proposals._active(conn, actor, lock=True)
            row = conn.execute(select(attempts).where(attempts.c.id == identifier,
                attempts.c.owner_id == actor['id']).with_for_update()).mappings().first()
            if not row: raise AccessDenied('Owned offline cleanup attempt unavailable')
            confirmed = conn.execute(select(audit_events.c.id).where(
                audit_events.c.actor_id == actor['id'], audit_events.c.reference == identifier,
                audit_events.c.event == 'software_execution_cleanup_confirmed')).first()
            if confirmed:
                return
            conn.execute(update(attempts).where(attempts.c.id == identifier,
                attempts.c.state.in_(['interrupted_requires_cleanup', 'stopped_requires_review'])).values(
                    state='interrupted_cleanup_confirmed', finished_at=int(time.time())))
            audit(conn, actor['id'], 'software_execution_cleanup_confirmed', identifier)


def hold_after_restore(conn):
    conn.execute(update(approvals).values(active=False))
    conn.execute(update(attempts).where(attempts.c.state == 'running').values(
        state='held_after_restore', finished_at=int(time.time())))
