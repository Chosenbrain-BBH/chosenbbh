"""Durable, finite public-source collection; never grants active research access.

Bounded source snapshots persist atomically with commit advancement, so a crash
cannot lose bytes after a revision is marked collected. Publication into authorized
research inputs is separate; expiry/restore remove the retained source payloads.
Any uncertain attempt holds this watch for review, including process-loss recovery.
"""
from datetime import datetime
import hashlib
import base64
import json
import re
import uuid
from sqlalchemy import select, insert, update, func
from sqlalchemy.exc import SQLAlchemyError
from .accounts import AccessDenied, audit
from .database import (users, operation_controls, system_controls,
    source_update_approvals as approvals, source_update_state as states,
    source_update_attempts as attempts, source_update_requests as requests,
    source_update_snapshots as snapshots)
from .discovery_access import _now_ms
from .gitlab_source_reader import GitLabSourceReader, SourceRequest, _project, _revision
from .migrations import require_current
from .persistence import conflict_insert, approval_transaction
from .source_snapshot import partition_go_sources, decode_retained_go_sources


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _binding(row):
    return _digest({k: row[k] for k in ('owner_id', 'approved_by', 'configuration', 'expires_at')})


def _text(value, size):
    return type(value) is str and 1 <= len(value.strip()) <= size and '\x00' not in value


def _serialize(conn):
    # One existing control-row lock serializes cross-process budgets and the
    # conservative GitLab-wide 5 requests/minute gate across every source watch.
    if conn.execute(update(system_controls).where(system_controls.c.id == 'global')
            .values(emergency_stopped=system_controls.c.emergency_stopped)).rowcount != 1:
        raise AccessDenied('Source collection controls unavailable')


class SourceUpdates:
    def __init__(self, engine):
        self.engine = engine
        require_current(engine)

    def approve(self, approver_id, *, owner_id, program_id, project, branch,
            policy_reference, expires_at, interval_seconds, max_requests, max_runs,
            request_key, public_source_reads_approved, minimal_audit_retention_approved,
            public_source_retention_approved, retention_seconds):
        _project(project); _revision(branch)
        if (not all(_text(v, n) for v, n in ((approver_id,36),(owner_id,36),
                (program_id,200),(policy_reference,2000),(request_key,200)))
                or not isinstance(expires_at, datetime) or expires_at.utcoffset() is None
                or type(interval_seconds) is not int or not 3600 <= interval_seconds <= 30*86400
                or type(max_requests) is not int or not 1 <= max_requests <= 1000
                or type(max_runs) is not int or not 1 <= max_runs <= max_requests
                or type(retention_seconds) is not int or not 60 <= retention_seconds <= 86400
                or public_source_reads_approved is not True or minimal_audit_retention_approved is not True
                or public_source_retention_approved is not True):
            raise ValueError('Finite explicit public-source approval required')
        row = dict(id=str(uuid.uuid4()), owner_id=owner_id, approved_by=approver_id,
            request_key=request_key, expires_at=int(expires_at.timestamp()), active=True,
            configuration=dict(version=1, program_id=program_id, project=project, branch=branch,
                policy_reference=policy_reference, interval_seconds=interval_seconds,
                max_requests=max_requests, max_runs=max_runs,
                public_source_reads_approved=True, minimal_audit_retention_approved=True,
                public_source_retention_approved=True, retention_seconds=retention_seconds))
        row['binding_sha256'] = _binding(row)
        with self.engine.begin() as conn:
            _serialize(conn)
            now = _now_ms(conn)//1000
            if not now < row['expires_at'] <= now+30*86400:
                raise ValueError('Finite source approval expiry required')
            self._accounts(conn, row)
            row['created_at'] = now
            created = conn.execute(conflict_insert(conn, approvals).values(**row)
                .on_conflict_do_nothing(index_elements=[approvals.c.owner_id, approvals.c.request_key])
                .returning(approvals.c.id)).scalar_one_or_none()
            stored = conn.execute(select(approvals).where(approvals.c.owner_id == owner_id,
                approvals.c.request_key == request_key)).mappings().one()
            if stored['binding_sha256'] != row['binding_sha256'] or _binding(stored) != row['binding_sha256']:
                raise ValueError('Source approval key already binds different settings')
            if created:
                conn.execute(insert(states).values(approval_id=created, enabled=True, next_at=now))
                audit(conn, approver_id, 'source_update_approved', created)
            return stored['id']

    @staticmethod
    def _accounts(conn, row):
        for identifier, roles in ((row['approved_by'], ['owner']), (row['owner_id'], ['owner','researcher'])):
            if not conn.execute(select(users.c.id).where(users.c.id == identifier,
                    users.c.active.is_(True), users.c.role.in_(roles))).first():
                raise AccessDenied('Source approval accounts unavailable')

    @classmethod
    def _allowed(cls, conn, identifier):
        row = conn.execute(select(approvals).where(approvals.c.id == identifier)).mappings().first()
        state = conn.execute(select(states).where(states.c.approval_id == identifier)).mappings().first()
        now = _now_ms(conn)//1000
        if (not row or not state or not row['active'] or not state['enabled']
                or row['expires_at'] <= now or _binding(row) != row['binding_sha256']):
            raise AccessDenied('Current source approval unavailable')
        cls._accounts(conn, row)
        if conn.execute(select(system_controls.c.emergency_stopped).where(
                system_controls.c.id == 'global')).scalar_one() is not False:
            raise AccessDenied('Source collection emergency stop')
        if conn.execute(select(operation_controls.c.paused).where(
                operation_controls.c.owner_id == row['owner_id'])).scalar_one_or_none() is not False:
            raise AccessDenied('Source collection owner controls unavailable or paused')
        return row, state, now

    def disable(self, approver_id, identifier):
        with self.engine.begin() as conn:
            _serialize(conn)
            row = conn.execute(select(approvals).where(approvals.c.id == identifier,
                approvals.c.approved_by == approver_id)).mappings().first()
            if not row:
                raise AccessDenied('Private source approval unavailable')
            # Revocation must remain possible after the recipient is disabled.
            if not conn.execute(select(users.c.id).where(users.c.id==approver_id,
                    users.c.active.is_(True),users.c.role=='owner')).first():
                raise AccessDenied('Active original source approver required')
            conn.execute(update(approvals).where(approvals.c.id == identifier).values(active=False))
            conn.execute(update(states).where(states.c.approval_id == identifier).values(enabled=False))
            audit(conn, approver_id, 'source_update_disabled', identifier)

    def recover(self):
        """An expired lease is uncertain; never replay a possibly sent request."""
        with self.engine.begin() as conn:
            _serialize(conn)
            now = _now_ms(conn)//1000
            self._expire(conn,now)
            rows = conn.execute(select(states).where(states.c.running_attempt_id.is_not(None),
                states.c.lease_until <= now).limit(100)).mappings().all()
            for state in rows:
                conn.execute(update(attempts).where(attempts.c.id == state['running_attempt_id'],
                    attempts.c.state == 'running').values(state='held_process_loss', finished_at=now))
                conn.execute(update(states).where(states.c.approval_id == state['approval_id'])
                    .values(enabled=False, running_attempt_id=None, lease_until=None))
            return len(rows)

    @staticmethod
    def _expire(conn,now):
        from .source_evidence_retention import redact
        from .source_model_retention import redact as redact_model
        if redact_model(conn,now=now)['pending']:return 0
        if redact(conn,now=now)['pending']:return 0
        return conn.execute(update(snapshots).where(snapshots.c.expires_at <= now,
            snapshots.c.redacted_at.is_(None)).values(payload=None,redacted_at=now)).rowcount

    def expire(self):
        if self._retention_idle():
            return 0
        with self.engine.begin() as conn:
            _serialize(conn)
            return self._expire(conn,_now_ms(conn)//1000)

    def _retention_idle(self):
        """An audited no-write snapshot may avoid the global publication lock.

        This is only an idle optimization, never cleanup or backup authority.
        Any due work or uncertain audit takes the original locked path with a
        fresh clock. A publication after this snapshot belongs to a later tick;
        zero still means zero raw writes, not that all cleanup is complete.
        """
        if self.engine.dialect.name != 'postgresql':
            return False
        from .source_model_retention import backup_bound as model_bound
        from .source_evidence_retention import backup_bound as evidence_bound
        try:
            with self.engine.connect() as conn:
                conn = conn.execution_options(isolation_level='REPEATABLE READ', postgresql_readonly=True)
                with conn.begin():
                    started = _now_ms(conn)
                    model = model_bound(conn,now=started//1000)
                    evidence = evidence_bound(conn,now=started//1000)
                    count, raw = conn.execute(select(func.count(),func.min(snapshots.c.expires_at))
                        .where(snapshots.c.redacted_at.is_(None))).one()
                    if type(count) is not int or count < 0 or count and type(raw) is not int:
                        return False
                    bounds = [value for value in (model['expires_at'],evidence['expires_at'],raw)
                        if value is not None]
                    completed = _now_ms(conn)
                    return (type(started) is int and type(completed) is int
                        and 0 <= started <= completed <= 2**53
                        and all(type(value) is int and 0 <= value <= 2**53
                            and value*1000 > completed for value in bounds))
        except (SQLAlchemyError,ValueError,TypeError,KeyError,AttributeError):
            return False

    def load_snapshot(self, actor, attempt_id, *, connection=None):
        """Private current-owner handoff; no automatic execution or model egress."""
        with approval_transaction(self.engine,connection) as conn:
            attempt=conn.execute(select(attempts).where(attempts.c.id==attempt_id,
                attempts.c.state=='succeeded')).mappings().first()
            if not attempt:
                raise AccessDenied('Private retained source snapshot unavailable')
            approval,state,now=self._allowed(conn,attempt['approval_id'])
            if (actor.get('id')!=approval['owner_id'] or not conn.execute(select(users.c.id).where(
                    users.c.id==actor.get('id'),users.c.role==actor.get('role'),users.c.active.is_(True))).first()):
                raise AccessDenied('Private retained source snapshot unavailable')
            snapshot=conn.execute(select(snapshots).where(snapshots.c.attempt_id==attempt_id,
                snapshots.c.approval_id==approval['id'],snapshots.c.expires_at>now,
                snapshots.c.redacted_at.is_(None))).mappings().first()
            if not snapshot:
                raise AccessDenied('Retained source snapshot integrity unavailable')
            try:
                payload=snapshot['payload']
                source=decode_retained_go_sources(payload,source_bytes=snapshot['source_bytes'])
                if _digest(payload)!=snapshot['payload_sha256']:raise ValueError()
                batches=partition_go_sources(source)
                manifest={name:hashlib.sha256(data).hexdigest() for name,data in source.items()}
                if (_digest(manifest)!=attempt['result']['source_manifest_sha256']
                        or sum(map(len,source.values()))!=snapshot['source_bytes']):
                    raise ValueError()
            except (ValueError,TypeError,KeyError):
                raise AccessDenied('Retained source snapshot integrity unavailable') from None
            return dict(attempt_id=attempt_id,batches=batches,expires_at=snapshot['expires_at'])

    def claim(self):
        self.recover()
        with self.engine.begin() as conn:
            _serialize(conn)
            now = _now_ms(conn)//1000
            due = conn.execute(select(states).where(states.c.enabled.is_(True), states.c.next_at <= now,
                states.c.running_attempt_id.is_(None)).order_by(states.c.next_at).limit(100)).mappings().all()
            for candidate in due:
                try:
                    row, state, now = self._allowed(conn, candidate['approval_id'])
                except AccessDenied:
                    continue
                count = conn.execute(select(func.count()).select_from(attempts).where(
                    attempts.c.approval_id == row['id'])).scalar_one()
                if count >= row['configuration']['max_runs']:
                    continue
                identifier = str(uuid.uuid4())
                conn.execute(insert(attempts).values(id=identifier, approval_id=row['id'],
                    due_at=state['next_at'], started_at=now, state='running'))
                conn.execute(update(states).where(states.c.approval_id == row['id']).values(
                    running_attempt_id=identifier, lease_until=min(now+60,row['expires_at']),
                    next_at=now+row['configuration']['interval_seconds']))
                return dict(id=identifier, approval_id=row['id'], configuration=row['configuration'],
                    previous_commit=state['last_commit'])
        return None

    def _running(self, conn, attempt_id):
        attempt = conn.execute(select(attempts).where(attempts.c.id == attempt_id)).mappings().first()
        if not attempt or attempt['state'] != 'running':
            raise AccessDenied('Source attempt unavailable')
        row, state, now = self._allowed(conn, attempt['approval_id'])
        if state['running_attempt_id'] != attempt_id or state['lease_until'] <= now:
            raise AccessDenied('Source attempt lease unavailable')
        return attempt, row, state, now

    def checkpoint(self, attempt_id):
        with self.engine.connect() as conn:
            self._running(conn, attempt_id)

    def bind_revision(self, attempt_id, commit, branch_response_sha256):
        """Trusted reader handoff after branch identity and authenticated TLS checks."""
        _revision(commit,commit=True)
        if type(branch_response_sha256) is not str or re.fullmatch('[0-9a-f]{64}',branch_response_sha256) is None:
            raise ValueError('Exact authenticated branch-response hash required')
        with self.engine.begin() as conn:
            _serialize(conn)
            attempt,row,state,now=self._running(conn,attempt_id)
            reserved=list(conn.execute(select(requests).where(requests.c.attempt_id==attempt_id)).mappings())
            if (len(reserved)!=1 or reserved[0]['resource']!='branch'
                    or attempt['selected_commit'] is not None):
                raise AccessDenied('Source revision handoff is unavailable or already used')
            conn.execute(update(attempts).where(attempts.c.id==attempt_id).values(
                selected_commit=commit,branch_response_sha256=branch_response_sha256))

    def reserve(self, attempt_id, request):
        if type(request) is not SourceRequest:
            raise ValueError('Exact source request required')
        checked = SourceRequest(request.project,request.resource,request.revision)
        with self.engine.begin() as conn:
            _serialize(conn)
            attempt, row, state, now = self._running(conn, attempt_id)
            config = row['configuration']
            previous = list(conn.execute(select(requests).where(requests.c.attempt_id == attempt_id)).mappings())
            valid = (checked.project == config['project'] and
                ((not previous and checked.resource == 'branch' and checked.revision == config['branch']) or
                 (len(previous) == 1 and previous[0]['resource'] == 'branch' and checked.resource == 'archive'
                  and attempt['selected_commit'] == checked.revision)))
            if not valid:
                raise AccessDenied('Source request exceeds selected repository or sequence')
            total = conn.execute(select(func.count()).select_from(requests).where(
                requests.c.approval_id == row['id'])).scalar_one()
            now_ms = _now_ms(conn)
            recent = conn.execute(select(func.count()).select_from(requests).where(
                requests.c.reserved_at_ms > now_ms-60000)).scalar_one()
            if total >= config['max_requests'] or recent >= 5:
                raise AccessDenied('Source collection durable request limit reached')
            conn.execute(insert(requests).values(id=str(uuid.uuid4()), approval_id=row['id'],
                attempt_id=attempt_id, resource=checked.resource, revision=checked.revision,
                reserved_at_ms=now_ms))

    def _hold(self, attempt_id):
        with self.engine.begin() as conn:
            _serialize(conn)
            attempt = conn.execute(select(attempts).where(attempts.c.id == attempt_id)).mappings().one()
            if attempt['state'] == 'running':
                conn.execute(update(attempts).where(attempts.c.id == attempt_id).values(
                    state='held_requires_review', finished_at=_now_ms(conn)//1000))
                conn.execute(update(states).where(states.c.approval_id == attempt['approval_id'],
                    states.c.running_attempt_id == attempt_id).values(enabled=False,
                    running_attempt_id=None, lease_until=None))

    def _complete(self, attempt_id, result):
        receipt = result['receipt']
        commit = _revision(receipt['commit'],commit=True)
        with self.engine.begin() as conn:
            _serialize(conn)
            attempt, row, state, now = self._running(conn, attempt_id)
            config = row['configuration']
            reserved = list(conn.execute(select(requests).where(requests.c.attempt_id == attempt_id)).mappings())
            changed = commit != state['last_commit']
            if (receipt['project'] != config['project'] or receipt['branch'] != config['branch']
                    or attempt['selected_commit'] != commit
                    or attempt['branch_response_sha256'] != receipt['branch_response_sha256']
                    or receipt['https_origin_verified'] is not True
                    or receipt['credentials_sent'] is not False or receipt['changed'] is not changed
                    or receipt['network_requests'] != len(reserved)
                    or len(reserved) != (2 if changed else 1)
                    or receipt['archive_retrieved'] is not changed
                    or changed and not any(r['resource']=='archive' and r['revision']==commit for r in reserved)):
                raise ValueError('Source receipt differs from durable request evidence')
            summary = dict(commit=commit, changed=changed, network_requests=len(reserved),
                https_origin_verified=True, commit_signature_verified=False,
                source_code_executed=False, target_testing=False)
            if changed:
                sources = {}
                for batch in result['batches']:
                    for name, content in batch.items():
                        if name in sources:
                            raise ValueError('Duplicate source across refresh batches')
                        sources[name] = content
                if partition_go_sources(sources) != result['batches']:
                    raise ValueError('Incomplete or noncanonical source partitions')
                manifest = {name: hashlib.sha256(data).hexdigest() for name,data in sources.items()}
                if (manifest != receipt['source_manifest'] or _digest(manifest) != receipt['source_manifest_sha256']
                        or len(manifest) != receipt['source_files']
                        or sum(map(len,sources.values())) != receipt['source_bytes']):
                    raise ValueError('Source receipt differs from captured bytes')
                summary.update(source_manifest_sha256=_digest(manifest), source_files=len(manifest),
                    source_bytes=sum(map(len,sources.values())))
                # Payload and revision advancement share this transaction. A
                # process restart can retrieve the exact bytes without refetching.
                self._expire(conn,now)
                retained=conn.execute(select(func.coalesce(func.sum(snapshots.c.source_bytes),0))
                    .select_from(snapshots.join(approvals,snapshots.c.approval_id==approvals.c.id))
                    .where(approvals.c.owner_id==row['owner_id'],snapshots.c.redacted_at.is_(None),
                        snapshots.c.expires_at>now)).scalar_one()
                if retained+summary['source_bytes']>16_000_000:
                    raise AccessDenied('Source retained-byte budget reached')
                payload={name:base64.b64encode(data).decode('ascii') for name,data in sources.items()}
                conn.execute(insert(snapshots).values(attempt_id=attempt_id,approval_id=row['id'],
                    source_bytes=summary['source_bytes'],payload=payload,payload_sha256=_digest(payload),
                    expires_at=min(row['expires_at'],now+config['retention_seconds'])))
            elif result['batches']:
                raise ValueError('Unchanged source update must not publish new bytes')
            finished = _now_ms(conn) // 1000
            conn.execute(update(attempts).where(attempts.c.id == attempt_id).values(
                state='succeeded', finished_at=finished, result=summary))
            conn.execute(update(states).where(states.c.approval_id == row['id']).values(
                running_attempt_id=None, lease_until=None, last_commit=commit))
            return summary

    def run_once(self, *, reader_factory=GitLabSourceReader, shutdown=None):
        job = self.claim()
        if job is None:
            return None
        def check():
            if shutdown is not None and shutdown.requested:
                raise AccessDenied('Source collection shutdown')
            self.checkpoint(job['id'])
        try:
            reader = reader_factory(project=job['configuration']['project'], branch=job['configuration']['branch'],
                checkpoint=check,
                before_request=lambda request: self.reserve(job['id'],request),
                on_revision=lambda commit,digest:self.bind_revision(job['id'],commit,digest))
            result = reader.refresh(previous_commit=job['previous_commit'])
            check()
            summary = self._complete(job['id'],result)
            return dict(attempt_id=job['id'], summary=summary, batches=result['batches'])
        except BaseException:
            self._hold(job['id'])
            raise


def hold_after_restore(conn):
    from .source_evidence_retention import redact
    # Restore is a trusted operator transaction; leave no derived source copy.
    result=redact(conn,now=_now_ms(conn)//1000,force=True)
    while result['pending']:
        if not result['redacted']:raise ValueError('Retained source restore cleanup made no progress')
        result=redact(conn,now=_now_ms(conn)//1000,force=True)
    conn.execute(update(approvals).values(active=False))
    conn.execute(update(states).values(enabled=False,running_attempt_id=None,lease_until=None))
    conn.execute(update(attempts).where(attempts.c.state == 'running')
        .values(state='held_database_restore',finished_at=_now_ms(conn)//1000))
    conn.execute(update(snapshots).where(snapshots.c.redacted_at.is_(None))
        .values(payload=None,redacted_at=_now_ms(conn)//1000))
