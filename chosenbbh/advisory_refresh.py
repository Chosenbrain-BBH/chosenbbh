"""Explicit recurring public-ID collection and minimized retention; no uncertain replay."""
from datetime import datetime, timezone
import uuid
from sqlalchemy import select, update, exists
from .accounts import AccessDenied, audit
from .advisory_collection import AdvisoryCollection, _identity, _text
from .advisory_metadata import digest
from .advisory_received import retain_received
from .database import (users, system_controls, advisory_refresh_schedules as schedules,
    advisory_refresh_attempts as attempts, advisory_collection_requests as requests,
    advisory_collection_approvals as approvals, operation_controls)
from .discovery_access import _now_ms
from .persistence import conflict_insert

LEASE_SECONDS = 60


def binding(row):
    return digest({key:row[key] for key in ('owner_id','approved_by','approval_id','configuration','expires_at')})


class AdvisoryRefresh:
    def __init__(self, engine):
        self.engine = engine
        self.collection = AdvisoryCollection(engine)

    def approve(self, approver_id, *, owner_id, approval_id, advisory_id, interval_seconds,
            retention_seconds, policy_reference, expires_at, request_key,
            recurring_requests_approved, public_id_metadata_retention_approved,
            public_source_retention_approved):
        identity = _identity(advisory_id)
        if (not all(_text(value, maximum) for value,maximum in ((approver_id,36),(owner_id,36),
                (approval_id,36),(request_key,200),(policy_reference,2000)))
                or any(value is not True for value in (recurring_requests_approved,
                    public_id_metadata_retention_approved,public_source_retention_approved))
                or type(interval_seconds) is not int or not 3600 <= interval_seconds <= 30*86400
                or type(retention_seconds) is not int or not 60 <= retention_seconds <= 30*86400
                or not isinstance(expires_at,datetime) or expires_at.tzinfo is None or expires_at.utcoffset() is None):
            raise ValueError('Separate bounded recurring collection and retention consent required')
        expires = int(expires_at.astimezone(timezone.utc).timestamp())
        with self.engine.begin() as conn:
            approval = self.collection._allowed(conn,owner_id,approval_id,lock=True)
            now = _now_ms(conn)//1000
            if (approval['approved_by']!=approver_id or identity not in approval['configuration']['advisory_id_sha256']):
                raise AccessDenied('Original collection approving owner and selected public ID required')
            if not now < expires <= min(approval['expires_at'],now+30*86400):
                raise ValueError('Refresh deadline must fit current collection approval')
            row = dict(id=str(uuid.uuid4()),owner_id=owner_id,approved_by=approver_id,approval_id=approval_id,
                request_key=request_key,expires_at=expires,enabled=True,created_at=now,next_at=now,
                running_attempt_id=None,lease_until=None,configuration={'version':1,
                    'approval_binding_sha256':approval['binding_sha256'],'advisory_id':advisory_id,
                    'program_id':approval['configuration']['program_id'],'interval_seconds':interval_seconds,
                    'retention_seconds':retention_seconds,'policy_reference':policy_reference.strip(),
                    'recurring_requests_approved':True,'public_id_metadata_retention_approved':True,
                    'public_source_retention_approved':True})
            row['binding_sha256'] = binding(row)
            created = conn.execute(conflict_insert(conn,schedules).values(**row)
                .on_conflict_do_nothing(index_elements=[schedules.c.owner_id,schedules.c.request_key])
                .returning(schedules.c.id)).scalar_one_or_none()
            stored = conn.execute(select(schedules).where(schedules.c.owner_id==owner_id,
                schedules.c.request_key==request_key)).mappings().one()
            if stored['binding_sha256']!=row['binding_sha256']: raise ValueError('Refresh approval key changed')
            if binding(stored)!=stored['binding_sha256']: raise AccessDenied('Refresh binding unavailable')
            if created: audit(conn,approver_id,'advisory_refresh_approved',stored['id'])
            return stored['id']

    @classmethod
    def _allowed(cls, conn, identifier, *, lock=False):
        row = conn.execute(select(schedules).where(schedules.c.id==identifier)).mappings().first()
        if not row: raise AccessDenied('Private advisory refresh unavailable')
        approval = AdvisoryCollection._allowed(conn,row['owner_id'],row['approval_id'],lock=lock)
        if lock:
            conn.execute(update(schedules).where(schedules.c.id==identifier).values(enabled=schedules.c.enabled))
            row = conn.execute(select(schedules).where(schedules.c.id==identifier)).mappings().one()
        value = row['configuration']
        fields = {'version','approval_binding_sha256','advisory_id','program_id','interval_seconds',
            'retention_seconds','policy_reference','recurring_requests_approved',
            'public_id_metadata_retention_approved','public_source_retention_approved'}
        try:
            valid = (row['enabled'] and row['expires_at'] > _now_ms(conn)//1000
                and row['expires_at'] <= approval['expires_at'] and approval['approved_by']==row['approved_by']
                and isinstance(value,dict) and set(value)==fields and type(value['version']) is int
                and value['version']==1 and binding(row)==row['binding_sha256']
                and value['approval_binding_sha256']==approval['binding_sha256']
                and value['program_id']==approval['configuration']['program_id']
                and _identity(value['advisory_id']) in approval['configuration']['advisory_id_sha256']
                and type(value['interval_seconds']) is int and 3600<=value['interval_seconds']<=30*86400
                and type(value['retention_seconds']) is int and 60<=value['retention_seconds']<=30*86400
                and _text(value['policy_reference'],2000)
                and all(value[key] is True for key in ('recurring_requests_approved',
                    'public_id_metadata_retention_approved','public_source_retention_approved')))
        except (ValueError,TypeError,KeyError):
            valid = False
        if not valid: raise AccessDenied('Current advisory refresh binding unavailable')
        return dict(row)

    def disable(self, approver_id, identifier):
        with self.engine.begin() as conn:
            if not conn.execute(select(users.c.id).where(users.c.id==approver_id,
                    users.c.active.is_(True),users.c.role=='owner').with_for_update()).first():
                raise AccessDenied('Active original approving owner required')
            if conn.execute(update(schedules).where(schedules.c.id==identifier,
                    schedules.c.approved_by==approver_id).values(enabled=False)).rowcount!=1:
                raise AccessDenied('Private advisory refresh unavailable')
            audit(conn,approver_id,'advisory_refresh_disabled',identifier)

    def history(self, actor, *, limit=50):
        """Original approver administration; status does not activate any work."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded refresh history required')
        with self.engine.connect() as conn:
            if actor.get('role') != 'owner' or not conn.execute(select(users.c.id).where(
                    users.c.id==actor.get('id'), users.c.active.is_(True), users.c.role=='owner')).first():
                raise AccessDenied('Active original approving owner required')
            result = []
            for row in conn.execute(select(schedules).where(schedules.c.approved_by==actor['id'])
                    .order_by(schedules.c.created_at.desc(), schedules.c.id).limit(limit)).mappings():
                if not isinstance(row['configuration'], dict) or binding(row)!=row['binding_sha256']:
                    raise AccessDenied('Refresh history integrity unavailable')
                try:
                    self._allowed(conn, row['id'])
                    eligibility = 'eligible'
                except AccessDenied:
                    eligibility = 'unavailable'
                latest = conn.execute(select(attempts).where(attempts.c.schedule_id==row['id'],
                    attempts.c.owner_id==row['owner_id']).order_by(attempts.c.due_at.desc(), attempts.c.id)
                    .limit(1)).mappings().first()
                result.append(dict(id=row['id'], owner_id=row['owner_id'], enabled=row['enabled'],
                    program_id=row['configuration']['program_id'],
                    advisory_id=row['configuration']['advisory_id'],
                    interval_seconds=row['configuration']['interval_seconds'],
                    retention_seconds=row['configuration']['retention_seconds'],
                    expires_at=row['expires_at'], next_at=row['next_at'], eligibility=eligibility,
                    latest_attempt=None if latest is None else {
                        key:latest[key] for key in ('id','state','due_at','finished_at','snapshot_id')},
                    collection_started_by_read=False, testing_authorized=False))
            return result

    def recover(self):
        with self.engine.begin() as conn:
            conn.execute(update(system_controls).where(system_controls.c.id=='global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            now = _now_ms(conn)//1000
            expired = conn.execute(select(schedules).where(schedules.c.running_attempt_id.is_not(None),
                schedules.c.lease_until<=now).limit(100)).mappings().all()
            for row in expired:
                conn.execute(update(requests).where(requests.c.owner_id==row['owner_id'],
                    requests.c.request_key=='advisory-refresh:'+row['running_attempt_id'],
                    requests.c.state=='reserved').values(state='incomplete'))
                conn.execute(update(attempts).where(attempts.c.id==row['running_attempt_id'],
                    attempts.c.state=='claimed').values(state='incomplete',finished_at=now))
                conn.execute(update(schedules).where(schedules.c.id==row['id'])
                    .values(running_attempt_id=None,lease_until=None))
            return len(expired)

    def claim(self):
        with self.engine.begin() as conn:
            now = _now_ms(conn)//1000
            candidates = conn.execute(select(schedules.c.id).where(schedules.c.enabled.is_(True),
                schedules.c.next_at<=now,schedules.c.running_attempt_id.is_(None),schedules.c.expires_at>now,
                exists(select(approvals.c.id).where(approvals.c.id==schedules.c.approval_id,
                    approvals.c.active.is_(True),approvals.c.expires_at>now)),
                exists(select(operation_controls.c.owner_id).where(operation_controls.c.owner_id==schedules.c.owner_id,
                    operation_controls.c.paused.is_(False))),
                exists(select(users.c.id).where(users.c.id==schedules.c.owner_id,users.c.active.is_(True),
                    users.c.role.in_(['owner','researcher']))),
                exists(select(users.c.id).where(users.c.id==schedules.c.approved_by,users.c.active.is_(True),
                    users.c.role=='owner')))
                .order_by(schedules.c.next_at,schedules.c.id).limit(100)).scalars().all()
            for identifier in candidates:
                try: row = self._allowed(conn,identifier,lock=True)
                except AccessDenied: continue
                now = _now_ms(conn)//1000
                if row['next_at']>now or row['running_attempt_id'] is not None: continue
                attempt_id = str(uuid.uuid4())
                created = conn.execute(conflict_insert(conn,attempts).values(id=attempt_id,
                    owner_id=row['owner_id'],schedule_id=identifier,due_at=row['next_at'],created_at=now,state='claimed')
                    .on_conflict_do_nothing(index_elements=[attempts.c.schedule_id,attempts.c.due_at])
                    .returning(attempts.c.id)).scalar_one_or_none()
                # A historical consumed slot is never replayed, even if state was restored incompletely.
                conn.execute(update(schedules).where(schedules.c.id==identifier).values(
                    next_at=now+row['configuration']['interval_seconds'],
                    running_attempt_id=created,lease_until=now+LEASE_SECONDS if created else None))
                if created: return dict(row,attempt_id=attempt_id)
        return None

    def _guard(self, conn, work):
        row = self._allowed(conn,work['id'])
        attempt = conn.execute(select(attempts).where(attempts.c.id==work['attempt_id'],
            attempts.c.schedule_id==work['id'],attempts.c.owner_id==work['owner_id'],
            attempts.c.state=='claimed')).mappings().first()
        if (not attempt or row['binding_sha256']!=work['binding_sha256']
                or row['running_attempt_id']!=work['attempt_id'] or row['lease_until'] is None
                or row['lease_until']<=_now_ms(conn)//1000):
            raise AccessDenied('Advisory refresh lease unavailable')
        return row

    def finish(self, work, snapshot_id=None):
        with self.engine.begin() as conn:
            # Same global-before-account lock order as collection and retention.
            conn.execute(update(system_controls).where(system_controls.c.id=='global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            now = _now_ms(conn)//1000
            if snapshot_id is not None:
                self._guard(conn,work)
                from .database import security_advisory_snapshots as snapshots
                from .advisory_snapshots import _project
                from .advisory_received import project_source
                snapshot = conn.execute(select(snapshots).where(snapshots.c.id==snapshot_id,
                    snapshots.c.owner_id==work['owner_id'],
                    snapshots.c.request_key=='advisory-refresh:'+work['attempt_id'])).mappings().first()
                if not snapshot: raise AccessDenied('Exact refresh snapshot required')
                projected = project_source(conn,_project(snapshot))
                source = projected['retrieval_source']
                if (not projected['active'] or projected['expires_at']<=now or not source
                        or source['collection_approval_id']!=work['approval_id']
                        or projected['program_id']!=work['configuration']['program_id']):
                    raise AccessDenied('Current refresh snapshot unavailable')
            changed = conn.execute(update(attempts).where(attempts.c.id==work['attempt_id'],
                attempts.c.state=='claimed').values(state='succeeded' if snapshot_id else 'incomplete',
                    snapshot_id=snapshot_id,finished_at=now)).rowcount
            conn.execute(update(schedules).where(schedules.c.id==work['id'],
                schedules.c.running_attempt_id==work['attempt_id']).values(running_attempt_id=None,lease_until=None))
            if snapshot_id is not None and changed!=1: raise AccessDenied('Refresh result publication unavailable')

    def run_once(self):
        self.recover()
        work = self.claim()
        if work is None: return {'claimed':False,'retained':False}
        value = work['configuration']
        guard = lambda conn:self._guard(conn,work)
        try:
            received = self.collection.collect_once(work['owner_id'],work['approval_id'],value['advisory_id'],
                'advisory-refresh:'+work['attempt_id'],guard=guard)
            with self.engine.connect() as conn:
                self._guard(conn,work)
                deadline = min(work['expires_at'],_now_ms(conn)//1000+value['retention_seconds'])
            snapshot_id = retain_received(self.engine,work['approved_by'],owner_id=work['owner_id'],
                program_id=value['program_id'],request_id=received['collection_request_id'],payload=received['payload'],
                request_key='advisory-refresh:'+work['attempt_id'],policy_reference=value['policy_reference'],
                expires_at=datetime.fromtimestamp(deadline,timezone.utc),public_source_retention_approved=True,guard=guard)
            self.finish(work,snapshot_id)
            return {'claimed':True,'retained':True}
        except BaseException:
            self.finish(work)
            raise


def hold_after_restore(conn):
    conn.execute(update(schedules).values(enabled=False,running_attempt_id=None,lease_until=None))
    conn.execute(update(attempts).where(attempts.c.state=='claimed').values(state='incomplete'))
