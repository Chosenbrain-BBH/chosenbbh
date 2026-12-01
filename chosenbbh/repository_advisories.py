"""Separately approved repository source use; expiring derived context outside records."""
from datetime import datetime,timezone
import json
from sqlalchemy import select,update,insert
from .accounts import AccessDenied,audit
from .advisory_collection import _text
from .advisory_metadata import digest
from .advisory_received import project_source
from .advisory_snapshots import _project
from .dependency_advisories import correlate
from .database import (repository_advisory_approvals as approvals,
    investigation_advisory_contexts as contexts,repository_authorizations as repositories,
    repository_dependency_approvals as dependencies,security_advisory_snapshots as snapshots,
    advisory_refresh_schedules as schedules,advisory_refresh_attempts as attempts,
    research_jobs as jobs,records,users,system_controls)
from .discovery_access import _now_ms
from .migrations import require_current

MAX_CONTEXT_BYTES=512*1024


def binding(row):
    return digest({key:row[key] for key in ('authorization_id','approved_by','source_type','source_id','configuration')})


def repository_binding(row):
    return digest({key:row[key] for key in ('id','owner_id','approved_by','program_id','root',
        'policy_reference','expires_at','max_bytes','max_files')})


def dependency_binding(row):
    return digest({key:row[key] for key in ('authorization_id','approved_by','manifest_paths','policy_reference','created_at')})


def context_binding(row):
    return digest({key:row[key] for key in ('record_id','authorization_id','snapshot_id','approval_binding_sha256',
        'record_payload_sha256','snapshot_binding_sha256','payload_sha256','created_at','expires_at')})


class RepositoryAdvisories:
    def __init__(self,engine):
        self.engine=engine

    def _accounts(self,conn,repository):
        for identifier,roles in sorted({repository['owner_id']:('owner','researcher'),
                repository['approved_by']:('owner',)}.items()):
            if conn.execute(update(users).where(users.c.id==identifier,users.c.active.is_(True),
                    users.c.role.in_(roles)).values(active=True)).rowcount!=1:
                raise AccessDenied('Current original research accounts required')

    def lock_accounts(self,conn,authorization_id):
        if conn.execute(select(approvals.c.authorization_id).where(approvals.c.authorization_id==authorization_id)).first():
            repository=conn.execute(select(repositories).where(repositories.c.id==authorization_id)).mappings().first()
            if not repository: raise AccessDenied('Repository source boundary unavailable')
            self._accounts(conn,repository)

    def _repository(self,conn,authorization_id,*,lock=False):
        if lock:
            conn.execute(update(repositories).where(repositories.c.id==authorization_id).values(active=repositories.c.active))
            conn.execute(update(dependencies).where(dependencies.c.authorization_id==authorization_id)
                .values(active=dependencies.c.active))
        repository=conn.execute(select(repositories).where(repositories.c.id==authorization_id)).mappings().first()
        dependency=conn.execute(select(dependencies).where(dependencies.c.authorization_id==authorization_id)).mappings().first()
        now=_now_ms(conn)//1000
        if (not repository or not dependency or not repository['active'] or repository['expires_at']<=now
                or not dependency['active'] or dependency['approved_by']!=repository['approved_by']):
            raise AccessDenied('Current separately approved dependency research required')
        from .dependency_manifests import validate_paths
        try: validate_paths(dependency['manifest_paths'])
        except ValueError: raise AccessDenied('Exact approved dependency boundary unavailable') from None
        for identifier,roles in {repository['owner_id']:('owner','researcher'),repository['approved_by']:('owner',)}.items():
            if not conn.execute(select(users.c.id).where(users.c.id==identifier,users.c.active.is_(True),
                    users.c.role.in_(roles))).first(): raise AccessDenied('Current original research accounts required')
        return repository

    def _snapshot(self,conn,repository,identifier,*,lock=False):
        if lock:
            conn.execute(update(snapshots).where(snapshots.c.id==identifier).values(active=snapshots.c.active))
        stored=conn.execute(select(snapshots).where(snapshots.c.id==identifier,
            snapshots.c.owner_id==repository['owner_id'],snapshots.c.program_id==repository['program_id'],
            snapshots.c.approved_by==repository['approved_by'])).mappings().first()
        if not stored: raise AccessDenied('Same-scope retained advisory unavailable')
        projected=project_source(conn,_project(stored))
        if not projected['active'] or projected['payload'] is None or projected['expires_at']<=_now_ms(conn)//1000:
            raise AccessDenied('Current retained advisory unavailable')
        return projected

    def _source(self,conn,repository,source_type,source_id,*,lock=False,snapshot_id=None):
        if source_type=='snapshot':
            if snapshot_id is not None and snapshot_id!=source_id: raise AccessDenied('Exact retained source required')
            snapshot=self._snapshot(conn,repository,source_id,lock=lock)
            return snapshot,snapshot['binding_sha256'],snapshot['expires_at']
        if source_type!='refresh_schedule': raise AccessDenied('Selected source type unavailable')
        from .advisory_refresh import AdvisoryRefresh
        schedule=AdvisoryRefresh._allowed(conn,source_id,lock=lock)
        if (schedule['owner_id']!=repository['owner_id'] or schedule['approved_by']!=repository['approved_by']
                or schedule['configuration']['program_id']!=repository['program_id']):
            raise AccessDenied('Same-scope advisory refresh required')
        query=select(attempts.c.snapshot_id).where(attempts.c.schedule_id==source_id,
            attempts.c.state=='succeeded',attempts.c.snapshot_id.is_not(None))
        if snapshot_id is not None: query=query.where(attempts.c.snapshot_id==snapshot_id)
        # Select only current retained sources; expired history cannot hide a usable later receipt.
        query=query.join(snapshots,snapshots.c.id==attempts.c.snapshot_id).where(snapshots.c.active.is_(True),
            snapshots.c.expires_at>_now_ms(conn)//1000,snapshots.c.redacted_at.is_(None))
        selected=conn.execute(query.order_by(attempts.c.created_at.desc(),attempts.c.id.desc()).limit(1)).scalar_one_or_none()
        if not selected: raise AccessDenied('Current received refresh source unavailable')
        snapshot=self._snapshot(conn,repository,selected,lock=lock)
        source=snapshot['retrieval_source']
        if not source or source['collection_approval_id']!=schedule['approval_id']:
            raise AccessDenied('Exact refresh receipt unavailable')
        return snapshot,schedule['binding_sha256'],schedule['expires_at']

    def approve(self,approver_id,authorization_id,*,source_type,source_id,policy_reference,expires_at,
            source_use_approved,derived_context_retention_approved):
        require_current(self.engine)
        if (not all(_text(value,maximum) for value,maximum in ((approver_id,36),(authorization_id,36),
                (source_id,36),(policy_reference,2000))) or source_type not in ('snapshot','refresh_schedule')
                or source_use_approved is not True or derived_context_retention_approved is not True
                or not isinstance(expires_at,datetime) or expires_at.tzinfo is None or expires_at.utcoffset() is None):
            raise ValueError('Separate bounded source-use and derived-retention approval required')
        expires=int(expires_at.astimezone(timezone.utc).timestamp())
        with self.engine.begin() as conn:
            conn.execute(update(system_controls).where(system_controls.c.id=='global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            repository=self._repository(conn,authorization_id)
            self._accounts(conn,repository)
            repository=self._repository(conn,authorization_id,lock=True)
            if repository['approved_by']!=approver_id: raise AccessDenied('Original repository approving owner required')
            if conn.execute(select(jobs.c.id).where(jobs.c.authorization_id==authorization_id,
                    jobs.c.state.in_(['queued','running','paused','blocked','committing']))).first():
                raise ValueError('Finish pending research before attaching advisory access')
            _,source_hash,source_deadline=self._source(conn,repository,source_type,source_id,lock=True)
            now=_now_ms(conn)//1000
            if not now<expires<=min(repository['expires_at'],source_deadline,now+30*86400):
                raise ValueError('Source-use deadline must fit repository and source authority')
            row=dict(authorization_id=authorization_id,approved_by=approver_id,source_type=source_type,
                source_id=source_id,active=True,configuration={'version':1,'program_id':repository['program_id'],
                    'source_binding_sha256':source_hash,'repository_binding_sha256':repository_binding(repository),
                    'dependency_binding_sha256':dependency_binding(conn.execute(select(dependencies).where(
                        dependencies.c.authorization_id==authorization_id)).mappings().one()),
                    'expires_at':expires,'policy_reference':policy_reference.strip(),
                    'source_use_approved':True,'derived_context_retention_approved':True})
            row['binding_sha256']=binding(row)
            existing=conn.execute(select(approvals).where(approvals.c.authorization_id==authorization_id)).mappings().first()
            if existing:
                if existing['binding_sha256']!=row['binding_sha256'] or binding(existing)!=existing['binding_sha256']:
                    raise ValueError('Immutable repository source binding differs')
                return authorization_id
            conn.execute(insert(approvals).values(**row))
            audit(conn,approver_id,'repository_advisory_source_approved',authorization_id)
            return authorization_id

    def revoke(self,approver_id,authorization_id):
        with self.engine.begin() as conn:
            if not conn.execute(select(users.c.id).where(users.c.id==approver_id,users.c.active.is_(True),
                    users.c.role=='owner').with_for_update()).first(): raise AccessDenied('Active original owner required')
            if conn.execute(update(approvals).where(approvals.c.authorization_id==authorization_id,
                    approvals.c.approved_by==approver_id).values(active=False)).rowcount!=1:
                raise AccessDenied('Owned repository source approval unavailable')
            audit(conn,approver_id,'repository_advisory_source_revoked',authorization_id)

    def _allowed(self,conn,authorization_id,*,lock=False,snapshot_id=None):
        repository=self._repository(conn,authorization_id,lock=lock)
        if lock:
            conn.execute(update(approvals).where(approvals.c.authorization_id==authorization_id).values(active=approvals.c.active))
        row=conn.execute(select(approvals).where(approvals.c.authorization_id==authorization_id)).mappings().first()
        fields={'version','program_id','source_binding_sha256','repository_binding_sha256','dependency_binding_sha256',
            'expires_at','policy_reference',
            'source_use_approved','derived_context_retention_approved'}
        value=row['configuration'] if row else None
        if (not row or not row['active'] or row['approved_by']!=repository['approved_by']
                or not isinstance(value,dict) or set(value)!=fields or type(value['version']) is not int
                or value['version']!=1 or binding(row)!=row['binding_sha256']
                or value['program_id']!=repository['program_id']
                or value['repository_binding_sha256']!=repository_binding(repository)
                or value['dependency_binding_sha256']!=dependency_binding(conn.execute(select(dependencies).where(
                    dependencies.c.authorization_id==authorization_id)).mappings().one())
                or type(value['expires_at']) is not int
                or value['expires_at']<=_now_ms(conn)//1000 or value['expires_at']>repository['expires_at']
                or value['source_use_approved'] is not True or value['derived_context_retention_approved'] is not True
                or not _text(value['policy_reference'],2000)):
            raise AccessDenied('Current repository advisory source use unavailable')
        snapshot,source_hash,deadline=self._source(conn,repository,row['source_type'],row['source_id'],
            lock=lock,snapshot_id=snapshot_id)
        if source_hash!=value['source_binding_sha256'] or value['expires_at']>deadline:
            raise AccessDenied('Repository advisory source binding differs')
        return dict(row),snapshot

    def prepare_publication(self,conn,job,policy,result):
        result=dict(result)
        result.pop('dependency_advisory_context',None)
        if not conn.execute(select(approvals.c.authorization_id).where(approvals.c.authorization_id==job['authorization_id'])).first():
            return result,None
        try:
            approval,snapshot=self._allowed(conn,job['authorization_id'],lock=True)
            dependency=conn.execute(select(dependencies).where(dependencies.c.authorization_id==job['authorization_id'])).mappings().one()
            inventory=result.get('declared_dependencies',{})
            if (inventory.get('policy_reference')!=dependency['policy_reference']
                    or sorted(item['component'] for item in inventory.get('files',[]))!=sorted(dependency['manifest_paths'])):
                raise AccessDenied('Exact approved dependency capture required')
            expires=min(approval['configuration']['expires_at'],snapshot['expires_at'])
            def checkpoint():
                if _now_ms(conn)//1000>=expires: raise AccessDenied('Source retention expired')
            payload=correlate(result,snapshot['payload'],cancellation_check=checkpoint)
            if len(json.dumps(payload,allow_nan=False).encode())>MAX_CONTEXT_BYTES:
                raise ValueError('Derived context bound exceeded')
            checkpoint()
            self._allowed(conn,job['authorization_id'],snapshot_id=snapshot['id'])
            now=_now_ms(conn)//1000
            expires=min(approval['configuration']['expires_at'],snapshot['expires_at'])
            projected=dict(result,dependency_advisory_context={'version':'retained-repository-advisory-context-v1',
                'record_id':job['id'],'retention_expires_at':expires,'training_truth':False,
                'testing_authorized':False,'submission_authorized':False,'network_requests':0})
            projected['research_stages']=list(result.get('research_stages',[]))+[
                {'stage':'declared_dependency_advisories','status':payload['status']}]
            row=dict(record_id=job['id'],authorization_id=job['authorization_id'],snapshot_id=snapshot['id'],
                approval_binding_sha256=approval['binding_sha256'],record_payload_sha256=digest(projected),
                snapshot_binding_sha256=snapshot['binding_sha256'],payload_sha256=digest(payload),
                payload=payload,created_at=now,expires_at=expires,redacted_at=None)
            row['binding_sha256']=context_binding(row)
            return projected,row
        except (AccessDenied,ValueError,TypeError,KeyError):
            # Independent static research may complete; affected source use stops without a derived copy.
            return dict(result,research_stages=list(result.get('research_stages',[]))+[
                {'stage':'declared_dependency_advisories','status':'unavailable'}]),None

    def read(self,actor,record_id):
        require_current(self.engine)
        with self.engine.begin() as conn:
            if actor.get('role') not in ('owner','researcher'): raise AccessDenied('Original researcher context required')
            record=conn.execute(select(records).where(records.c.id==record_id,records.c.owner_id==actor.get('id'),
                records.c.kind=='investigation')).mappings().first()
            row=conn.execute(select(contexts).where(contexts.c.record_id==record_id)).mappings().first()
            if not record or not row: raise AccessDenied('Owned retained context unavailable')
            conn.execute(update(system_controls).where(system_controls.c.id=='global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            self.lock_accounts(conn,row['authorization_id'])
            approval,snapshot=self._allowed(conn,row['authorization_id'],lock=True,snapshot_id=row['snapshot_id'])
            conn.execute(update(records).where(records.c.id==record_id).values(created_at=records.c.created_at))
            record=conn.execute(select(records).where(records.c.id==record_id)).mappings().one()
            conn.execute(update(contexts).where(contexts.c.record_id==record_id).values(redacted_at=contexts.c.redacted_at))
            row=conn.execute(select(contexts).where(contexts.c.record_id==record_id)).mappings().one()
            now=_now_ms(conn)//1000
            if (not conn.execute(select(users.c.id).where(users.c.id==actor['id'],users.c.active.is_(True),
                    users.c.role==actor['role'])).first() or row['redacted_at'] is not None or row['expires_at']<=now
                    or row['binding_sha256']!=context_binding(row) or row['record_payload_sha256']!=digest(record['payload'])
                    or row['approval_binding_sha256']!=approval['binding_sha256']
                    or row['snapshot_binding_sha256']!=snapshot['binding_sha256']
                    or not isinstance(row['payload'],dict) or row['payload_sha256']!=digest(row['payload'])
                    or record['owner_id']!=actor['id']
                    or record['payload'].get('owner_id')!=record['owner_id']
                    or record['payload'].get('program_id')!=record['program_id']
                    or record['program_id']!=approval['configuration']['program_id']
                    or row['expires_at']<=_now_ms(conn)//1000):
                raise AccessDenied('Current owned advisory context integrity unavailable')
            return dict(row['payload'],investigation_id=record_id,snapshot_id=row['snapshot_id'],
                retrieval_source=snapshot['retrieval_source'],input_sha256=snapshot['input_sha256'],
                binding_sha256=row['binding_sha256'],retention_expires_at=row['expires_at'])

    def expire(self,limit=100):
        if type(limit) is not int or not 1<=limit<=100: raise ValueError('Bounded context expiration required')
        require_current(self.engine)
        with self.engine.begin() as conn:
            now=_now_ms(conn)//1000
            selected=select(contexts.c.record_id).where(contexts.c.expires_at<=now,contexts.c.redacted_at.is_(None))
            selected=selected.order_by(contexts.c.expires_at,contexts.c.record_id).limit(limit)
            return conn.execute(update(contexts).where(contexts.c.record_id.in_(selected),contexts.c.redacted_at.is_(None))
                .values(payload=None,redacted_at=now)).rowcount


def hold_after_restore(conn):
    conn.execute(update(approvals).values(active=False))
