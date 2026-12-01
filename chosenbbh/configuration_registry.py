"""Durable explicit configuration consent and admission; no worker activation."""
import time,uuid
from pathlib import Path
from datetime import datetime,timezone
from sqlalchemy import select,insert,update,and_
from .accounts import AccessDenied,audit
from .configuration_capture import ConfigurationGrant
from .compose_configuration_review import PROFILE,validate_paths
from .database import (users,configuration_authorizations as approvals,configuration_jobs as jobs,
    operation_controls,system_controls,records)
from .migrations import require_current
from .persistence import conflict_insert

class ConfigurationRegistry:
    def __init__(self,engine):self.engine=engine

    def _actor(self,conn,actor):
        if actor.get('role') not in {'owner','researcher'} or not conn.execute(select(users.c.id).where(
                users.c.id==actor['id'],users.c.active.is_(True),users.c.role==actor['role'])).first():
            raise AccessDenied('Active configuration research account required')

    def approve(self,approver_id,grant):
        require_current(self.engine)
        if type(grant) is not ConfigurationGrant:raise AccessDenied('Configuration-only approval required')
        grant.require(grant.owner_id,grant.program_id)
        if len(str(grant.root))>2000:raise ValueError('Bounded configuration root required')
        identifier=str(uuid.uuid4());now=int(time.time())
        with self.engine.begin() as conn:
            self._actor(conn,{'id':approver_id,'role':'owner'})
            recipient=conn.execute(select(users.c.role).where(users.c.id==grant.owner_id,users.c.active.is_(True))).scalar_one_or_none()
            self._actor(conn,{'id':grant.owner_id,'role':recipient})
            conn.execute(insert(approvals).values(id=identifier,owner_id=grant.owner_id,approved_by=approver_id,
                program_id=grant.program_id,root=str(grant.root),paths=list(validate_paths(grant.paths)),
                profile=PROFILE,policy_reference=grant.policy_reference,max_bytes=grant.max_bytes,
                expires_at=int(grant.expires_at.timestamp()),active=True,created_at=now))
            conn.execute(conflict_insert(conn,operation_controls).values(owner_id=grant.owner_id,paused=False,daily_run_limit=10)
                .on_conflict_do_nothing(index_elements=[operation_controls.c.owner_id]))
            audit(conn,approver_id,'configuration_authorization_approved',identifier)
        return identifier

    def _allowed(self,conn,owner_id,authorization_id,*,require_filesystem=True):
        now=int(time.time())
        value=conn.execute(select(approvals).where(approvals.c.id==authorization_id,
            approvals.c.owner_id==owner_id,approvals.c.active.is_(True),approvals.c.expires_at>now)).mappings().first()
        if value is None or value['profile']!=PROFILE:raise AccessDenied('Current configuration authorization unavailable')
        self._actor(conn,{'id':value['approved_by'],'role':'owner'})
        role=conn.execute(select(users.c.role).where(users.c.id==owner_id)).scalar_one_or_none()
        self._actor(conn,{'id':owner_id,'role':role})
        grant=ConfigurationGrant(owner_id,value['program_id'],Path(value['root']),tuple(value['paths']),
            value['policy_reference'],datetime.fromtimestamp(value['expires_at'],timezone.utc),True,value['max_bytes'])
        if require_filesystem:
            grant.require(owner_id,value['program_id'])
        else:
            grant.require_metadata(owner_id,value['program_id'])
        return value,grant

    def enqueue(self,actor,authorization_id,dedupe_key):
        require_current(self.engine)
        if type(dedupe_key) is not str or not 1<=len(dedupe_key)<=200:
            raise ValueError('Bounded configuration job key required')
        now=int(time.time());identifier=str(uuid.uuid4())
        with self.engine.begin() as conn:
            self._actor(conn,actor)
            if conn.execute(update(system_controls).where(system_controls.c.id=='global',
                    system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount!=1:
                raise AccessDenied('Configuration admission stopped')
            self._allowed(conn,actor['id'],authorization_id)
            if not conn.execute(select(operation_controls.c.owner_id).where(operation_controls.c.owner_id==actor['id'],
                    operation_controls.c.paused.is_(False))).first():raise AccessDenied('Configuration admission paused')
            conn.execute(conflict_insert(conn,jobs).values(id=identifier,owner_id=actor['id'],authorization_id=authorization_id,
                dedupe_key=dedupe_key,state='queued',attempts=0,available_at=now,created_at=now)
                .on_conflict_do_nothing(index_elements=[jobs.c.owner_id,jobs.c.dedupe_key]))
            job=conn.execute(select(jobs).where(jobs.c.owner_id==actor['id'],jobs.c.dedupe_key==dedupe_key)).mappings().one()
            if job['authorization_id']!=authorization_id:raise AccessDenied('Job key refers to another configuration authorization')
            if job['id']==identifier:audit(conn,actor['id'],'configuration_job_queued',identifier)
            return job['id']

    def revoke(self,actor,authorization_id):
        require_current(self.engine)
        with self.engine.begin() as conn:
            self._actor(conn,actor)
            if actor['role']!='owner':raise AccessDenied('Configuration revocation requires its owner approver')
            value=conn.execute(select(approvals).where(approvals.c.id==authorization_id,
                approvals.c.approved_by==actor['id'])).mappings().first()
            if value is None:raise AccessDenied('Owned configuration approval unavailable')
            conn.execute(update(approvals).where(approvals.c.id==authorization_id).values(active=False))
            audit(conn,actor['id'],'configuration_authorization_revoked',authorization_id)

    def list_jobs(self,actor):
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            query=select(jobs.c.id,jobs.c.authorization_id,jobs.c.state,jobs.c.attempts,
                jobs.c.created_at,records.c.id.label('result_record_id')).outerjoin(records,and_(
                    jobs.c.result_record_id==records.c.id,records.c.id==jobs.c.id,
                    jobs.c.state=='succeeded',records.c.owner_id==jobs.c.owner_id,
                    records.c.kind=='configuration_investigation')).where(jobs.c.owner_id==actor['id'])
            return [dict(row) for row in conn.execute(query.order_by(
                jobs.c.created_at.desc(),jobs.c.id).limit(100)).mappings()]
