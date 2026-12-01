"""Configuration leases, shared quotas and fenced redacted publication."""
import time,secrets
from sqlalchemy import select,update,insert
from .configuration_registry import ConfigurationRegistry
from .configuration_result import validate
from .database import (configuration_jobs as jobs,configuration_authorizations as approvals,
    research_jobs,validation_jobs,source_analysis_jobs,source_model_jobs,scanner_jobs,operation_controls as controls,system_controls,run_quotas as quotas,records,users)
from .accounts import AccessDenied,audit
from .persistence import conflict_insert
from .jobs import JobStopped

class ConfigurationQueue(ConfigurationRegistry):
    def _gate(self,conn,job,*,require_filesystem=True):
        if conn.execute(update(system_controls).where(system_controls.c.id=='global',system_controls.c.emergency_stopped.is_(False))
                .values(emergency_stopped=False)).rowcount!=1:raise JobStopped('emergency_stop')
        try:policy,grant=self._allowed(conn,job['owner_id'],job['authorization_id'],require_filesystem=require_filesystem)
        except (AccessDenied,ValueError,TypeError):raise JobStopped('authorization_unavailable') from None
        for identifier in sorted({policy['approved_by'],job['owner_id']}):
            role_condition=users.c.role=='owner' if identifier==policy['approved_by'] else users.c.role.in_(['owner','researcher'])
            if conn.execute(update(users).where(users.c.id==identifier,users.c.active.is_(True),role_condition)
                    .values(active=True)).rowcount!=1:raise JobStopped('authorization_unavailable')
        if conn.execute(update(approvals).where(approvals.c.id==policy['id'],approvals.c.active.is_(True),
                approvals.c.expires_at>int(time.time())).values(active=True)).rowcount!=1:
            raise JobStopped('authorization_unavailable')
        if conn.execute(update(controls).where(controls.c.owner_id==job['owner_id'],controls.c.paused.is_(False))
                .values(paused=False)).rowcount!=1:raise JobStopped('operations_paused')
        return policy,grant

    def claim(self):
        from .migrations import require_current
        require_current(self.engine);now=int(time.time())
        with self.engine.begin() as conn:
            conn.execute(update(jobs).where(jobs.c.state=='running',jobs.c.lease_until<=now,jobs.c.attempts<3)
                .values(state='queued',available_at=now,lease_token=None,lease_until=None,error_code='lease_expired'))
            conn.execute(update(jobs).where(jobs.c.state=='running',jobs.c.lease_until<=now,jobs.c.attempts>=3)
                .values(state='failed',lease_token=None,lease_until=None,error_code='attempt_limit'))
        with self.engine.begin() as conn:
            candidates=conn.execute(select(jobs).where(jobs.c.state=='queued',jobs.c.available_at<=now,jobs.c.attempts<3)
                .order_by(jobs.c.created_at,jobs.c.id).limit(100)).mappings().all()
            for job in candidates:
                try:policy,grant=self._gate(conn,job)
                except JobStopped as error:
                    conn.execute(update(jobs).where(jobs.c.id==job['id'],jobs.c.state=='queued')
                        .values(state='paused' if str(error) in {'operations_paused','emergency_stop'} else 'blocked',error_code=str(error)))
                    continue
                control=conn.execute(select(controls).where(controls.c.owner_id==job['owner_id'])).mappings().one()
                if any(conn.execute(select(table.c.id).where(table.c.owner_id==job['owner_id'],table.c.state.in_(['running','committing']))).first()
                        for table in (research_jobs,validation_jobs,jobs,source_analysis_jobs,source_model_jobs,scanner_jobs)):continue
                day=int(time.time())//86400
                conn.execute(conflict_insert(conn,quotas).values(owner_id=job['owner_id'],utc_day=day,used=0)
                    .on_conflict_do_nothing(index_elements=[quotas.c.owner_id,quotas.c.utc_day]))
                reserved=conn.execute(update(quotas).where(quotas.c.owner_id==job['owner_id'],quotas.c.utc_day==day,
                    quotas.c.used<control['daily_run_limit']).values(used=quotas.c.used+1))
                if reserved.rowcount!=1:
                    conn.execute(update(jobs).where(jobs.c.id==job['id'],jobs.c.state=='queued').values(available_at=(day+1)*86400,error_code='daily_run_limit'))
                    continue
                token=secrets.token_hex(32);claimed=conn.execute(update(jobs).where(jobs.c.id==job['id'],jobs.c.state=='queued')
                    .values(state='running',attempts=jobs.c.attempts+1,lease_token=token,lease_until=now+120,error_code=None))
                if claimed.rowcount!=1:raise JobStopped('configuration_claim_race')
                audit(conn,job['owner_id'],'configuration_job_claimed',job['id'])
                return dict(job,state='running',attempts=job['attempts']+1,lease_token=token,lease_until=now+120)
        return None

    def check(self,job_id,token):
        now=int(time.time())
        with self.engine.begin() as conn:
            job=conn.execute(select(jobs).where(jobs.c.id==job_id,jobs.c.state=='running',jobs.c.lease_token==token,jobs.c.lease_until>now)).mappings().first()
            if job is None:raise JobStopped('lease_or_job_unavailable')
            _,grant=self._gate(conn,job)
            if job['lease_until']<=now+60:
                conn.execute(update(jobs).where(jobs.c.id==job_id,jobs.c.state=='running',jobs.c.lease_token==token,jobs.c.lease_until>now).values(lease_until=now+120))
            return grant

    def finish(self,job_id,token,result):
        now=int(time.time())
        with self.engine.begin() as conn:
            job=conn.execute(select(jobs).where(jobs.c.id==job_id,jobs.c.state=='running',jobs.c.lease_token==token,jobs.c.lease_until>now)).mappings().first()
            if job is None:raise JobStopped('lease_or_job_unavailable')
            _,grant=self._gate(conn,job);validate(result,grant)
            self._gate(conn,job)
            fenced=conn.execute(update(jobs).where(jobs.c.id==job_id,jobs.c.state=='running',jobs.c.lease_token==token,jobs.c.lease_until>int(time.time())).values(state='committing'))
            if fenced.rowcount!=1:raise JobStopped('lease_or_job_unavailable')
            conn.execute(insert(records).values(id=job_id,owner_id=job['owner_id'],program_id=grant.program_id,
                kind='configuration_investigation',payload=result,created_at=int(time.time())))
            conn.execute(update(jobs).where(jobs.c.id==job_id).values(state='succeeded',result_record_id=job_id,lease_token=None,lease_until=None,error_code=None))
            audit(conn,job['owner_id'],'configuration_job_succeeded',job_id)

    def fail(self,job_id,token,code):
        if code not in {'authorization_unavailable','worker_shutdown','configuration_review_failed','operations_paused','emergency_stop'}:
            code='configuration_review_failed'
        with self.engine.begin() as conn:
            job=conn.execute(select(jobs).where(jobs.c.id==job_id,jobs.c.state=='running',jobs.c.lease_token==token,jobs.c.lease_until>int(time.time()))).mappings().first()
            if job is None:return
            state='queued' if code=='worker_shutdown' and job['attempts']<3 else 'paused' if code in {'operations_paused','emergency_stop'} else 'failed'
            conn.execute(update(jobs).where(jobs.c.id==job_id,jobs.c.lease_token==token).values(state=state,error_code=code,
                available_at=int(time.time())+30,lease_token=None,lease_until=None))
            audit(conn,job['owner_id'],'configuration_job_'+state,job_id)
