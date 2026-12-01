"""Explicit funded hypotheses for retained Go observations; no default activation.

This separate lane never creates repository grants or budgets. It shares the
existing lifetime Spending ledger and regenerates minimized input from a current,
authenticated source snapshot at every authority checkpoint. Provider adapters
are trusted transports. Approved input counting and generation have separate
once-only durable send gates under the same lifetime reservation.
"""
from datetime import datetime
import hashlib
import json
import secrets
import uuid
from sqlalchemy import insert,select,update,text as sql_text
from .accounts import AccessDenied,audit
from .database import (users,operation_controls,system_controls,run_quotas,
    source_analysis_jobs,source_analysis_approvals,research_jobs,validation_jobs,configuration_jobs,scanner_jobs,
    spending_budgets,spending_reservations,source_model_approvals as approvals,
    source_model_jobs as jobs,source_model_attempts as attempts,source_model_usage_receipts as receipts)
from .discovery_access import _now_ms
from .go_reasoning import build_request,validate_request,profile_sha256
from .model_billing import rate,rated_cost
from .migrations import require_current
from .persistence import conflict_insert,approval_transaction
from .reasoning import ModelRequest,ModelResponse,destination_origin,parse_advice
from .source_evidence_retention import digest
from .source_provenance import completed_source
from .source_updates import _serialize
from .spending import Spending,text,amount

LIFETIME_MAX_MICROUNITS=100000
VERSION='retained-source-model-advice-v1'


def _binding(row):
    return digest({key:row[key] for key in ('source_analysis_id','snapshot_id','budget_id',
        'owner_id','approved_by','request_key','configuration','expires_at')})


class SourceModelAnalysis:
    def __init__(self,engine):
        self.engine=engine;self.spending=Spending(engine);require_current(engine)

    @staticmethod
    def _account(conn,identifier,roles):
        if not conn.execute(select(users.c.id).where(users.c.id==identifier,
                users.c.active.is_(True),users.c.role.in_(roles))).first():
            raise AccessDenied('Active source model account required')

    @staticmethod
    def _budget(conn,identifier,owner,program,provider,model,now):
        row=conn.execute(select(spending_budgets).where(spending_budgets.c.id==identifier)).mappings().first()
        if (not row or not row['active'] or row['expires_at']<=now or row['currency']!='USD'
                or (row['owner_id'],row['program_id'],row['provider'],row['model'])!=(owner,program,provider,model)
                or not 0<row['limit_microunits']<=LIFETIME_MAX_MICROUNITS
                or row['held_microunits']<0 or row['spent_microunits']<0):
            raise AccessDenied('Existing bounded lifetime model budget required')
        return row

    def approve(self,approver_id,source_analysis_id,budget_id,*,provider,model,destination,
            input_microunits_per_million,output_microunits_per_million,fixed_microunits,
            pricing_reference,policy_reference,expires_at,request_key,max_calls=1,max_input_bytes=16000,
            model_egress_approved,source_advice_retention_approved,input_token_count_approved=False,connection=None):
        """Internal owner operation; persists finite permission, starts no request."""
        if (type(input_token_count_approved) is not bool or model_egress_approved is not True or source_advice_retention_approved is not True
                or type(max_calls) is not int or not 1<=max_calls<=20
                or type(max_input_bytes) is not int or not 1024<=max_input_bytes<=16000
                or not isinstance(expires_at,datetime) or expires_at.utcoffset() is None):
            raise ValueError('Explicit bounded retained-source model authority required')
        for value in (input_microunits_per_million,output_microunits_per_million):rate(value)
        amount(fixed_microunits,zero=True)
        config=dict(version=2,provider=text(provider,100),model=text(model,200),
            destination_origin=destination_origin(destination),profile_sha256=profile_sha256(),
            max_calls=max_calls,max_input_bytes=max_input_bytes,
            input_microunits_per_million=input_microunits_per_million,
            output_microunits_per_million=output_microunits_per_million,fixed_microunits=fixed_microunits,
            pricing_reference=text(pricing_reference,2000),
            policy_reference_sha256=hashlib.sha256(text(policy_reference,2000).encode()).hexdigest(),
            model_egress_approved=True,source_advice_retention_approved=True,
            input_token_count_approved=input_token_count_approved)
        request_key=text(request_key,200)
        with approval_transaction(self.engine,connection) as conn:
            _serialize(conn);now=_now_ms(conn)//1000
            source_job=conn.execute(select(source_analysis_jobs).where(source_analysis_jobs.c.id==source_analysis_id)).mappings().first()
            if not source_job:raise AccessDenied('Owned completed retained source required')
            source=completed_source(conn,source_job['owner_id'],source_analysis_id)
            analysis=conn.execute(select(source_analysis_approvals).where(
                source_analysis_approvals.c.id==source_job['approval_id'])).mappings().first()
            if (not source or not analysis or analysis['approved_by']!=approver_id
                    or source['payload'].get('asset_kind')!='retained_source_snapshot'):
                raise AccessDenied('Original approving owner and current retained source required')
            self._account(conn,approver_id,('owner',));self._account(conn,source['owner_id'],('owner','researcher'))
            budget=self._budget(conn,budget_id,source['owner_id'],source['program_id'],config['provider'],config['model'],now)
            expiry=int(expires_at.timestamp())
            if (budget['approved_by']!=approver_id or not now<expiry<=min(budget['expires_at'],source['_retained_source']['retained_until'])
                    or max(1,rated_cost(config,ModelRequest.max_input_tokens,ModelRequest.max_output_tokens))>budget['limit_microunits']):
                raise AccessDenied('Source model permission exceeds existing authority or lifetime cap')
            row=dict(id=str(uuid.uuid4()),owner_id=source['owner_id'],approved_by=approver_id,
                source_analysis_id=source_analysis_id,snapshot_id=source_job['snapshot_id'],budget_id=budget_id,
                request_key=request_key,configuration=config,expires_at=expiry,active=True,created_at=now)
            row['binding_sha256']=_binding(row)
            created=conn.execute(conflict_insert(conn,approvals).values(**row).on_conflict_do_nothing(
                index_elements=[approvals.c.owner_id,approvals.c.request_key]).returning(approvals.c.id)).scalar_one_or_none()
            stored=conn.execute(select(approvals).where(approvals.c.owner_id==row['owner_id'],
                approvals.c.request_key==request_key)).mappings().one()
            if (not stored['active'] or stored['binding_sha256']!=row['binding_sha256'] or _binding(stored)!=row['binding_sha256']):
                raise AccessDenied('Source model approval cannot change, refill or reactivate')
            if created:audit(conn,approver_id,'source_model_approved',created)
            return stored['id']

    def _authority(self,conn,identifier,*,running=True):
        approval=conn.execute(select(approvals).where(approvals.c.id==identifier)).mappings().first()
        now=_now_ms(conn)//1000
        if (not approval or not approval['active'] or approval['expires_at']<=now
                or _binding(approval)!=approval['binding_sha256']):
            raise AccessDenied('Current retained-source model approval required')
        config=approval['configuration'];owner=approval['owner_id']
        self._account(conn,owner,('owner','researcher'));self._account(conn,approval['approved_by'],('owner',))
        if running:
            if (not conn.execute(select(system_controls.c.id).where(system_controls.c.id=='global',
                    system_controls.c.emergency_stopped.is_(False))).first()
                    or not conn.execute(select(operation_controls.c.owner_id).where(operation_controls.c.owner_id==owner,
                    operation_controls.c.paused.is_(False))).first()):
                raise AccessDenied('Retained-source model work is stopped')
        source=completed_source(conn,owner,approval['source_analysis_id'])
        source_job=conn.execute(select(source_analysis_jobs).where(source_analysis_jobs.c.id==approval['source_analysis_id'])).mappings().first()
        analysis=conn.execute(select(source_analysis_approvals).where(
            source_analysis_approvals.c.id==source_job['approval_id'])).mappings().first() if source_job else None
        if (not source or not source_job or not analysis or analysis['approved_by']!=approval['approved_by']
                or approval['snapshot_id']!=source_job['snapshot_id']
                or approval['expires_at']>source['_retained_source']['retained_until']
                or config.get('profile_sha256')!=profile_sha256()
                or config.get('version')!=2 or type(config.get('input_token_count_approved')) is not bool
                or config.get('model_egress_approved') is not True or config.get('source_advice_retention_approved') is not True):
            raise AccessDenied('Source model profile or source provenance differs')
        budget=self._budget(conn,approval['budget_id'],owner,source['program_id'],config['provider'],config['model'],now)
        if (budget['approved_by']!=approval['approved_by'] or approval['expires_at']>budget['expires_at']):
            raise AccessDenied('Source model funding authority differs')
        if approval['request_key'].startswith('scheduled-source-model:'):
            from .source_model_scheduler import require_scheduled_approval
            require_scheduled_approval(conn,approval,now=now,running=running)
        return approval,source,source_job,now

    def enqueue(self,actor,approval_id,*,observation_indexes=None,connection=None):
        if actor.get('role') not in ('owner','researcher'):raise AccessDenied('Owned source model preparation required')
        with approval_transaction(self.engine,connection) as conn:
            _serialize(conn);approval,source,source_job,now=self._authority(conn,approval_id)
            if actor.get('id')!=approval['owner_id']:raise AccessDenied('Owned source model preparation required')
            findings=source['payload']['findings']
            indexes=list(range(len(findings))) if observation_indexes is None else observation_indexes
            if (type(indexes) is not list or not 1<=len(indexes)<=approval['configuration']['max_calls']
                    or any(type(i) is not int or not 0<=i<len(findings) for i in indexes) or indexes!=sorted(set(indexes))):
                raise ValueError('Explicit complete bounded observation selection required')
            prepared=[]
            for i in indexes:
                request,_,binding=build_request(source['payload'],findings[i])
                if validate_request(request,source['owner_id'],source['program_id'],source['payload']['policy_reference'])>approval['configuration']['max_input_bytes']:
                    raise AccessDenied('Minimized source model input exceeds approval')
                prepared.append((i,request,binding))
            used=conn.execute(select(jobs.c.observation_index).where(jobs.c.approval_id==approval_id)).scalars().all()
            if len(set(used)|set(indexes))>approval['configuration']['max_calls']:
                raise AccessDenied('Finite source model call allowance exhausted')
            identifiers=[]
            for index,request,binding in prepared:
                identifier=str(uuid.uuid5(uuid.NAMESPACE_URL,'retained-source-model:'+approval_id+':'+str(index)))
                row=dict(id=identifier,approval_id=approval_id,owner_id=approval['owner_id'],
                    source_record_id=source['id'],source_analysis_id=source_job['id'],snapshot_id=source_job['snapshot_id'],
                    source_sha256=digest(source['payload']),manifest_sha256=source_job['manifest_sha256'],
                    observation_index=index,request_sha256=request.request_sha256,binding_sha256=binding,
                    state='queued',attempts=0,created_at=now,payload=None,expires_at=approval['expires_at'])
                conn.execute(conflict_insert(conn,jobs).values(**row).on_conflict_do_nothing(
                    index_elements=[jobs.c.approval_id,jobs.c.observation_index]))
                old=conn.execute(select(jobs).where(jobs.c.id==identifier)).mappings().one()
                if any(old[k]!=v for k,v in row.items() if k not in ('state','attempts','created_at','payload')):
                    raise AccessDenied('Retained model request commitment differs')
                identifiers.append(identifier)
            return identifiers

    def _material(self,conn,job,*,running=True):
        approval,source,source_job,now=self._authority(conn,job['approval_id'],running=running)
        if (job['owner_id']!=approval['owner_id'] or job['source_record_id']!=source['id']
                or job['source_analysis_id']!=source_job['id'] or job['snapshot_id']!=approval['snapshot_id']
                or job['manifest_sha256']!=source_job['manifest_sha256'] or job['source_sha256']!=digest(source['payload'])
                or job['expires_at']!=approval['expires_at'] or job['expires_at']<=now or job['redacted_at'] is not None):
            raise AccessDenied('Current source model request provenance required')
        index=job['observation_index'];findings=source['payload']['findings']
        if type(index) is not int or not 0<=index<len(findings):raise AccessDenied('Source observation unavailable')
        request,evidence,binding=build_request(source['payload'],findings[index])
        if ((request.request_sha256,binding)!=(job['request_sha256'],job['binding_sha256'])
                or validate_request(request,source['owner_id'],source['program_id'],source['payload']['policy_reference'])>approval['configuration']['max_input_bytes']):
            raise AccessDenied('Minimized source model request differs')
        return approval,source,request,evidence,binding,now

    def claim(self,approval_id,*,job_id=None):
        """Only an explicitly configured approval; interrupted jobs never replay."""
        if job_id is not None:
            try:
                if str(uuid.UUID(job_id))!=job_id:raise ValueError()
            except (ValueError,TypeError,AttributeError):raise ValueError('Exact canonical source model job required')
        with self.engine.begin() as conn:
            _serialize(conn);now=_now_ms(conn)//1000
            selection=(jobs.c.id==job_id) if job_id is not None else True
            conn.execute(update(jobs).where(selection,jobs.c.approval_id==approval_id,jobs.c.state.in_(('running','committing')),
                jobs.c.lease_until<=now).values(state='held_process_lost',lease_token=None,lease_until=None,error_code='process_lost_no_replay'))
            self._authority(conn,approval_id)
            candidates=conn.execute(select(jobs).where(selection,jobs.c.approval_id==approval_id,jobs.c.state=='queued')
                .order_by(jobs.c.created_at,jobs.c.id).limit(20)).mappings().all()
            for job in candidates:
                # Legacy research/validation claims serialize on this owner row
                # without taking the source lane's global lock. Share that same
                # lock before inspecting any lane's running state or quota.
                if conn.execute(update(operation_controls).where(operation_controls.c.owner_id==job['owner_id'],
                        operation_controls.c.paused.is_(False)).values(paused=False)).rowcount!=1:
                    raise AccessDenied('Retained-source model work is paused')
                approval,source,request,_,_,now=self._material(conn,job)
                if any(conn.execute(select(table.c.id).where(table.c.owner_id==job['owner_id'],
                        table.c.state.in_(('running','committing')))).first()
                        for table in (research_jobs,validation_jobs,configuration_jobs,source_analysis_jobs,jobs,scanner_jobs)):
                    return None
                control=conn.execute(select(operation_controls).where(operation_controls.c.owner_id==job['owner_id'])).mappings().one()
                day=now//86400
                conn.execute(conflict_insert(conn,run_quotas).values(owner_id=job['owner_id'],utc_day=day,used=0)
                    .on_conflict_do_nothing(index_elements=[run_quotas.c.owner_id,run_quotas.c.utc_day]))
                quota=conn.execute(select(run_quotas).where(run_quotas.c.owner_id==job['owner_id'],run_quotas.c.utc_day==day)).mappings().one()
                if quota['used']>=control['daily_run_limit']:return None
                # The restricted PostgreSQL role's reviewed trigger consumes
                # quota atomically with the claim, including direct SQL callers.
                # Trusted fixtures/SQLite keep the existing application path.
                guarded=False
                if conn.dialect.name=='postgresql' and conn.execute(sql_text(
                        "SELECT to_regprocedure('source_model_claims_quota()') IS NOT NULL")).scalar_one():
                    guarded=conn.execute(sql_text('SELECT source_model_claims_quota()')).scalar_one()
                if not guarded:
                    conn.execute(update(run_quotas).where(run_quotas.c.owner_id==job['owner_id'],run_quotas.c.utc_day==day)
                        .values(used=run_quotas.c.used+1))
                token=secrets.token_hex(32)
                conn.execute(update(jobs).where(jobs.c.id==job['id'],jobs.c.state=='queued').values(
                    state='running',attempts=1,lease_token=token,lease_until=min(now+60,job['expires_at'])))
                return dict(job,state='running',attempts=1,lease_token=token,lease_until=min(now+60,job['expires_at']))
            return None

    def _live(self,conn,identifier,token,provider=None,request=None):
        job=conn.execute(select(jobs).where(jobs.c.id==identifier)).mappings().first()
        now=_now_ms(conn)//1000
        if (not job or job['state'] not in ('running','committing') or job['attempts']!=1
                or job['lease_token']!=token or job['lease_until'] is None or job['lease_until']<=now):
            raise AccessDenied('Current one-shot source model lease required')
        context=self._material(conn,job);approval=context[0];config=approval['configuration']
        if provider is not None:
            if ((provider.provider_id,provider.model_id,destination_origin(provider.destination_origin))!=
                    (config['provider'],config['model'],config['destination_origin'])
                    or type(getattr(provider,'requires_remote_count',False)) is not bool
                    or getattr(provider,'requires_remote_count',False) is not config.get('input_token_count_approved')):
                raise AccessDenied('Exact one-shot provider profile required')
        if provider is not None and approval['request_key'].startswith('scheduled-source-model:'):
            from .source_model_scheduler import require_scheduled_provider
            require_scheduled_provider(conn,approval,provider,now=now)
        if request is not None and request!=context[2]:raise AccessDenied('Model request replay or mutation denied')
        return job,context

    def check(self,identifier,token,provider=None,request=None,attempt_id=None):
        with self.engine.begin() as conn:
            _serialize(conn);job,context=self._live(conn,identifier,token,provider,request)
            if attempt_id is not None:
                attempt=conn.execute(select(attempts).join(spending_reservations,
                    spending_reservations.c.id==attempts.c.reservation_id).where(attempts.c.id==attempt_id,
                    attempts.c.job_id==identifier,attempts.c.lease_token==token,
                    attempts.c.request_sha256==job['request_sha256'],spending_reservations.c.state=='started')).mappings().first()
                if not attempt:raise AccessDenied('Started source model funding reservation required')
            conn.execute(update(jobs).where(jobs.c.id==identifier,jobs.c.lease_token==token)
                .values(lease_until=min(context[-1]+60,job['expires_at'])))
            return context

    def reserve(self,identifier,token,provider,request):
        """Atomic unique transfer+shared budget reservation, before any possible send."""
        with self.engine.begin() as conn:
            _serialize(conn);job,context=self._live(conn,identifier,token,provider,request)
            approval=context[0];config=approval['configuration']
            if conn.execute(select(attempts.c.id).where(attempts.c.job_id==identifier)).first():
                raise AccessDenied('Source model transfer cannot replay')
            maximum=max(1,rated_cost(config,request.max_input_tokens,request.max_output_tokens))
            reservation=self.spending._reserve(conn,job['owner_id'],approval['budget_id'],
                request_key='retained-source-model:'+identifier+':'+request.request_sha256,
                request_sha256=request.request_sha256,maximum_microunits=maximum)
            attempt=dict(id=str(uuid.uuid4()),job_id=identifier,approval_id=approval['id'],reservation_id=reservation,
                request_sha256=request.request_sha256,lease_token=token,created_at=context[-1])
            conn.execute(insert(attempts).values(**attempt));audit(conn,job['owner_id'],'source_model_transfer_reserved',attempt['id'])
            return attempt

    def _network_phase(self,identifier,token,provider,request,attempt,phase):
        """Once-only COUNT then GENERATION; every send rechecks source authority."""
        if phase not in ('input_token_count','generation'):raise ValueError('Fixed source model network phase required')
        with self.engine.begin() as conn:
            _serialize(conn);job,context=self._live(conn,identifier,token,provider,request)
            current=conn.execute(select(attempts).where(attempts.c.id==attempt['id'],attempts.c.job_id==identifier,
                attempts.c.lease_token==token,attempts.c.request_sha256==request.request_sha256,
                attempts.c.reservation_id==attempt['reservation_id'])).mappings().first()
            held=conn.execute(select(spending_reservations).where(spending_reservations.c.id==attempt['reservation_id'],
                spending_reservations.c.budget_id==context[0]['budget_id'],spending_reservations.c.state=='started',
                spending_reservations.c.request_sha256==request.request_sha256)).mappings().first()
            if not held or not current:raise AccessDenied('Started shared source model funding required')
            counted=context[0]['configuration']['input_token_count_approved'];now=context[-1]
            if phase=='input_token_count':
                if not counted or any(current[key] is not None for key in ('network_started_at','count_started_at',
                        'input_tokens_counted','count_response_sha256','generation_started_at')):
                    raise AccessDenied('Source model counting cannot replay')
                values=dict(network_started_at=now,count_started_at=now)
            else:
                if current['generation_started_at'] is not None:raise AccessDenied('Source model generation cannot replay')
                if counted:
                    if (current['network_started_at'] is None or current['count_started_at']!=current['network_started_at']
                            or type(current['input_tokens_counted']) is not int or not 1<=current['input_tokens_counted']<=request.max_input_tokens
                            or type(current['count_response_sha256']) is not str or len(current['count_response_sha256'])!=64
                            or any(c not in '0123456789abcdef' for c in current['count_response_sha256'])):
                        raise AccessDenied('Approved bounded exact input count required before generation')
                    values=dict(generation_started_at=now)
                else:
                    if any(current[key] is not None for key in ('network_started_at','count_started_at','input_tokens_counted','count_response_sha256')):
                        raise AccessDenied('One-shot source model generation cannot replay')
                    values=dict(network_started_at=now,generation_started_at=now)
            conn.execute(update(attempts).where(attempts.c.id==current['id']).values(**values))

    def _start_network(self,identifier,token,provider,request,attempt):
        # Kept as the explicit one-request adapter boundary for existing callers.
        return self._network_phase(identifier,token,provider,request,attempt,'generation')

    def _record_input_count(self,attempt,request,tokens,response_sha256):
        """Known count metadata survives stop; it grants no subsequent send."""
        if (type(tokens) is not int or not 1<=tokens<=1000000 or type(response_sha256) is not str
                or len(response_sha256)!=64 or any(c not in '0123456789abcdef' for c in response_sha256)):
            raise ValueError('Bounded exact source model count receipt required')
        with self.engine.begin() as conn:
            _serialize(conn)
            current=conn.execute(select(attempts).where(attempts.c.id==attempt['id'],
                attempts.c.job_id==attempt['job_id'],attempts.c.lease_token==attempt['lease_token'],
                attempts.c.request_sha256==request.request_sha256,attempts.c.reservation_id==attempt['reservation_id'])).mappings().first()
            permission=conn.execute(select(approvals).where(approvals.c.id==attempt['approval_id'])).mappings().first()
            held=conn.execute(select(spending_reservations).where(spending_reservations.c.id==attempt['reservation_id'],
                spending_reservations.c.state=='started')).mappings().first()
            if (not current or not permission or not held or permission['configuration'].get('input_token_count_approved') is not True
                    or current['count_started_at'] is None or current['count_started_at']!=current['network_started_at']
                    or any(current[key] is not None for key in ('input_tokens_counted','count_response_sha256','generation_started_at'))):
                raise AccessDenied('Source model count receipt cannot replay or authorize generation')
            conn.execute(update(attempts).where(attempts.c.id==current['id']).values(
                input_tokens_counted=tokens,count_response_sha256=response_sha256))

    def _account_response(self,approval,attempt,request,response):
        """Known usage settles even after stop/expiry; this grants no publication."""
        try:
            if (not isinstance(response,ModelResponse) or (response.provider_id,response.model_id,response.request_sha256)!=
                    (approval['configuration']['provider'],approval['configuration']['model'],request.request_sha256)):
                raise ValueError('Provider identity cannot establish source model usage')
            reference='retained-source-model:'+hashlib.sha256(text(response.receipt_reference,2000).encode()).hexdigest()
            actual=rated_cost(approval['configuration'],response.input_tokens,response.output_tokens);amount(actual,zero=True)
        except (ValueError,TypeError,AttributeError):
            with self.engine.begin() as conn:
                _serialize(conn);conn.execute(update(approvals).where(approvals.c.id==approval['id']).values(active=False))
            raise ValueError('Provider identity or usage requires review') from None
        # Invalid/oversized advice does not erase known billable usage. Hash only
        # a bounded body; the trusted transport already caps response bytes.
        try:
            encoded=response.text.encode() if type(response.text) is str and len(response.text)<=request.max_output_bytes else None
        except UnicodeError:
            encoded=None
        response_hash=hashlib.sha256(encoded).hexdigest() if encoded is not None and len(encoded)<=request.max_output_bytes else None
        with self.engine.begin() as conn:
            _serialize(conn)
            started=conn.execute(select(attempts).where(attempts.c.id==attempt['id'],
                attempts.c.job_id==attempt['job_id'],attempts.c.approval_id==approval['id'],
                attempts.c.reservation_id==attempt['reservation_id'],attempts.c.request_sha256==request.request_sha256,
                attempts.c.generation_started_at.is_not(None))).mappings().first()
            if not started:raise AccessDenied('Durable source model generation phase required for usage')
            self.spending._settle(conn,approval['owner_id'],attempt['reservation_id'],
                actual_microunits=actual,receipt_reference=reference)
            identifier=str(uuid.uuid4())
            conn.execute(insert(receipts).values(id=identifier,attempt_id=attempt['id'],reservation_id=attempt['reservation_id'],
                approval_id=approval['id'],request_sha256=request.request_sha256,input_tokens=response.input_tokens,
                output_tokens=response.output_tokens,rated_microunits=actual,receipt_reference=reference,created_at=_now_ms(conn)//1000))
            conn.execute(update(attempts).where(attempts.c.id==attempt['id']).values(response_sha256=response_hash))
            if response.input_tokens>request.max_input_tokens or response.output_tokens>request.max_output_tokens:
                conn.execute(update(approvals).where(approvals.c.id==approval['id']).values(active=False))
            return identifier

    def _hold(self,identifier,token):
        with self.engine.begin() as conn:
            _serialize(conn)
            conn.execute(update(jobs).where(jobs.c.id==identifier,jobs.c.lease_token==token,
                jobs.c.state.in_(('running','committing'))).values(state='held_requires_review',lease_token=None,
                    lease_until=None,error_code='uncertain_or_invalid_model_attempt_no_replay'))

    def run_once(self,approval_id,provider,*,job_id=None,checkpoint=None):
        if checkpoint is not None and not callable(checkpoint):raise ValueError('Cooperative worker checkpoint required')
        def external():
            if checkpoint is not None:checkpoint()
        external();job=self.claim(approval_id,job_id=job_id)
        if job is None:return False
        identifier,token=job['id'],job['lease_token']
        try:
            external();context=self.check(identifier,token,provider);approval,source,request,evidence,binding,_=context
            attempt=self.reserve(identifier,token,provider,request)
            self.spending.begin_attempt(job['owner_id'],attempt['reservation_id'])
            def live():
                external();return self.check(identifier,token,provider,request,attempt['id'])
            def phase(name):
                external();return self._network_phase(identifier,token,provider,request,attempt,name)
            if approval['configuration']['input_token_count_approved']:
                response=provider.complete(request,checkpoint=live,before_network_attempt=phase,
                    record_input_count=lambda tokens,sha:self._record_input_count(attempt,request,tokens,sha))
            else:
                phase('generation');response=provider.complete(request,checkpoint=live)
            receipt_id=self._account_response(approval,attempt,request,response)
            if (response.input_tokens>request.max_input_tokens or response.output_tokens>request.max_output_tokens
                    or type(response.text) is not str or len(response.text)>request.max_output_bytes
                    or len(response.text.encode())>request.max_output_bytes):
                raise ValueError('Provider response exceeds approved source model bounds')
            advice=parse_advice(response.text,evidence)
            with self.engine.begin() as conn:
                external();_serialize(conn);current,live_context=self._live(conn,identifier,token,provider,request)
                payload=dict(version=VERSION,source_record_id=source['id'],snapshot_id=current['snapshot_id'],
                    observation_index=current['observation_index'],request_sha256=request.request_sha256,
                    binding_sha256=binding,receipt_id=receipt_id,
                    advice=advice,interpretation_status='unverified_model_hypothesis',
                    validation_performed=False,report_eligible=False,training_truth=False,
                    automatic_execution_authorized=False,cost_verification='usage_rated_estimate_not_invoice_reconciled')
                if conn.execute(update(attempts).where(attempts.c.id==attempt['id'],
                        attempts.c.job_id==identifier,attempts.c.lease_token==token,
                        attempts.c.approval_id==approval['id'],attempts.c.request_sha256==request.request_sha256,
                        attempts.c.reservation_id==attempt['reservation_id'],attempts.c.generation_started_at.is_not(None))
                        .values(advice_sha256=digest(advice))).rowcount!=1:
                    raise AccessDenied('Source model funded attempt commitment differs')
                conn.execute(update(jobs).where(jobs.c.id==identifier,jobs.c.lease_token==token).values(state='succeeded',
                    payload=payload,lease_token=None,lease_until=None,error_code=None))
                audit(conn,job['owner_id'],'source_model_advice_completed',identifier)
            return True
        except BaseException:
            self._hold(identifier,token);raise

    def revoke(self,approver_id,identifier):
        with self.engine.begin() as conn:
            _serialize(conn);self._account(conn,approver_id,('owner',))
            if conn.execute(update(approvals).where(approvals.c.id==identifier,approvals.c.approved_by==approver_id)
                    .values(active=False)).rowcount!=1:raise AccessDenied('Original source model approving owner required')

    def results(self,actor):
        if actor.get('role') not in ('owner','researcher'):return []
        from .source_model_advice import validated
        with self.engine.connect() as conn:
            return [checked['job'] for checked in validated(self,conn,actor)]
