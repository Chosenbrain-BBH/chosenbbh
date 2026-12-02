"""Durable, individually scoped HackerOne delivery; uncertain POSTs never replay.

Trusted owner operator interface, not a public submission endpoint. Approved
API/method permissions remain explicit operator assertions. Live delivery also
requires a current owned review of retained advertised program/scope inventory. Fixture
acknowledgements remain labelled controlled and never become live submissions.
"""
from datetime import datetime
from contextlib import nullcontext
import hashlib
import hmac
import secrets
import uuid
from sqlalchemy import select, update, insert, func
from .accounts import AccessDenied, audit
from .database import (users, records, system_controls, operation_controls,
    report_delivery_approvals as approvals, report_delivery_attempts as attempts,
    discovery_credential_owners as credential_owners, discovery_rate_limits as rates)
from .controlled_reporting import ControlledReporting
from .discovery_access import _digest, _key, _sha, _now_ms
from .hackerone_discovery import _handle
from .hackerone_transport import credential_metadata
from .hackerone_submission import CreateReportRequest
from .hackerone_submission_transport import HackerOneWriter
from .migrations import require_current
from .persistence import conflict_insert
from .report_document import display_text
from .report_delivery_scope import require_inventory

IMMUTABLE = ('id','owner_id','approved_by','report_id','revision','fingerprint',
    'platform_program_id','request_key','configuration','created_at','expires_at')
ACK_FIELDS = {'version','platform_report_id','state','created_at','platform_program_id',
    'program_handle','reporter_platform_id','reporter_username','request_sha256','response_sha256',
    'source_url','source_authenticity_verified','local_submission_persistence_confirmed',
    'financial_data','retrieved_at'}


def build_request(payload, metadata):
    """Factual narrative from the provenance-checked draft; no private draft banner."""
    text = display_text
    evidence = payload['supporting_evidence']
    lines = ['Technical observations',text(payload['technical_explanation']),
        '', 'Affected asset',text(payload['asset']), '', 'Root-cause limits',text(payload['root_cause']),
        '', 'Reproduction conditions',
        'Two separately controlled accounts; only the recorded approved GET URLs were tested.',
        'Controlled account references: '+', '.join(text(v) for v in evidence['controlled_accounts']),
        '', 'Verified reproduction steps']
    lines.extend(str(i)+'. '+text(step) for i,step in enumerate(payload['reproduction_steps'],1))
    lines.extend(['','Supporting evidence',text(evidence['outcome']),
        'Evidence SHA-256: '+text(payload['evidence_sha256'])])
    lines.extend(text(o['step'])+': HTTP '+str(o['status'])
        +'; expected synthetic marker observed: '+str(o['expected_marker_present']).lower()
        +'; response SHA-256: '+text(o['response_sha256']) for o in evidence['observations'])
    lines.extend(['','Recommended remediation',text(payload['remediation'])])
    impact='\n\n'.join(text(payload[k]) for k in (
        'demonstrated_impact','human_impact_assessment','impact_limitations'))
    return CreateReportRequest(team_handle=metadata['team_handle'],
        platform_program_id=metadata['platform_program_id'], title=text(payload['title']),
        vulnerability_information='\n'.join(lines), impact=impact,
        structured_scope_id=metadata['structured_scope_id'], weakness_id=metadata['weakness_id'],
        severity_rating='none' if payload['severity']=='informational' else payload['severity'])


class ReportDelivery:
    def __init__(self, engine):
        self.engine=engine
        self.reporting=ControlledReporting(engine)

    def _owner(self, conn, actor, *, lock=False):
        if actor.get('role')!='owner':raise AccessDenied('Owned report delivery requires an active owner')
        if lock:
            if conn.execute(update(system_controls).where(system_controls.c.id=='global',
                    system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount!=1:
                raise AccessDenied('Report delivery is stopped')
            if conn.execute(update(operation_controls).where(operation_controls.c.owner_id==actor['id'],
                    operation_controls.c.paused.is_(False)).values(paused=False)).rowcount!=1:
                raise AccessDenied('Report delivery is paused')
            active=conn.execute(update(users).where(users.c.id==actor['id'],users.c.active.is_(True),
                users.c.role=='owner').values(active=True)).rowcount==1
        else:
            active=conn.execute(select(users.c.id).where(users.c.id==actor['id'],
                users.c.active.is_(True),users.c.role=='owner')).first()
        if not active:raise AccessDenied('Owned report delivery requires an active owner')

    def _draft(self, conn, actor, report_id):
        found=conn.execute(update(records).where(records.c.id==report_id,
            records.c.owner_id==actor['id'],records.c.kind=='report').values(kind='report')).rowcount
        if found!=1:raise AccessDenied('Owned reviewed report required')
        result=self.reporting._project(actor,report_id,revision=None,
            render=lambda payload,**context:(payload,context),_connection=conn)
        payload,context=result
        if not context['evidence_current'] or context['revision']!=context['latest_revision']:
            raise AccessDenied('Current reviewed evidence required for delivery')
        return payload,context

    def _integrity(self, row):
        if _digest({k:row[k] for k in IMMUTABLE})!=row['binding_sha256']:
            raise AccessDenied('Report delivery approval commitment differs')
        return row

    def approve(self, actor, report_id, *, team_handle, platform_program_id,
            structured_scope_id, weakness_id, scope_asset, expected_reporter,
            credential_sha256, credential_identifier_sha256, policy_reference,
            program_api_submission_permitted, expires_at, request_key, daily_submission_limit=3,
            _connection=None):
        require_current(self.engine);_key(request_key);_handle(expected_reporter)
        _sha(credential_sha256);_sha(credential_identifier_sha256)
        if (program_api_submission_permitted is not True
                or credential_identifier_sha256!=hashlib.sha256(expected_reporter.encode('ascii')).hexdigest()
                or type(daily_submission_limit) is not int or not 1<=daily_submission_limit<=10
                or not isinstance(expires_at,datetime) or expires_at.tzinfo is None
                or expires_at.utcoffset() is None):
            raise ValueError('Explicit API permission, owner credential, quota and aware expiry required')
        with (self.engine.begin() if _connection is None else nullcontext(_connection)) as conn:
            self._owner(conn,actor,lock=True)
            payload,context=self._draft(conn,actor,report_id)
            if scope_asset!=payload['asset'] or policy_reference!=payload['program_details']['policy_reference']:
                raise ValueError('Exact reviewed asset and research policy binding required')
            meta={'team_handle':team_handle,'platform_program_id':platform_program_id,
                'structured_scope_id':structured_scope_id,'weakness_id':weakness_id,
                'credential_identifier_sha256':credential_identifier_sha256}
            inventory_binding = None if getattr(self.engine,'_chosenbbh_isolated_fixture',False) else require_inventory(conn,self.engine,actor,payload,meta)
            request=build_request(payload,meta);now=_now_ms(conn)//1000;expiry=int(expires_at.timestamp())
            if not now<expiry<=now+86400:raise ValueError('Delivery grant must expire within one day')
            configuration=dict(meta,scope_asset=scope_asset,expected_reporter=expected_reporter,
                credential_sha256=credential_sha256,credential_identifier_sha256=credential_identifier_sha256,
                policy_reference=policy_reference,program_api_submission_permitted=True,
                request_sha256=request.sha256,draft_payload_sha256=context['payload_sha256'],
                daily_submission_limit=daily_submission_limit,inventory_binding=inventory_binding,
                mode='controlled' if getattr(self.engine,'_chosenbbh_isolated_fixture',False) else 'hackerone')
            prior=conn.execute(select(approvals).where(approvals.c.owner_id==actor['id'],
                approvals.c.request_key==request_key)).mappings().first()
            if prior:
                self._integrity(prior)
                if (prior['configuration']!=configuration or prior['expires_at']!=expiry
                        or prior['report_id']!=report_id or not prior['active']):
                    raise AccessDenied('Approval replay cannot alter or renew delivery permission')
                return prior['id']
            if conn.execute(select(approvals.c.id).where(approvals.c.owner_id==actor['id'],
                    approvals.c.platform_program_id==platform_program_id,
                    approvals.c.fingerprint==payload['fingerprint'])).first():
                raise AccessDenied('Finding already has a delivery grant; review instead of duplicating')
            conn.execute(conflict_insert(conn,credential_owners).values(
                identifier_sha256=credential_identifier_sha256,owner_id=actor['id'],created_at=now)
                .on_conflict_do_nothing(index_elements=[credential_owners.c.identifier_sha256]))
            if conn.execute(select(credential_owners.c.owner_id).where(
                    credential_owners.c.identifier_sha256==credential_identifier_sha256)).scalar_one()!=actor['id']:
                raise AccessDenied('Credential belongs to another tenant')
            row=dict(id=str(uuid.uuid4()),owner_id=actor['id'],approved_by=actor['id'],report_id=report_id,
                revision=context['revision'],fingerprint=payload['fingerprint'],platform_program_id=platform_program_id,
                request_key=request_key,configuration=configuration,created_at=now,expires_at=expiry)
            conn.execute(insert(approvals).values(**row,active=True,binding_sha256=_digest(row)))
            audit(conn,actor['id'],'report_delivery_approved',row['id'])
            return row['id']

    def _allowed(self, conn, actor, approval_id):
        self._owner(conn,actor,lock=True)
        row=conn.execute(select(approvals).where(approvals.c.id==approval_id,
            approvals.c.owner_id==actor['id']).with_for_update()).mappings().first()
        if not row:raise AccessDenied('Owned report delivery approval unavailable')
        self._integrity(row)
        if not row['active'] or row['expires_at']<=_now_ms(conn)//1000:
            raise AccessDenied('Report delivery permission expired or revoked')
        payload,context=self._draft(conn,actor,row['report_id'])
        cfg=row['configuration']
        expected_mode='controlled' if getattr(self.engine,'_chosenbbh_isolated_fixture',False) else 'hackerone'
        if cfg['mode']!=expected_mode:
            raise AccessDenied('Delivery mode differs from this runtime')
        if expected_mode=='hackerone' and cfg.get('inventory_binding')!=require_inventory(conn,self.engine,actor,payload,cfg):
            raise AccessDenied('Delivery scope changed after approval')
        request=build_request(payload,row['configuration'])
        if (context['revision']!=row['revision'] or context['payload_sha256']!=row['configuration']['draft_payload_sha256']
                or request.sha256!=row['configuration']['request_sha256']):
            raise AccessDenied('Report changed after delivery approval')
        return row,request

    def _claim(self, actor, approval_id):
        require_current(self.engine)
        token=secrets.token_urlsafe(32)
        with self.engine.begin() as conn:
            row,request=self._allowed(conn,actor,approval_id)
            if conn.execute(select(attempts.c.id).where(attempts.c.approval_id==approval_id)).first():
                raise AccessDenied('Delivery attempt exists; never repeat an uncertain POST')
            now=_now_ms(conn)//1000
            task=dict(id=str(uuid.uuid4()),approval_id=approval_id,owner_id=actor['id'],
                request_sha256=request.sha256,token_digest=hashlib.sha256(token.encode('ascii')).hexdigest(),
                state='reserved',created_at=now,lease_until=min(row['expires_at'],now+60))
            conn.execute(insert(attempts).values(**task));audit(conn,actor['id'],'report_delivery_claimed',task['id'])
        return task,token,row,request

    def _lease(self, conn, actor, approval_id, task_id, token):
        grant,request=self._allowed(conn,actor,approval_id)
        task=conn.execute(select(attempts).where(attempts.c.id==task_id,
            attempts.c.approval_id==approval_id,attempts.c.owner_id==actor['id']).with_for_update()).mappings().first()
        if (not task or task['state']!='reserved' or task['lease_until']<=_now_ms(conn)//1000
                or task['request_sha256']!=request.sha256
                or not hmac.compare_digest(task['token_digest'],hashlib.sha256(token.encode('ascii')).hexdigest())):
            raise AccessDenied('Delivery lease unavailable')
        return grant,request,task

    def deliver(self, actor, approval_id, credential_path):
        task,token,grant,request=self._claim(actor,approval_id)
        def check():
            with self.engine.begin() as conn:self._lease(conn,actor,approval_id,task['id'],token)
        def reserve(current):
            import time
            while True:
                with self.engine.begin() as conn:
                    row,approved,attempt=self._lease(conn,actor,approval_id,task['id'],token)
                    if current.sha256!=approved.sha256 or attempt['network_reserved_at_ms'] is not None:
                        raise AccessDenied('Delivery request is changed or already reserved')
                    now=_now_ms(conn);day=now//86400000*86400000
                    used=conn.execute(select(func.count()).select_from(attempts).where(
                        attempts.c.owner_id==actor['id'],attempts.c.network_reserved_at_ms>=day,
                        attempts.c.network_reserved_at_ms<day+86400000)).scalar_one()
                    if used>=row['configuration']['daily_submission_limit']:
                        raise AccessDenied('Daily submission quota exhausted')
                    conn.execute(conflict_insert(conn,rates).values(platform='hackerone',next_request_at_ms=0)
                        .on_conflict_do_nothing(index_elements=[rates.c.platform]))
                    # _lease locks the owner row, serializing this owner's daily
                    # count. The conditional rate update atomically arbitrates
                    # the platform-wide slot across all owners and workers.
                    rate_slot=conn.execute(update(rates).where(
                        rates.c.platform=='hackerone',
                        rates.c.next_request_at_ms<=now).values(
                        next_request_at_ms=now+1250)).rowcount
                    if rate_slot==1:
                        reserved=conn.execute(update(attempts).where(
                            attempts.c.id==task['id'],
                            attempts.c.network_reserved_at_ms.is_(None)).values(
                            network_reserved_at_ms=now)).rowcount
                        if reserved!=1:
                            raise AccessDenied('Delivery network reservation unavailable')
                        audit(conn,actor['id'],'report_delivery_network_reserved',task['id']);return
                check();time.sleep(.05)
        try:
            metadata=credential_metadata(credential_path)
            if any(metadata[k]!=grant['configuration'][k] for k in metadata):
                raise AccessDenied('Delivery credential differs from its approval')
            writer=HackerOneWriter(credential_path=credential_path,credential_sha256=metadata['credential_sha256'],
                expected_reporter=grant['configuration']['expected_reporter'],checkpoint=check,before_request=reserve)
            ack=writer.post(request)
            with self.engine.begin() as conn:
                row,approved,attempt=self._lease(conn,actor,approval_id,task['id'],token)
                if (set(ack)!=ACK_FIELDS or ack['source_authenticity_verified'] is not True
                        or ack['request_sha256']!=approved.sha256 or ack['financial_data'] is not None
                        or ack['local_submission_persistence_confirmed'] is not False
                        or attempt['network_reserved_at_ms'] is None):
                    raise AccessDenied('Validated delivery acknowledgement unavailable')
                conn.execute(update(attempts).where(attempts.c.id==task['id']).values(state='acknowledged',
                    finished_at=_now_ms(conn)//1000,acknowledgement=ack,acknowledgement_sha256=_digest(ack)))
                audit(conn,actor['id'],'report_delivery_acknowledged',task['id'])
            return self.history(actor,approval_id=approval_id)[0]
        except Exception:
            with self.engine.begin() as conn:
                current=conn.execute(select(attempts).where(attempts.c.id==task['id']).with_for_update()).mappings().first()
                if current and current['state']=='reserved' and hmac.compare_digest(current['token_digest'],task['token_digest']):
                    conn.execute(update(attempts).where(attempts.c.id==task['id']).values(
                        state='uncertain' if current['network_reserved_at_ms'] is not None else 'blocked_before_network',
                        finished_at=_now_ms(conn)//1000))
                    audit(conn,actor['id'],'report_delivery_requires_review',task['id'])
            raise

    def history(self, actor, *, approval_id=None, _connection=None):
        with (self.engine.connect() if _connection is None else nullcontext(_connection)) as conn:
            self._owner(conn,actor)
            query=select(attempts,approvals.c.report_id,approvals.c.configuration).join(
                approvals,approvals.c.id==attempts.c.approval_id).where(attempts.c.owner_id==actor['id'])
            if approval_id is not None:query=query.where(attempts.c.approval_id==approval_id)
            rows=conn.execute(query.order_by(attempts.c.created_at,attempts.c.id).limit(100)).mappings().all()
            result=[]
            for row in rows:
                grant=conn.execute(select(approvals).where(approvals.c.id==row['approval_id'],
                    approvals.c.owner_id==actor['id'])).mappings().first()
                if not grant:raise AccessDenied('Owned delivery lineage unavailable')
                self._integrity(grant)
                ack=row['acknowledgement']
                if row['state']!='acknowledged' and (ack is not None
                        or row['acknowledgement_sha256'] is not None):
                    raise AccessDenied('Stored acknowledgement contradicts delivery state')
                if row['state']=='acknowledged' and (not isinstance(ack,dict) or set(ack)!=ACK_FIELDS
                        or row['request_sha256']!=grant['configuration']['request_sha256']
                        or _digest(ack)!=row['acknowledgement_sha256']
                        or ack['request_sha256']!=grant['configuration']['request_sha256']
                        or ack['source_authenticity_verified'] is not True or ack['financial_data'] is not None):
                    raise AccessDenied('Stored acknowledgement commitment differs')
                result.append({'id':row['id'],'approval_id':row['approval_id'],'report_id':row['report_id'],
                    'state':row['state'],'mode':row['configuration']['mode'],
                    'platform_report_id':ack['platform_report_id'] if ack else None,
                    'platform_acknowledgement_verified':row['state']=='acknowledged' and row['configuration']['mode']=='hackerone',
                    'controlled_acknowledgement':row['state']=='acknowledged' and row['configuration']['mode']=='controlled',
                    'platform_state_at_acknowledgement':ack['state'] if ack else None,
                    'acknowledged_at':row['finished_at'] if ack else None,
                    'training_truth':False,'financial_data':None})
            return result

    def status(self, actor, attempt_id):
        """Join a persisted acknowledgement to current authorized GET receipts.

        No network or implicit read grant. A POST acknowledgement is not the
        latest triage state, an accepted finding, a bounty or a bank receipt.
        """
        from .platform_reports import PlatformReports
        from .database import discovery_approvals
        require_current(self.engine)
        with self.engine.connect() as conn:
            self._owner(conn,actor)
            task=conn.execute(select(attempts).where(attempts.c.id==attempt_id,
                attempts.c.owner_id==actor['id'])).mappings().first()
            if not task:raise AccessDenied('Owned delivery attempt unavailable')
            grant=conn.execute(select(approvals).where(approvals.c.id==task['approval_id'],
                approvals.c.owner_id==actor['id'])).mappings().one()
            self._integrity(grant)
            base=self.history(actor,approval_id=grant['id'],_connection=conn)[0]
            if base['state']!=task['state']:
                return dict(base,current_platform_state=None,status_sync='refresh_required',status_binding_verified=False,
                    status_source_request_id=None,status_recorded_at=None,status_expires_at=None)
            result=dict(base,current_platform_state=None,status_source_request_id=None,
                status_recorded_at=None,status_expires_at=None,status_binding_verified=False,
                status_sync='awaiting_acknowledgement' if task['state']!='acknowledged' else 'not_observed')
            if task['state']!='acknowledged':return result
            ack=task['acknowledgement'];cfg=grant['configuration']
            candidates=PlatformReports(self.engine)._history(conn,actor,101,report_id=ack['platform_report_id'])
            if not candidates:return result
            # Never fall back to an older matching observation if the newest
            # receipt reports a conflicting identity/program. Preserve the hold.
            latest=candidates[0];payload=latest['payload'];report=payload['report']
            tied=[row for row in candidates[:100] if row['recorded_at']==latest['recorded_at']]
            if len(candidates)>100 and candidates[100]['recorded_at']==latest['recorded_at']:
                result['status_sync']='conflicting_latest_observations';return result
            configs={row['id']:row['configuration'] for row in conn.execute(select(
                discovery_approvals.c.id,discovery_approvals.c.configuration).where(
                discovery_approvals.c.id.in_({row['approval_id'] for row in tied}),
                discovery_approvals.c.owner_id==actor['id'])).mappings()}
            def observation_identity(row):
                value=row['payload'];configuration=configs[row['approval_id']]
                return (value['report'],value['reporter_identifier_sha256'],
                    value['source_authenticity_verified'],value['reporter_matches_reviewed_account'],
                    configuration['credential_identifier_sha256'],configuration['account_reference'])
            if any(observation_identity(row)!=observation_identity(latest) for row in tied[1:]):
                result['status_sync']='conflicting_latest_observations';return result
            read=configs[latest['approval_id']]
            if (report['platform_id']!=ack['platform_report_id']
                    or report['program_platform_id']!=ack['platform_program_id']
                    or report['program_handle']!=ack['program_handle']
                    or payload['reporter_identifier_sha256']!=hashlib.sha256(ack['reporter_platform_id'].encode('ascii')).hexdigest()
                    or read['credential_identifier_sha256']!=cfg['credential_identifier_sha256']
                    or read['account_reference']!=cfg['expected_reporter'].lower()
                    or payload['source_authenticity_verified'] is not True
                    or payload['reporter_matches_reviewed_account'] is not True):
                result['status_sync']='identity_review_required';return result
            result.update(current_platform_state=report['state'],status_source_request_id=latest['request_id'],
                status_recorded_at=latest['recorded_at'],status_expires_at=latest['expires_at'],
                status_binding_verified=True,status_sync='controlled_observation' if cfg['mode']=='controlled' else 'current_observation')
            return result

    def revoke(self, actor, approval_id):
        with self.engine.begin() as conn:
            self._owner(conn,actor)
            changed=conn.execute(update(approvals).where(approvals.c.id==approval_id,
                approvals.c.owner_id==actor['id'],approvals.c.active.is_(True)).values(active=False)).rowcount
            if changed:audit(conn,actor['id'],'report_delivery_revoked',approval_id)

    def reconcile(self, *, owner_ids=None):
        """Expired process leases become review items, never queued POSTs."""
        require_current(self.engine)
        if owner_ids is not None:
            if (type(owner_ids) not in (list,tuple) or len(owner_ids)>16
                    or any(type(value) is not str or str(uuid.UUID(value))!=value for value in owner_ids)):
                raise ValueError('Bounded canonical owner selection required')
        with self.engine.begin() as conn:
            now=_now_ms(conn)//1000
            query=select(attempts.c.id,attempts.c.owner_id).where(
                attempts.c.state=='reserved',attempts.c.lease_until<=now)
            if owner_ids is not None:query=query.where(attempts.c.owner_id.in_(owner_ids))
            rows=conn.execute(query.with_for_update()).all()
            for identifier,owner in rows:
                conn.execute(update(attempts).where(attempts.c.id==identifier).values(state='uncertain',finished_at=now))
                audit(conn,owner,'report_delivery_interrupted_requires_review',identifier)
            return len(rows)


def hold_after_restore(conn):
    conn.execute(update(approvals).values(active=False))
    conn.execute(update(attempts).where(attempts.c.state=='reserved').values(state='uncertain'))
