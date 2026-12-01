"""Private human draft/platform correspondence, never submission confirmation.

Immutable revision/receipt commitments and separately reviewed retention bind the
assessment. Current source states may refresh under that same read approval;
wire-copy expiry does not force a daily reassociation. No network is performed.
"""
import hashlib
import json
import uuid
from sqlalchemy import select, update, insert, delete, or_
from .accounts import AccessDenied, audit
from .database import (users, records, report_revisions, report_identities, finding_reviews,
    platform_report_links as links, platform_report_link_heads as heads,
    platform_report_observations as observations, discovery_approvals as approvals,
    discovery_requests as receipts, discovery_runs as runs, system_controls, operation_controls)
from .discovery_access import _digest, _key, _now_ms, _binding, _configuration, _request, REPORT_PROFILE
from .hackerone_reports import ReportRequest
from .migrations import require_current
from .platform_reports import PlatformReports

VERSION = 'reviewed-platform-report-link-v1'
STATES = {'reviewed', 'superseded', 'revoked', 'held_after_restore', 'expired'}
IMMUTABLE = ('id', 'owner_id', 'draft_report_id', 'draft_revision', 'draft_payload_sha256',
    'observation_request_id', 'source_payload_sha256', 'source_approval_id', 'approval_binding_sha256',
    'platform', 'platform_report_id', 'platform_program_id', 'request_key', 'input_sha256',
    'payload_sha256', 'created_at', 'expires_at')


def _reference(value):
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise ValueError('Canonical report/observation reference required') from None
    return value


def _revision_sha(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def _integrity(row):
    if (row['state'] not in STATES or row['platform'] != 'hackerone'
            or _digest({key:row[key] for key in IMMUTABLE}) != row['binding_sha256']
            or (row['redacted_at'] is None and _digest(row['payload']) != row['payload_sha256'])
            or (row['redacted_at'] is not None and row['payload'] != {})):
        raise AccessDenied('Report association commitment differs')
    return dict(row)


class ReportLinks:
    def __init__(self, engine):
        self.engine = engine
        self.reports = PlatformReports(engine)

    def _actor(self, conn, actor, *, lock=False):
        if lock:
            # Metadata reviews/corrections remain usable during pause/stop.
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            conn.execute(update(operation_controls).where(operation_controls.c.owner_id == actor['id'])
                .values(paused=operation_controls.c.paused))
            conn.execute(update(users).where(users.c.id == actor['id']).values(active=users.c.active))
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'], users.c.active.is_(True),
                users.c.role == actor['role'], users.c.role.in_(['owner','researcher']))).first():
            raise AccessDenied('Owned report associations unavailable')

    def _draft(self, conn, actor, report_id, revision, *, current=False, lock=False):
        if lock:
            conn.execute(update(records).where(records.c.id == report_id, records.c.owner_id == actor['id'])
                .values(kind=records.c.kind))
        report = conn.execute(select(records).where(records.c.id == report_id,
            records.c.owner_id == actor['id'], records.c.kind == 'report')).mappings().first()
        saved = conn.execute(select(report_revisions).where(report_revisions.c.report_id == report_id,
            report_revisions.c.revision == revision)).mappings().first()
        if not report or not saved or saved['author_id'] != actor['id'] or saved['review_id'] is None:
            raise AccessDenied('Owned reviewed draft revision unavailable')
        payload = saved['payload']
        if not isinstance(payload, dict):
            raise AccessDenied('Reviewed draft provenance differs')
        identity = conn.execute(select(report_identities).where(report_identities.c.record_id == report_id)).mappings().first()
        review = conn.execute(select(finding_reviews).where(finding_reviews.c.id == saved['review_id'],
            finding_reviews.c.author_id == actor['id'])).mappings().first()
        finding = conn.execute(select(records).where(records.c.id == payload.get('finding_id'),
            records.c.owner_id == actor['id'], records.c.kind == 'finding',
            records.c.program_id == report['program_id'])).mappings().first()
        if (not identity or not review or not isinstance(review['payload'], dict) or not finding
                or _revision_sha(payload) != saved['payload_sha256']
                or payload.get('fingerprint') != identity['fingerprint']
                or payload.get('program_id') != report['program_id']
                or payload.get('review_id') != review['id'] or payload.get('finding_id') != review['finding_id']
                or payload.get('evidence_reference') != review['observation_id']
                or payload.get('evidence_sha256') != review['payload'].get('evidence_sha256')
                or review['payload'].get('decision') != 'report_context_approved'
                or payload.get('submission_status') != 'draft'):
            raise AccessDenied('Reviewed draft provenance differs')
        if current:
            newest = conn.execute(select(report_revisions.c.revision).where(report_revisions.c.report_id == report_id)
                .order_by(report_revisions.c.revision.desc()).limit(1)).scalar_one()
            if newest != revision or report['payload'] != payload:
                raise ValueError('Review must select the current immutable draft revision')
        return dict(saved)

    def _source(self, conn, actor, row, *, lock=False):
        approval = conn.execute(select(approvals).where(approvals.c.id == row['source_approval_id'],
            approvals.c.owner_id == actor['id'])).mappings().first()
        if not approval:
            raise AccessDenied('Owned association source unavailable')
        if lock:
            conn.execute(update(users).where(users.c.id == approval['approved_by']).values(active=users.c.active))
            conn.execute(update(approvals).where(approvals.c.id == approval['id']).values(active=approvals.c.active))
            approval = conn.execute(select(approvals).where(approvals.c.id == approval['id'])).mappings().one()
        source = conn.execute(select(observations, receipts.c.request, receipts.c.request_sha256,
            receipts.c.response_sha256, receipts.c.owner_id.label('_receipt_owner'),
            receipts.c.state.label('_receipt_state'), runs.c.owner_id.label('_run_owner'),
            runs.c.state.label('_run_state'), runs.c.approval_id.label('_run_approval'))
            .join(receipts, receipts.c.id == observations.c.request_id).join(runs, runs.c.id == receipts.c.run_id)
            .where(observations.c.request_id == row['observation_request_id'],
                observations.c.owner_id == actor['id'])).mappings().first()
        try:
            _configuration(approval['configuration'])
            request = ReportRequest(row['platform_report_id'])
            if (not source or approval['configuration']['profile'] != REPORT_PROFILE
                    or request.report_id not in approval['configuration']['report_ids']
                    or _binding(actor['id'], approval['approved_by'], approval['configuration'], approval['expires_at'])
                        != approval['binding_sha256'] or approval['binding_sha256'] != row['approval_binding_sha256']
                    or source['approval_id'] != approval['id'] or source['_run_approval'] != approval['id']
                    or source['_receipt_owner'] != actor['id'] or source['_run_owner'] != actor['id']
                    or source['_receipt_state'] != 'received' or source['_run_state'] != 'completed'
                    or source['payload_sha256'] != row['source_payload_sha256']
                    or source['request'] != _request(request) or source['request_sha256'] != _digest(_request(request))):
                raise ValueError()
            if source['redacted_at'] is None:
                if (_digest(source['payload']) != source['payload_sha256']
                        or source['payload']['response_sha256'] != source['response_sha256']
                        or source['payload']['report']['program_platform_id'] != row['platform_program_id']):
                    raise ValueError()
            elif source['payload'] != {}:
                raise ValueError()
        except (ValueError, TypeError, KeyError):
            raise AccessDenied('Association source provenance differs') from None
        approver = conn.execute(select(users.c.id).where(users.c.id == approval['approved_by'],
            users.c.active.is_(True), users.c.role == 'owner')).first()
        return dict(approval), bool(approver and approval['active'] and approval['expires_at'] > _now_ms(conn)//1000)

    def _view(self, conn, actor, row):
        row = _integrity(row)
        draft = self._draft(conn, actor, row['draft_report_id'], row['draft_revision'])
        if draft['payload_sha256'] != row['draft_payload_sha256']:
            raise AccessDenied('Associated revision commitment differs')
        approval, source_allowed = self._source(conn, actor, row)
        now = _now_ms(conn)//1000
        head = conn.execute(select(heads).where(heads.c.link_id == row['id'])).mappings().first()
        if head and any(head[key] != row[key] for key in ('owner_id','platform','platform_report_id','draft_report_id')):
            raise AccessDenied('Association pointer differs')
        assessment_available = bool(row['redacted_at'] is None and row['expires_at'] > now and source_allowed)
        current = bool(assessment_available and row['state'] == 'reviewed' and head)
        retained = self.reports._history(conn, actor, 21, approval_id=approval['id'],
            report_id=row['platform_report_id']) if current else []
        tied_history_truncated = bool(len(retained) > 20 and retained[-1]['recorded_at'] == retained[0]['recorded_at'])
        program_matches = bool(not tied_history_truncated and (not retained or all(
            item['payload']['report']['program_platform_id'] == row['platform_program_id']
            for item in retained if item['recorded_at'] == retained[0]['recorded_at'])))
        history = [item for item in retained[:20] if item['payload']['report']['program_platform_id'] == row['platform_program_id']] if program_matches else []
        newest = conn.execute(select(report_revisions.c.revision).where(report_revisions.c.report_id == row['draft_report_id'])
            .order_by(report_revisions.c.revision.desc()).limit(1)).scalar_one()
        return dict(row, payload=row['payload'] if assessment_available else {},
            current_link_reference=row['id'] if head else None,
            association_current=current and program_matches, correspondence_source='human_review',
            correspondence_independently_verified=False, source_history_available=bool(history),
            source_program_matches=program_matches if retained else None,
            observations=history, observation_limit=20, history_truncated=len(retained)>20,
            draft_revision_current=newest == row['draft_revision'], submission_confirmed=False,
            training_truth=False, financial_data=None)

    def review(self, actor, report_id, *, draft_revision, observation_request_id, rationale,
               correspondence_reviewed, retention_seconds, audit_metadata_retention_approved,
               request_key, expected_current_link=None):
        require_current(self.engine)
        _reference(report_id); _reference(observation_request_id); _key(request_key)
        if expected_current_link is not None:
            _reference(expected_current_link)
        if (type(draft_revision) is not int or draft_revision < 1
                or type(retention_seconds) is not int or not 3600 <= retention_seconds <= 30*86400
                or correspondence_reviewed is not True or audit_metadata_retention_approved is not True
                or not isinstance(rationale,str) or not 1 <= len(rationale.strip()) <= 2000 or '\x00' in rationale):
            raise ValueError('Complete bounded correspondence and retention review required')
        inputs = {'version':VERSION, 'draft_report_id':report_id, 'draft_revision':draft_revision,
            'observation_request_id':observation_request_id, 'rationale':rationale.strip(),
            'correspondence_reviewed':True, 'retention_seconds':retention_seconds,
            'audit_metadata_retention_approved':True, 'expected_current_link':expected_current_link}
        with self.engine.begin() as conn:
            self._actor(conn, actor, lock=True)
            prior = conn.execute(select(links).where(links.c.owner_id == actor['id'], links.c.request_key == request_key)).mappings().first()
            if prior:
                _integrity(prior)
                if prior['input_sha256'] != _digest(inputs):
                    raise ValueError('Association replay cannot change reviewed content')
                return self._view(conn, actor, prior)  # Never reactivates a historical head.
            draft = self._draft(conn, actor, report_id, draft_revision, current=True, lock=True)
            selected = self.reports._history(conn, actor, 1, request_id=observation_request_id)
            if not selected:
                raise AccessDenied('Retained owned report observation required')
            selected = selected[0]
            source = selected['payload']['report']
            identifier, now = str(uuid.uuid4()), _now_ms(conn)//1000
            row = {'id':identifier, 'owner_id':actor['id'], 'draft_report_id':report_id,
                'draft_revision':draft_revision, 'draft_payload_sha256':draft['payload_sha256'],
                'observation_request_id':observation_request_id, 'source_payload_sha256':selected['payload_sha256'],
                'source_approval_id':selected['approval_id'], 'platform':'hackerone',
                'platform_report_id':source['platform_id'], 'platform_program_id':source['program_platform_id']}
            # Take account/approval locks before publishing new correspondence.
            approval = conn.execute(select(approvals).where(approvals.c.id == selected['approval_id'])).mappings().one()
            row['approval_binding_sha256'] = approval['binding_sha256']
            approval, allowed = self._source(conn, actor, row, lock=True)
            # Re-read copy eligibility after serialization, not just the earlier snapshot.
            if not allowed or not self.reports._history(conn, actor, 1, request_id=observation_request_id):
                raise AccessDenied('Report read consent changed before association review')
            latest = self.reports._history(conn, actor, 200, approval_id=approval['id'], report_id=source['platform_id'])
            if (not latest or (len(latest) == 200 and latest[-1]['recorded_at'] == latest[0]['recorded_at'])
                    or any(item['payload']['report']['program_platform_id'] != source['program_platform_id']
                    for item in latest if item['recorded_at'] == latest[0]['recorded_at'])):
                raise AccessDenied('Current report program identity requires a fresh review')
            existing = conn.execute(select(heads).where(heads.c.owner_id == actor['id'], heads.c.platform == 'hackerone',
                or_(heads.c.platform_report_id == source['platform_id'], heads.c.draft_report_id == report_id))).mappings().all()
            if existing:
                if (len(existing) != 1 or existing[0]['draft_report_id'] != report_id
                        or existing[0]['platform_report_id'] != source['platform_id']):
                    raise ValueError('Revoke the conflicting association before reviewing a different report/draft')
                if expected_current_link != existing[0]['link_id']:
                    raise ValueError('Association changed; review its current reference')
                conn.execute(update(links).where(links.c.id == existing[0]['link_id']).values(state='superseded'))
                conn.execute(delete(heads).where(heads.c.link_id == existing[0]['link_id']))
            elif expected_current_link is not None:
                raise ValueError('Expected association is no longer current')
            row.update(request_key=request_key, input_sha256=_digest(inputs), created_at=now,
                expires_at=min(now+retention_seconds,approval['expires_at']), payload=inputs,
                payload_sha256=_digest(inputs), state='reviewed', redacted_at=None)
            row['binding_sha256'] = _digest({key:row[key] for key in IMMUTABLE})
            conn.execute(insert(links).values(**row))
            conn.execute(insert(heads).values(owner_id=actor['id'],platform='hackerone',
                platform_report_id=source['platform_id'],draft_report_id=report_id,link_id=identifier))
            audit(conn, actor['id'], 'platform_report_correspondence_reviewed', identifier)
            return self._view(conn, actor, row)

    def history(self, actor, report_id, limit=50):
        require_current(self.engine); _reference(report_id)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded association history required')
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            if not conn.execute(select(records.c.id).where(records.c.id == report_id,
                    records.c.owner_id == actor['id'],records.c.kind == 'report')).first():
                raise AccessDenied('Owned draft associations unavailable')
            rows = conn.execute(select(links).outerjoin(heads,heads.c.link_id == links.c.id)
                .where(links.c.owner_id == actor['id'],links.c.draft_report_id == report_id)
                .order_by(heads.c.link_id.is_not(None).desc(),links.c.created_at.desc(),links.c.id)
                .limit(limit)).mappings().all()
            return [self._view(conn,actor,row) for row in rows]

    def program_feedback(self, actor, program_id, limit=20):
        """Current retained source observations, never accepted-report truth."""
        require_current(self.engine)
        if (type(program_id) is not str or not 1 <= len(program_id) <= 200
                or type(limit) is not int or not 1 <= limit <= 50):
            raise ValueError('Bounded program feedback required')
        from .hackerone_reports import STATES as REPORT_STATES
        counts={state:0 for state in sorted(REPORT_STATES)};sources=[];excluded=0
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            observed_at=_now_ms(conn)//1000
            selected=conn.execute(select(links).join(heads,heads.c.link_id==links.c.id)
                .join(records,records.c.id==links.c.draft_report_id).where(
                    links.c.owner_id==actor['id'],heads.c.owner_id==actor['id'],
                    records.c.owner_id==actor['id'],records.c.kind=='report',
                    records.c.program_id==program_id)
                .order_by(links.c.created_at.desc(),links.c.id).limit(limit+1)).mappings().all()
            truncated=len(selected)>limit
            for row in selected[:limit]:
                try:
                    view=self._view(conn,actor,row)
                    observations=view['observations']
                    if (not view['association_current'] or not view['draft_revision_current']
                            or not observations):
                        raise AccessDenied('Current bounded feedback unavailable')
                    newest=observations[0]
                    states={item['payload']['report']['state'] for item in observations
                        if item['recorded_at']==newest['recorded_at']}
                    if len(states)!=1 or not states.issubset(REPORT_STATES):
                        raise AccessDenied('Ambiguous latest platform state')
                    state=next(iter(states));counts[state]+=1
                    sources.append({'association_id':row['id'],'draft_report_id':row['draft_report_id'],
                        'draft_revision':row['draft_revision'],'observation_request_id':newest['request_id'],
                        'reported_state':state,'recorded_at':newest['recorded_at'],
                        'older_observations_truncated':view['history_truncated'],
                        'expires_at':min(row['expires_at'],newest['expires_at'])})
                except (AccessDenied,KeyError,ValueError,TypeError):
                    excluded+=1
            self._actor(conn,actor)
        recommendations=[]
        for state,code,action in [
                ('duplicate','review_platform_duplicate_context',
                    'Review the platform duplicate explanation and linked local evidence before proposing changes.'),
                ('needs-more-info','review_platform_reproduction_information',
                    'Review the requested reproduction or impact details and existing evidence before proposing changes.'),
                ('not-applicable','review_platform_impact_context',
                    'Review why the platform rejected the issue and compare its impact assessment with the local evidence.')]:
            if counts[state]:recommendations.append({'code':code,'observed_reports':counts[state],
                'basis':'current_retained_state_with_human_reviewed_draft_correspondence',
                'action':action})
        return {'version':'retained-associated-platform-feedback-v1',
            'observed_at':observed_at,
            'scope':'latest_retained_states_from_bounded_current_human_reviewed_hackerone_associations',
            'sampled_associations':min(len(selected),limit),'excluded_associations':excluded,
            'history_truncated':truncated,'sample_integrity_complete':not truncated and excluded==0,
            'reported_state_counts':counts,'sources':sources,'recommendations':recommendations,
            'correspondence_independently_verified':False,'training_truth':False,
            'report_acceptance_rate':None,'duplicate_probability':None,'earnings':None,
            'automatic_strategy_change_authorized':False,'verified_learning':False}

    def revoke(self, actor, report_id, link_id):
        require_current(self.engine); _reference(report_id); _reference(link_id)
        with self.engine.begin() as conn:
            self._actor(conn,actor,lock=True)
            row = conn.execute(select(links).where(links.c.id == link_id,links.c.owner_id == actor['id'],
                links.c.draft_report_id == report_id)).mappings().first()
            if not row:
                raise AccessDenied('Owned report association unavailable')
            _integrity(row)
            changed = conn.execute(update(links).where(links.c.id == link_id,
                links.c.state.in_(['reviewed','held_after_restore'])).values(state='revoked')).rowcount
            conn.execute(delete(heads).where(heads.c.link_id == link_id,heads.c.owner_id == actor['id']))
            if changed:
                audit(conn,actor['id'],'platform_report_correspondence_revoked',link_id)

    def expire(self, limit=100):
        require_current(self.engine)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('Bounded association retention maintenance required')
        with self.engine.begin() as conn:
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            now = _now_ms(conn)//1000
            rows = conn.execute(select(links).join(approvals,approvals.c.id == links.c.source_approval_id)
                .where(links.c.redacted_at.is_(None),or_(links.c.expires_at <= now,
                    approvals.c.active.is_(False),approvals.c.expires_at <= now))
                .order_by(links.c.expires_at,links.c.id).limit(limit)).mappings().all()
            for row in rows:
                conn.execute(update(links).where(links.c.id == row['id']).values(payload={},redacted_at=now,
                    state='expired' if row['state']=='reviewed' else row['state']))
                conn.execute(delete(heads).where(heads.c.link_id == row['id']))
                audit(conn,row['owner_id'],'platform_report_assessment_redacted',row['id'])
            return len(rows)


def hold_after_restore(conn):
    conn.execute(update(links).where(links.c.state == 'reviewed').values(state='held_after_restore'))
    conn.execute(delete(heads))
