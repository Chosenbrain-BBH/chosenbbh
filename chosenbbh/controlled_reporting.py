"""Owner-reviewed drafts from persisted controlled-access evidence, never submissions."""
from contextlib import nullcontext
import time
import hashlib
import json
import uuid
from sqlalchemy import select, update, insert

from .accounts import AccessDenied, audit
from .database import users, records, finding_identities, finding_observations, finding_reviews, report_identities, report_revisions
from .teams import team_owner_id
from .persistence import conflict_insert
from .validation import validate_evidence


class ControlledReporting:
    def __init__(self, engine):
        self.engine = engine

    def approve(self, actor, finding_id, observation_id, *, request_key, severity, severity_rationale,
                impact_assessment, privacy_expectation_confirmed, program_reporting_permitted,
                duplicate_review_completed, expected_revision=None, revision_reason=None,
                _connection=None, _checkpoint=None):
        if actor['role'] not in {'owner', 'researcher'}:
            raise AccessDenied('Only the finding owner can approve a report')
        if (not isinstance(request_key, str)
                or not 1 <= len(request_key) <= 200 or severity not in {'informational', 'low', 'medium', 'high', 'critical'}
                or any(flag is not True for flag in (privacy_expectation_confirmed,
                    program_reporting_permitted, duplicate_review_completed))
                or any(not isinstance(value, str) or not 1 <= len(value.strip()) <= 10000
                    for value in (severity_rationale, impact_assessment))):
            raise ValueError('Complete contextual report review is required')
        if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 1
                or not isinstance(revision_reason, str) or not 1 <= len(revision_reason.strip()) <= 2000):
            raise ValueError('Revision requires its current number and reason')
        if expected_revision is None and revision_reason is not None:
            raise ValueError('Revision reason requires a base revision')
        if _checkpoint is not None:
            from .discovery_access import _sha
            if (type(_checkpoint) is not dict or set(_checkpoint) != {'preview_sha256', 'previewed_at', 'expires_at'}
                    or type(_checkpoint['previewed_at']) is not int or type(_checkpoint['expires_at']) is not int
                    or not 0 < _checkpoint['previewed_at'] < _checkpoint['expires_at'] <= _checkpoint['previewed_at'] + 600):
                raise ValueError('Exact original phone review commitment required')
            _sha(_checkpoint['preview_sha256'])
        with (self.engine.begin() if _connection is None else nullcontext(_connection)) as conn:
            # Only the finding owner approves; explicit reviewer assignments allow
            # annotations, not promotion or access to unrelated investigations.
            if conn.execute(update(users).where(users.c.id == actor['id'], users.c.active.is_(True),
                    users.c.role == actor['role']).values(active=True)).rowcount != 1:
                raise AccessDenied('Report review requires an active finding owner')
            finding = conn.execute(update(records).where(records.c.id == finding_id,
                records.c.owner_id == actor['id'], records.c.kind == 'finding')
                .values(kind='finding').returning(*records.c)).mappings().first()
            identity = conn.execute(select(finding_identities).where(finding_identities.c.record_id == finding_id)).mappings().first()
            if not finding or not identity or finding['payload'].get('method') != 'controlled_cross_account_read':
                raise AccessDenied('Controlled finding unavailable')
            observation = conn.execute(select(finding_observations).where(finding_observations.c.id == observation_id,
                finding_observations.c.fingerprint == identity['fingerprint'])).mappings().first()
            if not observation or observation['investigation_id'] != finding['payload']['latest_investigation_id']:
                raise ValueError('Review must select the latest evidence for this finding')
            evidence = observation['evidence']
            investigation = conn.execute(select(records).where(records.c.id == observation['investigation_id'],
                records.c.owner_id == actor['id'], records.c.program_id == finding['program_id'],
                records.c.kind == 'investigation')).mappings().first()
            if (not investigation or evidence != investigation['payload']
                    or evidence['outcome'] != 'reproduced_cross_account_read'):
                raise ValueError('Report requires persisted reproduced evidence')
            # The original approval is not needed for new network activity here:
            # this operation performs no requests and reviews historical evidence.
            # Revalidate integrity against the context recorded by the worker.
            plan = {'owner_url':evidence['exact_urls'][0], 'peer_url':evidence['exact_urls'][1],
                'owner_account_reference':evidence['controlled_accounts'][0],
                'peer_account_reference':evidence['controlled_accounts'][1],
                'expected_isolation_reference':evidence['expected_isolation_reference']}
            validate_evidence(evidence, {'owner_id':actor['id'], 'program_id':finding['program_id'],
                'policy_reference':evidence['policy_reference'], 'plan':plan}, evidence['requests_used'])
            review = {'decision':'report_context_approved', 'assessment_source':'human',
                'verification_status':'context_reviewed_with_reproduced_evidence',
                'automated_validation':False, 'severity':severity, 'severity_rationale':severity_rationale.strip(),
                'impact_assessment':impact_assessment.strip(), 'privacy_expectation_confirmed':True,
                'program_reporting_permitted':True, 'duplicate_review_completed':True,
                'evidence_sha256':evidence['evidence_sha256']}
            if _checkpoint is not None:
                review['phone_delivery_checkpoint'] = dict(_checkpoint)
            if expected_revision is not None:
                review.update(base_revision=expected_revision, revision_reason=revision_reason.strip())
            review_id = str(uuid.uuid4())
            inserted = conn.execute(conflict_insert(conn, finding_reviews).values(id=review_id,
                finding_id=finding_id, observation_id=observation_id, author_id=actor['id'], request_key=request_key,
                payload=review, created_at=int(time.time())).on_conflict_do_nothing(index_elements=[
                    finding_reviews.c.finding_id, finding_reviews.c.author_id, finding_reviews.c.request_key])
                .returning(finding_reviews.c.id)).scalar_one_or_none()
            saved = conn.execute(select(finding_reviews).where(finding_reviews.c.finding_id == finding_id,
                finding_reviews.c.author_id == actor['id'], finding_reviews.c.request_key == request_key)).mappings().one()
            if saved['payload'] != review or saved['observation_id'] != observation_id:
                raise ValueError('Review request key refers to different content')
            report_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'chosenbbh-controlled-report:' + identity['fingerprint']))
            report = self._draft(finding, observation, saved)
            existing = conn.execute(select(records).where(records.c.id == report_id)).mappings().first()
            versions = conn.execute(select(report_revisions).where(report_revisions.c.report_id == report_id)
                .order_by(report_revisions.c.revision)).mappings().all()
            if existing and not versions:
                # Preserve pre-revision drafts lazily, without guessing an old review.
                prior = existing['payload']
                self._snapshot(conn, report_id, 1, prior.get('review_id'), actor['id'], 'Preserved existing draft', prior)
                versions = conn.execute(select(report_revisions).where(report_revisions.c.report_id == report_id)).mappings().all()
            replay = next((v for v in versions if v['review_id'] == saved['id']), None)
            if replay:
                if replay['payload'] != report:
                    raise ValueError('Review already binds different draft content')
                return {'report_id':report_id, 'review_id':saved['id'], 'submission_status':'draft', 'revision':replay['revision']}
            current = max((v['revision'] for v in versions), default=0)
            if existing:
                if expected_revision != current:
                    raise ValueError('Draft revision conflict; review the current version')
                conn.execute(update(records).where(records.c.id == report_id).values(payload=report))
            else:
                if expected_revision is not None:
                    raise ValueError('No draft exists to revise')
                conn.execute(insert(records).values(id=report_id, owner_id=actor['id'], program_id=finding['program_id'],
                    kind='report', payload=report, created_at=int(time.time())))
                conn.execute(insert(report_identities).values(fingerprint=identity['fingerprint'], record_id=report_id))
            revision = current + 1
            self._snapshot(conn, report_id, revision, saved['id'], actor['id'],
                revision_reason.strip() if revision_reason else 'Initial reviewed draft', report)
            audit(conn, actor['id'], 'controlled_report_drafted', report_id)
            reviewed_finding = dict(finding['payload'], status='reproduced_context_reviewed',
                context_review_source='human', context_review_id=saved['id'], draft_report_id=report_id,
                severity=severity, severity_source='human_context_review')
            conn.execute(update(records).where(records.c.id == finding_id).values(payload=reviewed_finding))
            action_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'chosenbbh-access-review:' + finding_id))
            action = conn.execute(select(records.c.payload).where(records.c.id == action_id,
                records.c.owner_id == actor['id'], records.c.kind == 'action')).scalar_one_or_none()
            if action:
                conn.execute(update(records).where(records.c.id == action_id).values(
                    payload=dict(action, status='context_review_completed', report_id=report_id)))
            if inserted:
                audit(conn, actor['id'], 'controlled_report_context_approved', saved['id'])
            return {'report_id':report_id, 'review_id':saved['id'], 'submission_status':'draft', 'revision':revision}

    @staticmethod
    def _snapshot(conn, report_id, revision, review_id, author_id, reason, payload):
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        conn.execute(insert(report_revisions).values(report_id=report_id, revision=revision,
            review_id=review_id, author_id=author_id, reason=reason, payload=payload,
            payload_sha256=digest, created_at=int(time.time())))

    def history(self, actor, report_id, *, before_revision=None, metadata_only=False):
        from .control import ControlStore
        from .report_document import display_text
        if type(metadata_only) is not bool:
            raise ValueError('Explicit report history projection required')
        if before_revision is not None and (type(before_revision) is not int or before_revision < 1):
            raise ValueError('Invalid revision page cursor')
        with self.engine.connect() as conn:
            team_owner_id(conn, actor)
            active = conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.active.is_(True), users.c.role == actor['role'],
                users.c.role.in_(['owner','researcher','reviewer']))).first()
            visible = conn.execute(select(records.c.id).where(records.c.id == report_id,
                records.c.kind == 'report', ControlStore(self.engine).visible(actor))).first()
            if not active or not visible:
                raise AccessDenied('Report unavailable')
            query = select(report_revisions).where(report_revisions.c.report_id == report_id)
            if before_revision is not None:
                query = query.where(report_revisions.c.revision < before_revision)
            rows = conn.execute(query.order_by(report_revisions.c.revision.desc()).limit(20 if metadata_only else 200)).mappings().all()
            for row in rows:
                if hashlib.sha256(json.dumps(row['payload'], sort_keys=True).encode()).hexdigest() != row['payload_sha256']:
                    raise ValueError('Report revision integrity differs')
            if not metadata_only:
                return [dict(row) for row in reversed(rows)]
            result=[]
            for row in reversed(rows):
                payload=row['payload']
                impact=display_text(payload['human_impact_assessment'])
                reason=display_text(row['reason'])
                result.append({'projection_profile':'report-revision-index-v1','page_size':20,
                    'report_id':row['report_id'],'revision':row['revision'],
                    'created_at':row['created_at'],'payload_sha256':row['payload_sha256'],
                    'reason':reason[:2000],'reason_truncated':len(reason)>2000,
                    'impact_summary_truncated':len(impact)>1000,
                    'full_revision_payload_included':False,
                    'payload':{'severity':display_text(payload['severity'])[:20],
                        'human_impact_assessment':impact[:1000]}})
            return result

    def document(self, actor, report_id, *, revision=None):
        """Read only existing granted report content with verified historical provenance."""
        from .report_document import render
        return self._project(actor, report_id, revision=revision, render=render)

    def platform_draft(self, actor, report_id, *, platform, revision=None):
        from .platform_draft import build, GUIDANCE
        if not isinstance(platform, str) or platform not in GUIDANCE:
            raise ValueError('Unsupported platform draft format')
        return self._project(actor, report_id, revision=revision,
            render=lambda payload, **context: build(payload, platform=platform, **context))

    def _project(self, actor, report_id, *, revision, render, _connection=None):
        from .control import ControlStore
        if revision is not None and (type(revision) is not int or revision < 1):
            raise ValueError('Invalid report document revision')
        with (self.engine.connect() if _connection is None else nullcontext(_connection)) as conn:
            team_owner_id(conn, actor)
            active = conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.active.is_(True), users.c.role == actor['role'],
                users.c.role.in_(['owner', 'researcher', 'reviewer']))).first()
            report = conn.execute(select(records).where(records.c.id == report_id,
                records.c.kind == 'report', ControlStore(self.engine).visible(actor))).mappings().first()
            if not active or not report:
                raise AccessDenied('Report unavailable')
            latest = conn.execute(select(report_revisions).where(report_revisions.c.report_id == report_id)
                .order_by(report_revisions.c.revision.desc()).limit(1)).mappings().first()
            saved = latest if revision is None else conn.execute(select(report_revisions).where(
                report_revisions.c.report_id == report_id, report_revisions.c.revision == revision)).mappings().first()
            if not latest or not saved:
                raise ValueError('Reviewed report revision unavailable')
            try:
                payload = saved['payload']
                encoded = json.dumps(payload, sort_keys=True).encode()
                if len(encoded) > 131072 or hashlib.sha256(encoded).hexdigest() != saved['payload_sha256']:
                    raise ValueError('Report revision integrity differs')
                identity = conn.execute(select(report_identities).where(
                    report_identities.c.record_id == report_id)).mappings().first()
                review = conn.execute(select(finding_reviews).where(finding_reviews.c.id == saved['review_id'],
                    finding_reviews.c.author_id == report['owner_id'])).mappings().first()
                finding = conn.execute(select(records).where(records.c.id == payload['finding_id'],
                    records.c.kind == 'finding', records.c.owner_id == report['owner_id'],
                    records.c.program_id == report['program_id'])).mappings().first()
                observation = conn.execute(select(finding_observations).where(
                    finding_observations.c.id == payload['evidence_reference'])).mappings().first()
                if (not identity or not review or not finding or not observation
                        or saved['author_id'] != report['owner_id']
                        or payload['fingerprint'] != identity['fingerprint']
                        or observation['fingerprint'] != identity['fingerprint']
                        or review['finding_id'] != finding['id'] or review['observation_id'] != observation['id']):
                    raise ValueError('Report document provenance differs')
                assessment = review['payload']
                if (assessment['decision'] != 'report_context_approved'
                        or assessment['assessment_source'] != 'human'
                        or assessment['automated_validation'] is not False
                        or assessment['severity'] not in {'informational','low','medium','high','critical'}
                        or any(assessment[flag] is not True for flag in ('privacy_expectation_confirmed',
                            'program_reporting_permitted', 'duplicate_review_completed'))):
                    raise ValueError('Report document context review differs')
                evidence = observation['evidence']
                investigation = conn.execute(select(records).where(records.c.id == observation['investigation_id'],
                    records.c.kind == 'investigation', records.c.owner_id == report['owner_id'],
                    records.c.program_id == report['program_id'])).mappings().first()
                if (not investigation or investigation['payload'] != evidence
                        or evidence['outcome'] != 'reproduced_cross_account_read'
                        or assessment['evidence_sha256'] != evidence['evidence_sha256']):
                    raise ValueError('Report document evidence differs')
                plan = {'owner_url':evidence['exact_urls'][0], 'peer_url':evidence['exact_urls'][1],
                    'owner_account_reference':evidence['controlled_accounts'][0],
                    'peer_account_reference':evidence['controlled_accounts'][1],
                    'expected_isolation_reference':evidence['expected_isolation_reference']}
                validate_evidence(evidence, {'owner_id':report['owner_id'], 'program_id':report['program_id'],
                    'policy_reference':evidence['policy_reference'], 'plan':plan}, evidence['requests_used'])
                if payload != self._draft(finding, observation, review):
                    raise ValueError('Reviewed report content differs from its sources')
                latest_payload = latest['payload']
                latest_integrity = (hashlib.sha256(json.dumps(latest_payload, sort_keys=True).encode()).hexdigest()
                    == latest['payload_sha256'])
                latest_observation = conn.execute(select(finding_observations.c.investigation_id).where(
                    finding_observations.c.id == latest_payload.get('evidence_reference'),
                    finding_observations.c.fingerprint == identity['fingerprint'])).scalar_one_or_none()
                current = (latest_integrity and report['payload'] == latest_payload
                    and latest_observation is not None
                    and finding['payload'].get('latest_investigation_id') == latest_observation
                    and finding['payload'].get('context_review_id') == latest_payload.get('review_id')
                    and finding['payload'].get('status') == 'reproduced_context_reviewed')
                if current and saved['revision'] != latest['revision']:
                    # A historical document may describe latest evidence only
                    # after the latest revision passes the same full provenance
                    # checks. Invalid newer context does not erase valid history.
                    try:
                        current = self._project(actor, report_id, revision=None,
                            render=lambda _payload, **context: (context['evidence_current']
                                and context['latest_revision'] == latest['revision']), _connection=conn)
                    except ValueError:
                        current = False
                return render(payload, report_id=report_id, revision=saved['revision'],
                    latest_revision=latest['revision'], evidence_current=current,
                    payload_sha256=saved['payload_sha256'])
            except (KeyError, TypeError, IndexError, AttributeError):
                raise ValueError('Report document provenance unavailable') from None

    @staticmethod
    def _draft(finding, observation, review):
        evidence = observation['evidence']
        assessment = review['payload']
        return {'title':'Cross-account read of a controlled private record', 'category':'broken_access_control',
            'asset':evidence['exact_urls'][0], 'program_id':finding['program_id'],
            'program_details':{'policy_reference':evidence['policy_reference'],
                'expected_isolation_reference':evidence['expected_isolation_reference']},
            'severity':assessment['severity'], 'severity_rationale':assessment['severity_rationale'],
            'severity_source':'human_context_review',
            'technical_explanation':'Own-record and anonymous controls passed; the peer test account retrieved the owner record marker.',
            'root_cause':'Observed resource authorization failure; server implementation has not been inspected.',
            'reproduction_steps':[
                'Using the owner controlled account, GET ' + evidence['exact_urls'][0] + ' and confirm its synthetic marker.',
                'Using the peer controlled account, GET ' + evidence['exact_urls'][1] + ' and confirm its distinct synthetic marker.',
                'Without authentication, GET ' + evidence['exact_urls'][0] + ' and confirm access is denied.',
                'Using the peer controlled account, GET ' + evidence['exact_urls'][0] + ' and observe the owner synthetic marker.'],
            'supporting_evidence':evidence, 'evidence_sha256':evidence['evidence_sha256'],
            'evidence_reference':observation['id'], 'finding_id':finding['id'], 'review_id':review['id'],
            'demonstrated_impact':'One controlled account read another controlled account’s synthetic private record marker.',
            'human_impact_assessment':assessment['impact_assessment'],
            'impact_limitations':'No non-test records, broader enumeration, modifications or production data exposure were tested.',
            'remediation':'Enforce authenticated subject-to-resource authorization on every record read and add cross-account regression tests.',
            'validation_status':'reproduced_context_reviewed', 'submission_status':'draft',
            'evidence_state':'current_at_context_review',
            'submission_authorized':False, 'estimated_reward':None, 'fingerprint':finding['payload']['fingerprint']}
