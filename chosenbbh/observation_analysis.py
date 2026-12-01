"""Durable funded analysis of existing observations, without rescanning sources.

Requests are internal database records committed with their model jobs. Every
batch is bound to the original successful investigation and price permission.
They use the existing queue, leases, quotas, egress and billing controls.
"""
import hashlib
import json
import time
import uuid
from sqlalchemy import select, insert, exists, func, case
from .accounts import AccessDenied, audit
from .database import (records, research_jobs, model_job_requests, model_egress_approvals,
    model_price_policies, model_usage_receipts, model_egress_attempts, repository_authorizations, users)
from .jobs import ResearchQueue
from .reasoning import build_request as python_request, parse_advice


def build_request(source, finding):
    source_language=source.get('source_language','python')
    if source_language=='go':
        from .go_reasoning import build_request as go_request
        return go_request(source,finding)
    if source_language!='python':raise ValueError('Unknown stored source analysis profile')
    return python_request(source,finding)

PREFIX = 'model-observations-v1:'
REQUEST_KIND = 'model_analysis_request'
PLAN_KIND = 'model_analysis_plan'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
        allow_nan=False).encode()).hexdigest()


def request_id(job_id):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, PREFIX + job_id))


class ObservationAnalysis(ResearchQueue):
    def _source(self, conn, owner, authorization, identifier):
        row = conn.execute(select(records,
            repository_authorizations.c.policy_reference.label('authorized_policy'),
            repository_authorizations.c.program_id.label('authorized_program')).join(research_jobs,
            research_jobs.c.result_record_id == records.c.id).join(repository_authorizations,
            repository_authorizations.c.id == research_jobs.c.authorization_id).where(
            records.c.id == identifier, records.c.owner_id == owner,
            records.c.kind == 'investigation', research_jobs.c.owner_id == owner,
            research_jobs.c.authorization_id == authorization,
            research_jobs.c.state == 'succeeded')).mappings().first()
        if not row or not isinstance(row['payload'], dict):
            raise AccessDenied('Owned successful source investigation required')
        source = row['payload']
        from .model_profiles import language
        if (source.get('owner_id') != owner or source.get('program_id') != row['program_id']
                or source.get('program_id') != row['authorized_program']
                or source.get('policy_reference') != row['authorized_policy']
                or source.get('source_language','python') != language(conn,authorization)
                or not isinstance(source.get('findings'), list)
                or not 1 <= len(source['findings']) <= 1000):
            raise AccessDenied('Source observations unavailable')
        return source

    def _reusable(self, conn, source, authorization_id, price_policy_id):
        """Exact request/profile reuse of completed, funded unverified advice."""
        current = conn.execute(select(model_egress_approvals).join(model_price_policies,
            model_price_policies.c.egress_id == model_egress_approvals.c.id).where(
            model_price_policies.c.id == price_policy_id,
            model_price_policies.c.owner_id == source['owner_id'],
            model_egress_approvals.c.authorization_id == authorization_id)).mappings().one()
        targets = {}
        for index, finding in enumerate(source['findings']):
            request, _, binding = build_request(source, finding)
            targets.setdefault((request.request_sha256, binding), []).append(index)
        rows = conn.execute(select(records, model_job_requests.c.price_policy_id.label('prior_price'),
            research_jobs.c.authorization_id.label('prior_authorization')).join(research_jobs,
            research_jobs.c.result_record_id == records.c.id).join(model_job_requests,
            model_job_requests.c.job_id == research_jobs.c.id).where(
            records.c.owner_id == source['owner_id'], records.c.program_id == source['program_id'],
            records.c.kind == 'model_analysis', research_jobs.c.owner_id == source['owner_id'],
            research_jobs.c.authorization_id == authorization_id,
            research_jobs.c.state == 'succeeded').order_by(records.c.created_at.desc(), records.c.id).limit(100)).mappings()
        reusable = {}
        for row in rows:
            try:
                prior, findings, committed = self.load({'id': row['id'], 'owner_id': source['owner_id'],
                    'authorization_id': authorization_id, 'price_policy_id': row['prior_price']}, conn)
                payload = row['payload']
                if (payload.get('status') != 'advisory_completed' or
                        any(payload.get(flag) is not False for flag in ('validation_performed','report_eligible','automatic_execution_authorized')) or
                        payload.get('source_id') != committed['source_id'] or
                        payload.get('source_sha256') != committed['source_sha256'] or
                        payload.get('indexes') != committed['indexes'] or
                        not isinstance(payload.get('assessments'), list) or
                        len(payload['assessments']) != len(findings)):
                    continue
                for finding, assessment in zip(findings, payload['assessments']):
                    request, evidence, binding = build_request(prior, finding)
                    matches = targets.get((request.request_sha256, binding), [])
                    if not matches or (assessment.get('request_sha256'), assessment.get('binding_sha256')) != (request.request_sha256, binding):
                        continue
                    if (assessment.get('interpretation_status') != 'unverified_model_hypothesis' or
                            any(assessment.get(flag) is not False for flag in
                            ('validation_performed','report_eligible','automatic_execution_authorized','training_truth'))):
                        continue
                    parse_advice(json.dumps(assessment['advice']), evidence)
                    receipt = conn.execute(select(model_usage_receipts,
                        model_egress_approvals.c.provider, model_egress_approvals.c.model,
                        model_egress_approvals.c.destination_origin, model_egress_approvals.c.profile_sha256)
                        .join(model_egress_attempts, model_egress_attempts.c.id == model_usage_receipts.c.egress_attempt_id)
                        .join(model_egress_approvals, model_egress_approvals.c.id == model_egress_attempts.c.approval_id)
                        .where(model_egress_attempts.c.job_id == row['id'],
                            model_usage_receipts.c.egress_attempt_id == assessment.get('egress_attempt_id'),
                            model_usage_receipts.c.price_policy_id == row['prior_price'],
                            model_usage_receipts.c.request_sha256 == request.request_sha256,
                            model_egress_attempts.c.approval_id == assessment.get('egress_approval_id'))).mappings().first()
                    context = ('provider','model','destination_origin','profile_sha256')
                    if (not receipt or any(receipt[key] != current[key] for key in context) or
                            any(assessment.get(key) != receipt[key] for key in context[:3]) or
                            assessment.get('usage', {}).get('input_tokens') != receipt['input_tokens'] or
                            assessment.get('usage', {}).get('output_tokens') != receipt['output_tokens']):
                        continue
                    for index in matches:
                        reusable[(index, row['id'])] = {'index': index, 'analysis_id': row['id'],
                            'source_id': committed['source_id'], 'request_sha256': request.request_sha256,
                            'binding_sha256': binding, 'verification_status': 'unverified_model_hypothesis'}
            except (AccessDenied, ValueError, TypeError, KeyError, AttributeError):
                continue
        return reusable

    def enqueue_batches(self, actor, authorization_id, investigation_id, price_policy_id):
        """Preflight all observations, then create idempotent bounded requests."""
        if actor.get('role') not in ('owner', 'researcher'):
            raise AccessDenied('Owned model analysis required')
        with self.engine.connect() as conn:
            source = self._source(conn, actor['id'], authorization_id, investigation_id)
            scope = conn.execute(select(model_egress_approvals).join(model_price_policies,
                model_price_policies.c.egress_id == model_egress_approvals.c.id).where(
                model_price_policies.c.id == price_policy_id,
                model_price_policies.c.owner_id == actor['id'],
                model_egress_approvals.c.authorization_id == authorization_id)).mappings().first()
            approval = scope['max_calls_per_job'] if scope else None
        if type(approval) is not int or not 1 <= approval <= 20:
            raise AccessDenied('Bounded model policy required')
        # Never dispatch a prefix of a source whose remaining evidence is invalid.
        for finding in source['findings']:
            build_request(source, finding)
        commitment = digest(source)
        plan_id = str(uuid.uuid5(uuid.NAMESPACE_URL, PREFIX + 'plan:' + investigation_id + ':' + price_policy_id))
        selection_id = str(uuid.uuid5(uuid.NAMESPACE_URL, PREFIX + 'selection:' + investigation_id + ':' + price_policy_id))
        from .model_billing import ModelPrices
        from .persistence import conflict_insert
        with self.engine.begin() as conn:
            policy = ModelPrices(self.engine)._require(conn, price_policy_id,
                scope['provider'], scope['model'], scope['destination_origin'])
            if policy['owner_id'] != actor['id']:
                raise AccessDenied('Owned current model policy required')
            existing_plan = conn.execute(select(records).where(records.c.id == plan_id)).mappings().first()
            if existing_plan:
                data = existing_plan['payload']
                if (existing_plan['owner_id'] != actor['id'] or existing_plan['kind'] != PLAN_KIND or
                        not isinstance(data, dict) or type(data.get('version')) is not int or data.get('version') not in (1,2) or
                        data.get('source_id') != investigation_id or
                        data.get('source_sha256') != commitment or data.get('price_policy_id') != price_policy_id or
                        not isinstance(data.get('job_ids'), list) or data.get('observation_count') != len(source['findings'])):
                    raise AccessDenied('Complete analysis plan commitment differs')
                if data.get('version') == 2:
                    available = self._reusable(conn, source, authorization_id, price_policy_id)
                    reused = data.get('reused_advice')
                    if (not isinstance(reused, list) or
                            any(not isinstance(item, dict) or type(item.get('index')) is not int or
                                not isinstance(item.get('analysis_id'), str) or
                                available.get((item['index'], item['analysis_id'])) != item for item in reused)):
                        raise AccessDenied('Completed advisory reuse is no longer verifiable')
                covered = [item['index'] for item in data.get('reused_advice', [])]
                paid = []
                if len(data['job_ids']) > len(source['findings']) or len(set(data['job_ids'])) != len(data['job_ids']):
                    raise AccessDenied('Complete analysis job coverage invalid')
                for identifier in data['job_ids']:
                    _, _, requested = self.load({'id': identifier, 'owner_id': actor['id'],
                        'authorization_id': authorization_id, 'price_policy_id': price_policy_id}, conn)
                    if requested['source_id'] != investigation_id:
                        raise AccessDenied('Complete analysis source differs')
                    covered.extend(requested['indexes'])
                    paid.extend(requested['indexes'])
                if data['version'] == 2 and (data.get('paid_observation_indexes') != paid or
                        data.get('validation_performed') is not False or data.get('training_truth') is not False):
                    raise AccessDenied('Complete plan cannot alter payment coverage or validation status')
                if sorted(covered) != list(range(len(source['findings']))):
                    raise AccessDenied('Complete observation coverage invalid')
                return data['job_ids']
            if digest(self._source(conn, actor['id'], authorization_id, investigation_id)) != commitment:
                raise AccessDenied('Source changed before advisory selection')
            available = self._reusable(conn, source, authorization_id, price_policy_id)
            chosen = {}
            # Preserve pre-upgrade partial jobs: their batch keys already bind
            # the original full index sequence, even if a prefix completed.
            legacy = conn.execute(select(research_jobs.c.id).where(
                research_jobs.c.owner_id == actor['id'],
                research_jobs.c.dedupe_key.like(PREFIX + investigation_id + ':' + price_policy_id + ':%')).limit(1)).first()
            if not legacy:
                for (index, _), item in available.items():
                    chosen.setdefault(index, item)
            selection = {'version': 2, 'source_id': investigation_id, 'source_sha256': commitment,
                'price_policy_id': price_policy_id, 'reused_advice': list(chosen.values()),
                'indexes': [i for i in range(len(source['findings'])) if i not in chosen]}
            conn.execute(conflict_insert(conn, records).values(id=selection_id, owner_id=actor['id'],
                program_id=source['program_id'], kind=REQUEST_KIND, payload=selection,
                created_at=int(time.time())).on_conflict_do_nothing(index_elements=[records.c.id]))
            frozen = conn.execute(select(records).where(records.c.id == selection_id)).mappings().one()
            selection = frozen['payload']
            if (not isinstance(selection, dict) or set(selection) != {'version','source_id','source_sha256','price_policy_id','reused_advice','indexes'} or
                    type(selection.get('version')) is not int or selection.get('version') != 2 or selection.get('source_id') != investigation_id or
                    not isinstance(selection.get('indexes'), list) or not isinstance(selection.get('reused_advice'), list)):
                raise AccessDenied('Frozen advisory selection unavailable')
            if any(not isinstance(item, dict) or type(item.get('index')) is not int or not isinstance(item.get('analysis_id'), str) or
                    set(item) != {'index','analysis_id','source_id','request_sha256','binding_sha256','verification_status'}
                    for item in selection['reused_advice']):
                raise AccessDenied('Frozen advisory references unavailable')
            selected = selection['indexes'] + [item['index'] for item in selection['reused_advice']]
            if (any(type(i) is not int for i in selected) or sorted(selected) != list(range(len(source['findings']))) or
                    selection['indexes'] != sorted(selection['indexes'])):
                raise AccessDenied('Frozen observation coverage unavailable')
            if (frozen['owner_id'] != actor['id'] or frozen['kind'] != REQUEST_KIND or
                    selection.get('source_sha256') != commitment or selection.get('price_policy_id') != price_policy_id or
                    any(available.get((item['index'], item['analysis_id'])) != item for item in selection['reused_advice'])):
                raise AccessDenied('Frozen advisory selection unavailable')
        identifiers = []
        pending = selection['indexes']
        for start in range(0, len(pending), approval):
            indexes = pending[start:start + approval]
            payload = {'version': 1, 'source_id': investigation_id,
                'source_sha256': commitment, 'authorization_id': authorization_id,
                'price_policy_id': price_policy_id, 'indexes': indexes}

            def writer(conn, job_id, payload=payload):
                # Revalidate within the job/request transaction before committing.
                current = self._source(conn, actor['id'], authorization_id, investigation_id)
                if digest(current) != commitment:
                    raise AccessDenied('Source changed during analysis preparation')
                identifier = request_id(job_id)
                existing = conn.execute(select(records).where(records.c.id == identifier)).mappings().first()
                if existing:
                    if (existing['owner_id'] != actor['id'] or existing['kind'] != REQUEST_KIND
                            or existing['program_id'] != source['program_id'] or existing['payload'] != payload):
                        raise AccessDenied('Analysis request commitment differs')
                else:
                    conn.execute(insert(records).values(id=identifier, owner_id=actor['id'],
                        program_id=source['program_id'], kind=REQUEST_KIND,
                        payload=payload, created_at=int(time.time())))
            key = PREFIX + investigation_id + ':' + price_policy_id + ':' + str(start)
            identifiers.append(self.enqueue(actor, authorization_id, key,
                price_policy_id=price_policy_id, _request_writer=writer))
        # A complete plan is separate from each atomic job/request. A producer
        # interrupted between batches can resume, rather than dropping a suffix.
        plan = {'version': 2, 'source_id': investigation_id, 'source_sha256': commitment,
            'price_policy_id': price_policy_id, 'job_ids': identifiers,
            'observation_count': len(source['findings']), 'reused_advice': selection['reused_advice'],
            'paid_observation_indexes': pending, 'validation_performed': False, 'training_truth': False}
        plan_id = str(uuid.uuid5(uuid.NAMESPACE_URL, PREFIX + 'plan:' + investigation_id + ':' + price_policy_id))
        with self.engine.begin() as conn:
            if digest(self._source(conn, actor['id'], authorization_id, investigation_id)) != commitment:
                raise AccessDenied('Source changed before complete analysis plan')
            available = self._reusable(conn, source, authorization_id, price_policy_id)
            if any(available.get((item['index'], item['analysis_id'])) != item for item in selection['reused_advice']):
                raise AccessDenied('Prior advisory changed before complete plan')
            ModelPrices(self.engine)._require(conn, price_policy_id, scope['provider'], scope['model'], scope['destination_origin'])
            conn.execute(conflict_insert(conn, records).values(id=plan_id, owner_id=actor['id'],
                program_id=source['program_id'], kind=PLAN_KIND, payload=plan,
                created_at=int(time.time())).on_conflict_do_nothing(index_elements=[records.c.id]))
            existing = conn.execute(select(records).where(records.c.id == plan_id)).mappings().one()
            if (existing['owner_id'] != actor['id'] or existing['kind'] != PLAN_KIND
                    or existing['program_id'] != source['program_id'] or existing['payload'] != plan):
                raise AccessDenied('Complete analysis plan commitment differs')
        return identifiers

    def prepare_available(self, bindings):
        """Discover unplanned successful sources only within configured bindings."""
        prepared, held = 0, 0
        plans = records.alias('observation_plans')
        for price, binding in bindings.items():
            with self.engine.connect() as conn:
                role = conn.execute(select(users.c.role).where(users.c.id == binding.owner_id,
                    users.c.active.is_(True))).scalar_one_or_none()
                if role not in ('owner', 'researcher'):
                    held += 1
                    continue
                planned = exists(select(plans.c.id).where(plans.c.owner_id == binding.owner_id,
                    plans.c.kind == PLAN_KIND, plans.c.payload['source_id'].as_string() == records.c.id,
                    plans.c.payload['price_policy_id'].as_string() == price))
                findings = records.c.payload['findings']
                kind = func.json_typeof(findings) if self.engine.dialect.name == 'postgresql' else func.json_type(findings)
                count = case((kind == 'array', func.json_array_length(findings)), else_=0)
                sources = list(conn.execute(select(records.c.id).join(research_jobs,
                    research_jobs.c.result_record_id == records.c.id).where(
                    records.c.owner_id == binding.owner_id, records.c.kind == 'investigation',
                    research_jobs.c.authorization_id == binding.authorization_id,
                    research_jobs.c.state == 'succeeded',
                    count > 0, ~planned)
                    .order_by(records.c.created_at, records.c.id).limit(5)).scalars())
            for identifier in sources:
                try:
                    self.enqueue_batches({'id': binding.owner_id, 'role': role},
                        binding.authorization_id, identifier, price)
                    prepared += 1
                except (AccessDenied, ValueError):
                    held += 1
        return {'prepared_sources': prepared, 'held_sources': held}

    def is_analysis(self, job):
        return isinstance(job.get('dedupe_key'), str) and job['dedupe_key'].startswith(PREFIX)

    def load(self, job, connection=None):
        if connection is None:
            with self.engine.connect() as conn:
                return self.load(job, conn)
        conn = connection
        row = conn.execute(select(records).where(records.c.id == request_id(job['id']),
            records.c.owner_id == job['owner_id'], records.c.kind == REQUEST_KIND)).mappings().first()
        if not row or not isinstance(row['payload'], dict):
            raise AccessDenied('Committed model analysis request required')
        request = row['payload']
        fields = {'version', 'source_id', 'source_sha256', 'authorization_id', 'price_policy_id', 'indexes'}
        policy = conn.execute(select(model_job_requests.c.price_policy_id).where(
            model_job_requests.c.job_id == job['id'])).scalar_one_or_none()
        if (set(request) != fields or type(request['version']) is not int or request['version'] != 1
                or request['authorization_id'] != job['authorization_id']
                or request['price_policy_id'] != policy or policy != job.get('price_policy_id')):
            raise AccessDenied('Requested analysis binding unavailable')
        source = self._source(conn, job['owner_id'], job['authorization_id'], request['source_id'])
        indexes = request['indexes']
        if (digest(source) != request['source_sha256'] or row['program_id'] != source['program_id']
                or not isinstance(indexes, list) or not 1 <= len(indexes) <= 20
                or any(type(i) is not int or not 0 <= i < len(source['findings']) for i in indexes)
                or indexes != sorted(set(indexes))):
            raise AccessDenied('Source-bound model analysis unavailable')
        return source, [source['findings'][i] for i in indexes], request

    def run(self, job, reasoner, checkpoint):
        source, findings, request = self.load(job)
        def active():
            checkpoint()
            self.load(job)
        active()
        assessments = reasoner.assess(source, findings, checkpoint=active)
        active()
        language_fields={'source_language':'go'} if source.get('source_language')=='go' else {}
        return {**language_fields,'owner_id': source['owner_id'], 'program_id': source['program_id'],
            'policy_reference': source['policy_reference'], 'source_id': request['source_id'],
            'source_sha256': request['source_sha256'], 'indexes': request['indexes'],
            'assessments': assessments}

    def _publish(self, conn, job_id, job, policy, result):
        requested = conn.execute(select(model_job_requests.c.price_policy_id).where(
            model_job_requests.c.job_id == job_id)).scalar_one()
        source, findings, request = self.load(dict(job, price_policy_id=requested), conn)
        if (result.get('source_id') != request['source_id']
                or result.get('source_sha256') != request['source_sha256']
                or result.get('indexes') != request['indexes']
                or not isinstance(result.get('assessments'), list)
                or len(result['assessments']) != len(findings)):
            raise AccessDenied('Analysis result differs from committed request')
        for finding, assessment in zip(findings, result['assessments']):
            model_request, evidence_id, binding = build_request(source, finding)
            if (not isinstance(assessment, dict)
                    or assessment.get('request_sha256') != model_request.request_sha256
                    or assessment.get('binding_sha256') != binding
                    or assessment.get('interpretation_status') != 'unverified_model_hypothesis'
                    or any(assessment.get(flag) is not False for flag in
                        ('validation_performed', 'report_eligible', 'automatic_execution_authorized', 'training_truth'))):
                raise AccessDenied('Advisory result cannot establish validation or authority')
            parse_advice(json.dumps(assessment['advice']), evidence_id)
            receipt = conn.execute(select(model_usage_receipts,
                model_egress_approvals.c.provider, model_egress_approvals.c.model,
                model_egress_approvals.c.destination_origin).join(model_egress_attempts,
                model_egress_attempts.c.id == model_usage_receipts.c.egress_attempt_id)
                .join(model_egress_approvals, model_egress_approvals.c.id == model_egress_attempts.c.approval_id)
                .where(model_usage_receipts.c.egress_attempt_id == assessment.get('egress_attempt_id'),
                    model_usage_receipts.c.request_sha256 == model_request.request_sha256,
                    model_usage_receipts.c.price_policy_id == requested,
                    model_egress_attempts.c.job_id == job_id,
                    model_egress_attempts.c.lease_token == job['lease_token'],
                    model_egress_attempts.c.approval_id == assessment.get('egress_approval_id'))).mappings().first()
            if (not receipt or any(assessment.get(key) != receipt[key] for key in
                    ('provider', 'model', 'destination_origin'))
                    or assessment.get('usage', {}).get('input_tokens') != receipt['input_tokens']
                    or assessment.get('usage', {}).get('output_tokens') != receipt['output_tokens']):
                raise AccessDenied('Funded provider usage receipt required for advisory publication')
        conn.execute(insert(records).values(id=job_id, owner_id=job['owner_id'],
            program_id=source['program_id'], kind='model_analysis', payload=dict(result,
                status='advisory_completed', validation_performed=False,
                report_eligible=False, automatic_execution_authorized=False), created_at=int(time.time())))
        audit(conn, job['owner_id'], 'observation_model_analysis_recorded', job_id)
        # Source cache, original findings and observation identities stay intact.
