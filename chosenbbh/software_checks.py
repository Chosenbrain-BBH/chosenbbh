"""Durable private static-inspection evidence, never release-gate approval."""
import re
import time
import uuid
from sqlalchemy import select, update
from .accounts import AccessDenied, audit
from .database import software_inspections, software_proposals, software_development_attempts, records
from .improvements import SoftwareImprovements, digest, review_action_id, REQUIRED_GATES
from .persistence import conflict_insert

VERSION = 'software-static-inspection-v2'


class SoftwareChecks:
    def __init__(self, engine):
        self.engine = engine
        self.proposals = SoftwareImprovements(engine)

    def _development(self, conn, actor, proposal_id):
        row = conn.execute(select(software_proposals).where(software_proposals.c.id == proposal_id,
            software_proposals.c.owner_id == actor['id'])).mappings().first()
        attempt = conn.execute(select(software_development_attempts).where(
            software_development_attempts.c.proposal_id == proposal_id,
            software_development_attempts.c.state == 'development_ready')).mappings().first()
        if not row or not attempt or 'artifact' not in attempt['payload']:
            raise AccessDenied('Ready owned software development unavailable')
        try:
            self.proposals._source(conn, actor, row['source_record_id'], program_id=row['program_id'],
                expected_sha256=row['payload']['source_sha256'])
        except ValueError:
            raise AccessDenied('Software source binding unavailable') from None
        return row, attempt['payload']['artifact']

    def begin(self, actor, proposal_id, request_key, binding):
        if not isinstance(request_key, str) or not 1 <= len(request_key) <= 200 or not request_key.strip():
            raise ValueError('Bounded static inspection request key required')
        with self.engine.begin() as conn:
            self.proposals._active(conn, actor, lock=True)
            proposal, artifact = self._development(conn, actor, proposal_id)
            expected = {'version', 'artifact_sha256', 'baseline_manifest_sha256', 'candidate_manifest_sha256',
                'tool_version', 'analysis_profile'}
            if (not isinstance(binding, dict) or set(binding) != expected or binding['version'] != VERSION
                    or binding['artifact_sha256'] != digest(artifact)
                    or binding['candidate_manifest_sha256'] != artifact['workspace_manifest_sha256']
                    or binding['analysis_profile'] != 'bandit-default-ignore-nosec-isolated-ast-v2'
                    or not isinstance(binding['tool_version'], str) or not 1 <= len(binding['tool_version']) <= 100
                    or any(not isinstance(binding[key], str) or not re.fullmatch(r'[0-9a-f]{64}', binding[key])
                        for key in ('artifact_sha256','baseline_manifest_sha256','candidate_manifest_sha256'))):
                raise ValueError('Exact static inspection binding required')
            identifier = str(uuid.uuid4())
            created = conn.execute(conflict_insert(conn, software_inspections).values(id=identifier,
                owner_id=actor['id'], proposal_id=proposal_id, request_key=request_key, binding=binding,
                state='running', created_at=int(time.time())).on_conflict_do_nothing(index_elements=[
                    software_inspections.c.owner_id, software_inspections.c.proposal_id, software_inspections.c.request_key])
                .returning(software_inspections.c.id)).scalar_one_or_none()
            row = conn.execute(select(software_inspections).where(software_inspections.c.owner_id == actor['id'],
                software_inspections.c.proposal_id == proposal_id, software_inspections.c.request_key == request_key)).mappings().one()
            if row['binding'] != binding:
                raise ValueError('Static inspection request key changed')
            if not created and row['state'] != 'completed':
                raise AccessDenied('Static inspection already attempted; automatic replay forbidden')
            if created:
                audit(conn, actor['id'], 'software_static_inspection_started', identifier)
            return dict(row), bool(created)

    def check(self, actor, identifier):
        with self.engine.connect() as conn:
            self.proposals._active(conn, actor)
            row = conn.execute(select(software_inspections).where(software_inspections.c.id == identifier,
                software_inspections.c.owner_id == actor['id'], software_inspections.c.state == 'running')).mappings().first()
            if not row:
                raise AccessDenied('Static inspection unavailable')
            _, artifact = self._development(conn, actor, row['proposal_id'])
            if row['binding']['artifact_sha256'] != digest(artifact):
                raise AccessDenied('Static inspection artifact changed')

    def finish(self, actor, identifier, result):
        with self.engine.begin() as conn:
            self.proposals._active(conn, actor, lock=True)
            row = conn.execute(select(software_inspections).where(software_inspections.c.id == identifier,
                software_inspections.c.owner_id == actor['id'], software_inspections.c.state == 'running')).mappings().first()
            if not row:
                raise AccessDenied('Static inspection publication unavailable')
            _, artifact = self._development(conn, actor, row['proposal_id'])
            if row['binding']['artifact_sha256'] != digest(artifact):
                raise AccessDenied('Static inspection artifact changed')
            if (not isinstance(result, dict) or result.get('version') != VERSION
                    or result.get('checks_executed') != (['staged_file_integrity','baseline_python_compile','candidate_python_compile']
                        + (['baseline_bandit'] if result.get('baseline', {}).get('static_analysis_status') == 'completed' else [])
                        + (['candidate_bandit'] if result.get('candidate', {}).get('static_analysis_status') == 'completed' else []))
                    or result.get('release_gates_pending') != REQUIRED_GATES
                    or result.get('measured_software_quality_improvement') is not None or result.get('release_gates_satisfied') != []
                    or result.get('production_change_authorized') is not False
                    or result.get('automatic_execution_authorized') is not False
                    or result.get('training_truth') is not False):
                raise ValueError('Static inspection cannot approve release gates')
            conn.execute(update(software_inspections).where(software_inspections.c.id == identifier,
                software_inspections.c.state == 'running').values(state='completed', result=result, finished_at=int(time.time())))
            action_id = review_action_id(row['proposal_id'])
            action = dict(conn.execute(select(records.c.payload).where(records.c.id == action_id)).scalar_one())
            action['latest_static_inspection_id'] = identifier
            conn.execute(update(records).where(records.c.id == action_id).values(payload=action))
            audit(conn, actor['id'], 'software_static_inspection_completed', identifier)
            return dict(conn.execute(select(software_inspections).where(software_inspections.c.id == identifier)).mappings().one())

    def fail(self, actor, identifier):
        with self.engine.begin() as conn:
            changed = conn.execute(update(software_inspections).where(software_inspections.c.id == identifier,
                software_inspections.c.owner_id == actor['id'], software_inspections.c.state == 'running').values(
                    state='failed_requires_review', finished_at=int(time.time())))
            if changed.rowcount:
                audit(conn, actor['id'], 'software_static_inspection_failed', identifier)

    def history(self, actor, proposal_id, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded static inspection history required')
        with self.engine.connect() as conn:
            self.proposals._active(conn, actor)
            if not conn.execute(select(software_proposals.c.id).where(software_proposals.c.id == proposal_id,
                    software_proposals.c.owner_id == actor['id'])).first():
                raise AccessDenied('Owned software proposal unavailable')
            return [dict(row) for row in conn.execute(select(software_inspections).where(
                software_inspections.c.proposal_id == proposal_id, software_inspections.c.owner_id == actor['id'])
                .order_by(software_inspections.c.created_at.desc(), software_inspections.c.id).limit(limit)).mappings()]
