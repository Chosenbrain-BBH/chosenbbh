"""Private evidence-bound software proposals; staging never authorizes execution."""
import hashlib
import json
import re
import time
import uuid
from sqlalchemy import select, insert, update
from .accounts import AccessDenied, audit
from .database import users, records, software_proposals, software_development_attempts, software_inspections
from .persistence import conflict_insert
from .retrospectives import VERSION as RETROSPECTIVE_VERSION, _snapshot

VERSION = 'isolated-software-proposal-v1'
REQUIRED_GATES = ['unit', 'integration', 'security', 'policy', 'database', 'performance', 'rollback', 'owner_approval']


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


def _text(value, bound):
    return isinstance(value, str) and 1 <= len(value) <= bound and bool(value.strip())


def review_action_id(identifier):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, VERSION + ':review-action:' + identifier))


def sync_review_action(conn, proposal):
    identifier = review_action_id(proposal['id'])
    existing = conn.execute(select(records).where(records.c.id == identifier)).mappings().first()
    if existing and (existing['owner_id'] != proposal['owner_id'] or existing['kind'] != 'action'
            or existing['program_id'] != proposal['program_id']
            or existing['payload'].get('proposal_id') != proposal['id']):
        raise ValueError('Software review action binding differs')
    rejected = conn.execute(select(records.c.id).where(records.c.owner_id == proposal['owner_id'],
        records.c.kind == 'evolution', records.c.payload['type'].as_string() == 'software_proposal_review',
        records.c.payload['proposal_id'].as_string() == proposal['id'],
        records.c.payload['decision'].as_string() == 'reject').limit(1)).first()
    attempt = conn.execute(select(software_development_attempts.c.state).where(
        software_development_attempts.c.proposal_id == proposal['id'])).scalar_one_or_none()
    payload = {'action_type':'software_improvement_review', 'proposal_id':proposal['id'],
        'title':proposal['payload']['title'], 'status':'open', 'development_state':attempt or 'not_started',
        'baseline_commit':proposal['payload']['baseline_commit'], 'change_sha256':proposal['payload']['change_sha256'],
        'required_gates':REQUIRED_GATES, 'production_change_authorized':False, 'automatic_execution_authorized':False,
        'what_is_needed':'Review the exact proposed changes and all pending release gates',
        'why':'Proposed benefit is unmeasured; staging is not test execution or release approval',
        'how_to_proceed':'Inspect the private staged changes and recorded checks; offline testing needs its separate exact-plan permission',
        'cost':'No paid service activated; execution and hosting costs remain unverified',
        'blocker':'Production updates require a verified production baseline, trusted quality evaluation and all pending release gates',
        'continuation':'Staging, private review and separately approved offline comparisons can continue; no production update is authorized'}
    if existing:
        for field in ('status', 'latest_review_id', 'latest_decision', 'latest_static_inspection_id'):
            if field in existing['payload']:
                payload[field] = existing['payload'][field]
        if rejected:
            payload['status'] = 'rejected'
        conn.execute(update(records).where(records.c.id == identifier).values(payload=payload))
    else:
        if rejected:
            payload['status'] = 'rejected'
        conn.execute(insert(records).values(id=identifier, owner_id=proposal['owner_id'],
            program_id=proposal['program_id'], kind='action', payload=payload, created_at=int(time.time())))
        audit(conn, proposal['owner_id'], 'software_review_required', identifier)
    return payload


class SoftwareImprovements:
    def __init__(self, engine):
        self.engine = engine

    def _active(self, conn, actor, *, lock=False):
        query = select(users.c.id).where(users.c.id == actor['id'], users.c.role == 'owner', users.c.active.is_(True))
        if lock:
            query = query.with_for_update()
        if actor.get('role') != 'owner' or not conn.execute(query).first():
            raise AccessDenied('Owned software proposals unavailable')

    def _source(self, conn, actor, source_id, *, program_id=None, expected_sha256=None):
        """Recheck canonical investigation or recurring-failure source evidence."""
        source = conn.execute(select(records).where(records.c.id == source_id,
            records.c.owner_id == actor['id'], records.c.kind == 'evolution')).mappings().first()
        if not source:
            raise AccessDenied('Owned retrospective unavailable')
        if isinstance(source['payload'], dict) and source['payload'].get('type') == 'operational_failure_retrospective':
            from .failure_sources import verify_source
            return verify_source(conn, actor, source, program_id=program_id,
                expected_sha256=expected_sha256)
        try:
            payload = source['payload']
            investigation_id = payload['investigation_id']
            if type(investigation_id) is not str or len(investigation_id) != 36:
                raise ValueError()
            investigation = conn.execute(select(records).where(records.c.id == investigation_id,
                records.c.kind == 'investigation', records.c.owner_id == actor['id'],
                records.c.program_id == source['program_id'])).mappings().first()
            if (type(investigation_id) is not str or not investigation
                    or program_id is not None and source['program_id'] != program_id
                    or source['id'] != str(uuid.uuid5(uuid.NAMESPACE_URL,
                        RETROSPECTIVE_VERSION + ':' + investigation_id))
                    or investigation['payload']['owner_id'] != actor['id']
                    or investigation['payload']['program_id'] != source['program_id']
                    or payload != _snapshot(investigation_id, investigation['payload'])
                    or expected_sha256 is not None and digest(payload) != expected_sha256):
                raise ValueError()
        except (KeyError, TypeError, ValueError, AttributeError):
            raise ValueError('Software retrospective source integrity differs') from None
        return source

    def propose(self, actor, specification, request_key, *, generation=None, publication_gate=None,
            publication_complete=None):
        fields = {'source_record_id', 'baseline_commit', 'change_sha256', 'title', 'problem', 'expected_benefit'}
        if (not isinstance(specification, dict) or set(specification) != fields
                or not _text(request_key, 200) or not _text(specification['source_record_id'], 36)
                or not isinstance(specification['baseline_commit'], str)
                or not re.fullmatch(r'[0-9a-f]{40}', specification['baseline_commit'])
                or not isinstance(specification['change_sha256'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', specification['change_sha256'])
                or any(not _text(specification[field], bound) for field, bound in
                    [('title', 200), ('problem', 4000), ('expected_benefit', 4000)])):
            raise ValueError('Exact bounded software proposal fields required')
        if generation is not None and (not isinstance(generation, dict)
                or set(generation) != {'version', 'request_sha256', 'response_sha256', 'provenance'}
                or generation['version'] != 'engineering-draft-v1'
                or generation['provenance'] != 'imported_response_not_provider_verified'
                or any(not isinstance(generation[field], str)
                    or not re.fullmatch(r'[0-9a-f]{64}', generation[field])
                    for field in ('request_sha256', 'response_sha256'))):
            raise ValueError('Exact engineering draft provenance required')
        with self.engine.begin() as conn:
            if publication_gate is not None:
                publication_gate(conn)
            self._active(conn, actor, lock=True)
            source = self._source(conn, actor, specification['source_record_id'])
            payload = source['payload']
            body = dict(specification, version=VERSION, source_sha256=digest(payload),
                required_gates=REQUIRED_GATES, interpretation_status='proposed_improvement_not_verified_benefit',
                production_change_authorized=False, automatic_execution_authorized=False)
            if generation is not None:
                body['generation'] = dict(generation)
            identifier = str(uuid.uuid4())
            created = conn.execute(conflict_insert(conn, software_proposals).values(id=identifier,
                owner_id=actor['id'], program_id=source['program_id'], source_record_id=source['id'],
                request_key=request_key, payload=body, created_at=int(time.time()))
                .on_conflict_do_nothing(index_elements=[software_proposals.c.owner_id, software_proposals.c.request_key])
                .returning(software_proposals.c.id)).scalar_one_or_none()
            row = conn.execute(select(software_proposals).where(software_proposals.c.owner_id == actor['id'],
                software_proposals.c.request_key == request_key)).mappings().one()
            if row['payload'] != body:
                raise ValueError('Software proposal request key changed')
            sync_review_action(conn, row)
            if created:
                audit(conn, actor['id'], 'software_improvement_proposed', identifier)
            if publication_complete is not None:
                publication_complete(conn, dict(row))
            return dict(row)

    def history(self, actor, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded proposal history required')
        with self.engine.connect() as conn:
            self._active(conn, actor)
            return [dict(row) for row in conn.execute(select(software_proposals).where(
                software_proposals.c.owner_id == actor['id']).order_by(
                software_proposals.c.created_at.desc(), software_proposals.c.id).limit(limit)).mappings()]

    def get(self, actor, identifier):
        with self.engine.connect() as conn:
            self._active(conn, actor)
            row = conn.execute(select(software_proposals).where(software_proposals.c.id == identifier,
                software_proposals.c.owner_id == actor['id'])).mappings().first()
            if not row:
                raise AccessDenied('Owned software proposal unavailable')
            attempt = conn.execute(select(software_development_attempts).where(
                software_development_attempts.c.proposal_id == identifier)).mappings().first()
            return dict(row, development=dict(attempt) if attempt else None, review_action_id=review_action_id(identifier))

    def begin_development(self, actor, identifier, change_sha256):
        with self.engine.begin() as conn:
            self._active(conn, actor, lock=True)
            row = conn.execute(select(software_proposals).where(software_proposals.c.id == identifier,
                software_proposals.c.owner_id == actor['id'])).mappings().first()
            if not row or row['payload']['change_sha256'] != change_sha256:
                raise AccessDenied('Software change binding unavailable')
            action = sync_review_action(conn, row)
            if action['status'] == 'rejected':
                raise AccessDenied('Software proposal rejected by owner')
            self._source(conn, actor, row['source_record_id'], program_id=row['program_id'],
                expected_sha256=row['payload']['source_sha256'])
            started = conn.execute(conflict_insert(conn, software_development_attempts).values(
                proposal_id=identifier, state='staging', payload={'version': VERSION,
                    'production_change_authorized': False, 'automatic_execution_authorized': False},
                created_at=int(time.time())).on_conflict_do_nothing(
                    index_elements=[software_development_attempts.c.proposal_id])
                .returning(software_development_attempts.c.proposal_id)).scalar_one_or_none()
            if not started:
                raise AccessDenied('Software development attempt already recorded; automatic replay forbidden')
            sync_review_action(conn, row)
            audit(conn, actor['id'], 'software_development_started', identifier)

    def finish_development(self, actor, identifier, result=None):
        with self.engine.begin() as conn:
            self._active(conn, actor, lock=True)
            proposal = conn.execute(select(software_proposals).where(software_proposals.c.id == identifier,
                software_proposals.c.owner_id == actor['id'])).mappings().first()
            if not proposal:
                raise AccessDenied('Owned software proposal unavailable')
            current = conn.execute(select(software_development_attempts.c.state).where(
                software_development_attempts.c.proposal_id == identifier)).scalar_one_or_none()
            if current != 'staging':
                raise AccessDenied('Software development publication unavailable')
            if result is not None:
                self._source(conn, actor, proposal['source_record_id'], program_id=proposal['program_id'],
                    expected_sha256=proposal['payload']['source_sha256'])
                fields = {'branch', 'baseline_commit', 'change_sha256', 'files', 'workspace_manifest_sha256',
                    'checks_executed', 'production_change_authorized'}
                if (not isinstance(result, dict) or set(result) != fields
                        or result['branch'] != 'improvement/' + identifier
                        or result['baseline_commit'] != proposal['payload']['baseline_commit']
                        or result['change_sha256'] != proposal['payload']['change_sha256']
                        or result['checks_executed'] != [] or result['production_change_authorized'] is not False
                        or not isinstance(result['workspace_manifest_sha256'], str)
                        or not re.fullmatch(r'[0-9a-f]{64}', result['workspace_manifest_sha256'])
                        or not isinstance(result['files'], list) or not 1 <= len(result['files']) <= 20):
                    raise ValueError('Exact unexecuted development artifact required')
            state = 'development_ready' if result is not None else 'staging_failed'
            payload = {'version': VERSION, 'production_change_authorized': False,
                'automatic_execution_authorized': False, 'required_gates': REQUIRED_GATES,
                'checks_executed': [], 'measured_improvement': None}
            if result is not None:
                payload['artifact'] = result
            changed = conn.execute(update(software_development_attempts).where(
                software_development_attempts.c.proposal_id == identifier,
                software_development_attempts.c.state == 'staging').values(state=state, payload=payload))
            if changed.rowcount != 1:
                raise AccessDenied('Software development publication unavailable')
            sync_review_action(conn, proposal)
            audit(conn, actor['id'], 'software_'+state, identifier)


    def reviews(self, actor, identifier, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded software review history required')
        with self.engine.connect() as conn:
            self._active(conn, actor)
            if not conn.execute(select(software_proposals.c.id).where(software_proposals.c.id == identifier,
                    software_proposals.c.owner_id == actor['id'])).first():
                raise AccessDenied('Owned software proposal unavailable')
            return [dict(row) for row in conn.execute(select(records).where(records.c.owner_id == actor['id'],
                records.c.kind == 'evolution', records.c.payload['type'].as_string() == 'software_proposal_review',
                records.c.payload['proposal_id'].as_string() == identifier).order_by(
                records.c.created_at.desc(), records.c.id).limit(limit)).mappings()]

    def sync_inbox(self, actor):
        """Trusted operator reconciliation for proposals predating inbox linkage."""
        count, cursor = 0, ''
        with self.engine.begin() as conn:
            self._active(conn, actor, lock=True)
            while True:
                rows = conn.execute(select(software_proposals).where(software_proposals.c.owner_id == actor['id'],
                    software_proposals.c.id > cursor).order_by(software_proposals.c.id).limit(100)).mappings().all()
                if not rows:
                    break
                for proposal in rows:
                    sync_review_action(conn, proposal)
                    count += 1
                cursor = rows[-1]['id']
        return count

    def review(self, actor, identifier, *, decision, rationale, request_key):
        if decision not in {'defer', 'reject'} or not _text(rationale, 4000) or not _text(request_key, 200):
            raise ValueError('Bounded software review required; no release approval decision is available')
        with self.engine.begin() as conn:
            self._active(conn, actor, lock=True)
            proposal = conn.execute(select(software_proposals).where(software_proposals.c.id == identifier,
                software_proposals.c.owner_id == actor['id'])).mappings().first()
            if not proposal:
                raise AccessDenied('Owned software proposal unavailable')
            review_id = str(uuid.uuid5(uuid.NAMESPACE_URL, VERSION + ':review:' + identifier + ':' + request_key))
            payload = {'type':'software_proposal_review', 'proposal_id':identifier, 'decision':decision,
                'rationale':rationale, 'request_key':request_key, 'source_sha256':proposal['payload']['source_sha256'],
                'baseline_commit':proposal['payload']['baseline_commit'], 'change_sha256':proposal['payload']['change_sha256'],
                'production_change_authorized':False, 'automatic_execution_authorized':False,
                'training_truth':False, 'interpretation_status':'owner_workflow_decision_not_verified_software_quality'}
            existing = conn.execute(select(records).where(records.c.id == review_id)).mappings().first()
            if existing:
                if (existing['owner_id'] != actor['id'] or existing['kind'] != 'evolution'
                        or existing['program_id'] != proposal['program_id'] or existing['payload'] != payload):
                    raise ValueError('Software review request key changed')
                return dict(existing)
            action = sync_review_action(conn, proposal)
            if action['status'] == 'rejected':
                raise AccessDenied('Rejected proposal requires a new proposal for further development')
            conn.execute(insert(records).values(id=review_id, owner_id=actor['id'], program_id=proposal['program_id'],
                kind='evolution', payload=payload, created_at=int(time.time())))
            if decision == 'reject':
                conn.execute(update(software_inspections).where(software_inspections.c.proposal_id == identifier,
                    software_inspections.c.state == 'running').values(state='rejected_by_owner'))
                conn.execute(update(software_development_attempts).where(
                    software_development_attempts.c.proposal_id == identifier).values(state='rejected_by_owner'))
                action = sync_review_action(conn, proposal)
                action['status'] = 'rejected'
            action.update(latest_review_id=review_id, latest_decision=decision)
            conn.execute(update(records).where(records.c.id == review_action_id(identifier)).values(payload=action))
            audit(conn, actor['id'], 'software_proposal_'+decision, identifier)
            return dict(conn.execute(select(records).where(records.c.id == review_id)).mappings().one())


def hold_after_restore(conn):
    conn.execute(update(software_inspections).where(software_inspections.c.state == 'running').values(state='held_after_restore'))
    affected = conn.execute(select(software_proposals).join(software_development_attempts,
        software_development_attempts.c.proposal_id == software_proposals.c.id).where(
        software_development_attempts.c.state.in_(['staging', 'development_ready']))).mappings().all()
    conn.execute(update(software_development_attempts).where(
        software_development_attempts.c.state.in_(['staging', 'development_ready'])).values(state='held_after_restore'))

    for proposal in affected:
        sync_review_action(conn, proposal)
