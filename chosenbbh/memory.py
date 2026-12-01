"""Local, owner/program-bound retrieval; no model disclosure or learned truth."""
import hashlib
import re
import time
from sqlalchemy import select, func
from .accounts import AccessDenied
from .database import records, users, finding_identities, finding_observations, finding_reviews
from .persistence import finding_fingerprint


GO_RULES = frozenset({'GO-TLS-VERIFY','GO-EXEC-CONTROL'})

def _supported_rule(value):
    return isinstance(value,str) and (re.fullmatch(r'B[0-9]{3}',value) is not None or value in GO_RULES)


class ResearchMemory:
    def __init__(self, engine):
        self.engine = engine

    def _active(self, conn, owner_id, role=None):
        query = select(users.c.id).where(users.c.id == owner_id, users.c.active.is_(True),
            users.c.role.in_(['owner', 'researcher']))
        if role is not None:
            query = query.where(users.c.role == role)
        if not conn.execute(query).first():
            raise AccessDenied('Research memory unavailable')

    def search(self, actor, program_id, *, rule_id=None, component=None, limit=50):
        if (not isinstance(program_id, str) or not 1 <= len(program_id) <= 200
                or type(limit) is not int or not 1 <= limit <= 100
                or rule_id is not None and (not _supported_rule(rule_id))
                or component is not None and (not isinstance(component, str) or not 1 <= len(component) <= 2000)):
            raise ValueError('Bounded program and search filters required')
        with self.engine.connect() as conn:
            self._active(conn, actor['id'], actor['role'])
            query = select(records).join(finding_identities, finding_identities.c.record_id == records.c.id).where(
                records.c.owner_id == actor['id'], records.c.program_id == program_id, records.c.kind == 'finding')
            if rule_id is not None:
                query = query.where(records.c.payload['rule_id'].as_string() == rule_id)
            if component is not None:
                query = query.where(records.c.payload['component'].as_string().contains(component, autoescape=True))
            from .source_evidence_retention import record_condition
            query=query.where(record_condition(conn.dialect.name))
            from .source_evidence_retention import readable_record
            return [dict(row) for row in conn.execute(query.order_by(finding_identities.c.last_seen_at.desc(), records.c.id).limit(limit)).mappings()
                if readable_record(conn,row)]

    def related(self, result, finding):
        """Exact identity and bounded same-repository structural candidates.

        A scanner's AST commitment is a structural signal, not proof that two
        observations have the same implementation defect or security impact.
        """
        fingerprint = finding_fingerprint(result, finding)
        with self.engine.connect() as conn:
            self._active(conn, result['owner_id'])
            identifier = conn.execute(select(records.c.id).join(finding_identities,
                finding_identities.c.record_id == records.c.id).where(
                finding_identities.c.fingerprint == fingerprint, records.c.owner_id == result['owner_id'],
                records.c.program_id == result['program_id'], records.c.kind == 'finding',
                self._current_condition(conn,result))).scalar_one_or_none()
            if identifier is not None and result.get('asset_kind')=='retained_source_snapshot':
                from .source_evidence_retention import readable_record
                existing=conn.execute(select(records).where(records.c.id==identifier)).mappings().one()
                if not readable_record(conn,existing):identifier=None
            history = []
            count = 0
            if identifier is not None:
                count = conn.execute(select(func.count()).select_from(finding_observations).where(
                    finding_observations.c.fingerprint == fingerprint,
                    self._observation_condition(conn,result))).scalar_one()
                if result.get('asset_kind')=='retained_source_snapshot':
                    from .source_evidence_retention import readable_observation,_stream
                    count=sum(readable_observation(conn,row) for row in _stream(conn,select(finding_observations).where(
                        finding_observations.c.fingerprint==fingerprint,self._observation_condition(conn,result))))
                history, assessment_history = self._assessments(conn, result, fingerprint, identifier)
            else:
                assessment_history = {'version': 'evidence-linked-assessment-history-v1',
                    'truncated': False, 'integrity_exclusions': 0, 'limit': 5}
            candidates = self._structural_candidates(conn, result, finding, identifier)
            from .advisory_history import related
            advisory = related(conn, result, finding)
            return {'method': 'owner_program_exact_finding_identity', 'prior_finding_id': identifier,
                'prior_observations': count, 'recent_assessments': history,
                'assessment_history': assessment_history,
                'structural_candidates': candidates,
                'advisory_history': advisory,
                'verified_duplicate': False, 'training_truth': False, 'automatic_execution_authorized': False}

    @staticmethod
    def _current_condition(conn,result):
        if result.get('asset_kind')!='retained_source_snapshot':
            return func.coalesce(records.c.payload['asset_kind'].as_string(),'')!='retained_source_snapshot'
        from .source_evidence_retention import record_condition
        return record_condition(conn.dialect.name)

    @staticmethod
    def _observation_condition(conn,result):
        if result.get('asset_kind')!='retained_source_snapshot':
            origin=records.alias('legacy_memory_observation_origin')
            return finding_observations.c.investigation_id.in_(select(origin.c.id).where(
                func.coalesce(origin.c.payload['asset_kind'].as_string(),'')!='retained_source_snapshot'))
        from .source_evidence_retention import observation_condition
        return observation_condition(conn.dialect.name)

    def _assessments(self, conn, result, fingerprint, identifier):
        from .review import DECISIONS
        investigation = records.alias('assessment_investigation')
        rows = list(conn.execute(select(finding_reviews, finding_observations.c.evidence,
            finding_observations.c.fingerprint.label('observation_fingerprint'),
            investigation.c.payload.label('investigation_payload'),
            investigation.c.owner_id.label('source_owner'), investigation.c.program_id.label('source_program'),
            investigation.c.kind.label('source_kind'))
            .outerjoin(finding_observations, finding_observations.c.id == finding_reviews.c.observation_id)
            .outerjoin(investigation, investigation.c.id == finding_observations.c.investigation_id)
            .where(finding_reviews.c.finding_id == identifier)
            .where(self._observation_condition(conn,result))
            .order_by(finding_reviews.c.created_at.desc(), finding_reviews.c.id).limit(6)).mappings())
        history, exclusions = [], 0
        now = int(time.time())
        for row in rows[:5]:
            try:
                payload, evidence, source = row['payload'], row['evidence'], row['investigation_payload']
                if (not isinstance(payload, dict) or set(payload) != {'decision', 'rationale',
                        'duplicate_finding_id', 'assessment_source', 'verification_status', 'automated_validation'}
                        or payload['decision'] not in DECISIONS
                        or payload['assessment_source'] != 'human'
                        or payload['verification_status'] != 'reviewer_assessment'
                        or payload['automated_validation'] is not False
                        or type(payload['rationale']) is not str or not 1 <= len(payload['rationale'].strip()) <= 10000
                        or type(row['created_at']) is not int or not 0 <= row['created_at'] <= now
                        or row['source_owner'] != result['owner_id'] or row['source_program'] != result['program_id']
                        or row['source_kind'] != 'investigation'
                        or not isinstance(source, dict) or not isinstance(evidence, dict)
                        or any(source.get(field) != result[field] for field in ('owner_id', 'program_id', 'asset_id', 'asset_kind'))
                        or row['observation_fingerprint'] != fingerprint
                        or finding_fingerprint(source, evidence) != fingerprint
                        or source.get('source_manifest', {}).get(evidence['component']) != evidence['source_sha256']
                        or not isinstance(source.get('findings'), list) or len(source['findings']) > 1000
                        or not any(isinstance(item, dict) and evidence == dict(item,
                            tool=source['tool'], tool_version=source['tool_version'],
                            policy_reference=source['policy_reference']) for item in source['findings'])):
                    raise ValueError('Assessment evidence lineage differs')
                duplicate = payload['duplicate_finding_id']
                if (payload['decision'] == 'known_duplicate') != bool(duplicate):
                    raise ValueError('Duplicate assessment reference differs')
                if duplicate and (type(duplicate) is not str or re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', duplicate) is None):
                    raise ValueError('Canonical duplicate assessment reference required')
                if duplicate and (duplicate == identifier or not conn.execute(select(records.c.id)
                        .join(finding_identities, finding_identities.c.record_id == records.c.id)
                        .where(records.c.id == duplicate, records.c.owner_id == result['owner_id'],
                            records.c.program_id == result['program_id'], records.c.kind == 'finding')).first()):
                    raise ValueError('Duplicate assessment research boundary differs')
                history.append({'review_id': row['id'], 'observation_id': row['observation_id'],
                    'decision': payload['decision'], 'created_at': row['created_at'],
                    'duplicate_finding_id': duplicate, 'evidence_link_verified': True,
                    'verification_status': 'reviewer_assessment', 'training_truth': False})
            except (ValueError, KeyError, TypeError, AttributeError):
                exclusions += 1
        return history, {'version': 'evidence-linked-assessment-history-v1',
            'truncated': len(rows) > 5, 'integrity_exclusions': exclusions, 'limit': 5}

    def _structural_candidates(self, conn, result, finding, exact_id):
        root = finding.get('root_cause_sha256', '')
        if (result.get('asset_kind') not in {'local_repository','retained_source_snapshot'} or not re.fullmatch(r'[0-9a-f]{64}', root)
                or not _supported_rule(finding.get('rule_id'))
                or finding.get('rule_id') in GO_RULES and result.get('source_language') != 'go'):
            return {'method': 'same_repository_statement_and_rule_v1', 'matches': [],
                'truncated': False, 'limit': 10, 'integrity_exclusions': 0, 'verified_duplicate': False}
        query = select(records, finding_identities.c.fingerprint.label('identity_fingerprint')).join(finding_identities,
            finding_identities.c.record_id == records.c.id).where(
                records.c.owner_id == result['owner_id'], records.c.program_id == result['program_id'],
                records.c.kind == 'finding', records.c.payload['asset_kind'].as_string() == result['asset_kind'],
                records.c.payload['asset_id'].as_string() == result['asset_id'],
                records.c.payload['root_cause_sha256'].as_string() == root,
                records.c.payload['rule_id'].as_string() == finding['rule_id'])
        query=query.where(self._current_condition(conn,result))
        if exact_id is not None:
            query = query.where(records.c.id != exact_id)
        rows = list(conn.execute(query.order_by(finding_identities.c.last_seen_at.desc(),
            records.c.id).limit(11)).mappings())
        matches = []
        exclusions = 0
        for row in rows[:10]:
            if result.get('asset_kind')=='retained_source_snapshot':
                from .source_evidence_retention import readable_record
                if not readable_record(conn,row):
                    exclusions+=1;continue
            payload = row['payload']
            # A corrupt stored identity is not evidence for a match.
            if (not isinstance(payload.get('component'), str) or not 1 <= len(payload['component']) <= 2000
                    or payload.get('fingerprint') != finding_fingerprint(result, payload)
                    or payload['fingerprint'] != row['identity_fingerprint']
                    or not re.fullmatch(r'[0-9a-f]{64}', payload.get('source_sha256', ''))):
                exclusions += 1
                continue
            match={'finding_id': row['id'],
                'rule_id': payload['rule_id'], 'category': payload.get('category'),
                'source_sha256': payload['source_sha256'], 'statement_sha256': root,
                'same_component': payload['component'] == finding['component'],
                'same_category': payload.get('category') == finding.get('category'),
                'same_source_snapshot': payload['source_sha256'] == finding['source_sha256'],
                'verification_status': 'structural_similarity_requires_context_review',
                'verified_duplicate': False, 'training_truth': False}
            if result.get('asset_kind')=='retained_source_snapshot':
                match['component_sha256']=hashlib.sha256(payload['component'].encode()).hexdigest()
            else:match['component']=payload['component']
            matches.append(match)
        return {'method': 'same_repository_statement_and_rule_v1', 'matches': matches,
            'truncated': len(rows) > 10, 'limit': 10, 'integrity_exclusions': exclusions,
            'verified_duplicate': False}
