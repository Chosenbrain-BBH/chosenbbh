"""Offline advisory evaluation; no inference, training, or production promotion."""
import hashlib
import json
import time
import uuid
from sqlalchemy import select
from .accounts import AccessDenied, audit
from .database import advisory_evaluations, records, users
from .persistence import conflict_insert
from .reasoning import build_request, parse_advice

VERSION = 'reviewed-advisory-replay-v2'
DISPOSITIONS = {'suspected', 'insufficient_evidence', 'possible_false_positive', 'possible_duplicate'}


def _measurements(assessment):
    """Only production-shaped advisory metadata; never infer missing telemetry."""
    if (not isinstance(assessment, dict)
            or assessment.get('interpretation_status') != 'unverified_model_hypothesis'
            or any(assessment.get(field) is not False for field in
                ('validation_performed', 'report_eligible', 'automatic_execution_authorized', 'training_truth'))):
        return None
    identity = {}
    for field, bound in [('provider', 100), ('model', 200), ('version', 200)]:
        value = assessment.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > bound:
            return None
        identity[field] = value
    usage = assessment.get('usage')
    latency = assessment.get('latency_ms')
    if (not isinstance(usage, dict) or usage.get('verification') != 'provider_reported'
            or type(latency) is not int or not 0 <= latency <= 30000):
        return None
    for field, bound in [('input_tokens', 20000), ('output_tokens', 2000)]:
        value = usage.get(field)
        if type(value) is not int or not 0 <= value <= bound:
            return None
    return dict(identity, latency_ms=latency, input_tokens=usage['input_tokens'], output_tokens=usage['output_tokens'])


def evaluate_investigation(result, benchmark):
    """Score stored advice against explicit reviewed expectations.

    Caller must obtain the investigation through its existing access controls.
    Expectations are assessments, never verified vulnerability/training labels.
    Missing observations and malformed advice count as failures, not exclusions.
    This measures disposition agreement and contract compliance, not prose quality.
    """
    if (not isinstance(benchmark, dict) or set(benchmark) != {'version', 'review_reference', 'cases'}
            or type(benchmark['version']) is not int or benchmark['version'] != 1
            or not isinstance(benchmark['review_reference'], str)
            or not 1 <= len(benchmark['review_reference']) <= 500 or not benchmark['review_reference'].strip()
            or not isinstance(benchmark['cases'], list) or not 1 <= len(benchmark['cases']) <= 200):
        raise ValueError('Explicit bounded reviewed benchmark required')
    expected = {}
    for case in benchmark['cases']:
        if (not isinstance(case, dict) or set(case) != {'request_sha256', 'disposition'}
                or not isinstance(case['request_sha256'], str) or len(case['request_sha256']) != 64
                or any(c not in '0123456789abcdef' for c in case['request_sha256'])
                or not isinstance(case['disposition'], str) or case['disposition'] not in DISPOSITIONS
                or case['request_sha256'] in expected):
            raise ValueError('Unique exact request expectations required')
        expected[case['request_sha256']] = case['disposition']
    if not isinstance(result, dict):
        raise ValueError('Bounded investigation required')
    findings = result.get('findings')
    if not isinstance(findings, list) or len(findings) > 1000:
        raise ValueError('Bounded investigation required')
    observations = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError('Invalid observation')
        request, evidence_id, _ = build_request(result, finding)
        if request.request_sha256 in observations:
            raise ValueError('Ambiguous duplicate observation')
        observations[request.request_sha256] = (finding, evidence_id)
    outcomes = []
    measurements = []
    confusion = {label: {actual: 0 for actual in sorted(DISPOSITIONS)} for label in sorted(DISPOSITIONS)}
    for digest, wanted in expected.items():
        outcome = {'request_sha256': digest, 'expected': wanted, 'actual': None,
                   'status': 'missing_observation', 'agreement': False}
        if digest in observations:
            finding, evidence_id = observations[digest]
            assessment = finding.get('model_assessment')
            outcome['status'] = 'missing_advice'
            if assessment is not None:
                outcome['status'] = 'invalid_advice'
                try:
                    if not isinstance(assessment, dict) or assessment.get('request_sha256') != digest:
                        raise ValueError('Advice binding differs')
                    advice = parse_advice(json.dumps(assessment['advice'], allow_nan=False), evidence_id)
                    outcome.update(actual=advice['disposition'], status='scored',
                                   agreement=advice['disposition'] == wanted)
                    confusion[wanted][advice['disposition']] += 1
                    measurement = _measurements(assessment)
                    if measurement is not None:
                        measurements.append(measurement)
                except (ValueError, TypeError, KeyError, RecursionError):
                    pass
        outcomes.append(outcome)
    total = len(outcomes)
    matched = sum(item['agreement'] for item in outcomes)
    canonical = json.dumps(benchmark, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    identities = sorted({(item['provider'], item['model'], item['version']) for item in measurements})
    telemetry = {'measured_cases': len(measurements), 'missing_cases': total - len(measurements),
        'complete_coverage': len(measurements) == total,
        'identities': [dict(provider=p, model=m, advisory_version=v) for p, m, v in identities],
        'identity_verification': 'stored_adapter_metadata_not_independent_provider_attestation',
        'mean_latency_ms': sum(item['latency_ms'] for item in measurements) / len(measurements) if measurements else None,
        'input_tokens': sum(item['input_tokens'] for item in measurements) if measurements else None,
        'output_tokens': sum(item['output_tokens'] for item in measurements) if measurements else None,
        'usage_verification': 'provider_reported', 'scope': 'scored_stored_advice_only_excludes_failed_attempts',
        'invoice_reconciled_cost': None, 'cost_comparison_available': False}
    return {'evaluation_version': VERSION, 'benchmark_sha256': hashlib.sha256(canonical).hexdigest(),
            'label_status': 'reviewed_expectations_not_verified_training_truth',
            'total_cases': total, 'scored_cases': sum(item['status'] == 'scored' for item in outcomes),
            'agreed_cases': matched, 'agreement_rate': matched / total,
            'unbenchmarked_observations': len(set(observations) - set(expected)),
            'confusion': confusion, 'outcomes': outcomes, 'production_change_authorized': False,
            'real_model_accuracy_established': False, 'telemetry': telemetry}


class EvaluationHistory:
    """Immutable owner-only results; benchmark references remain human assertions."""
    def __init__(self, engine):
        self.engine = engine

    def _active(self, conn, actor):
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.role == actor['role'], users.c.active.is_(True),
                users.c.role != 'reviewer')).first():
            raise AccessDenied('Evaluation unavailable')

    def save(self, actor, investigation_id, benchmark, request_key):
        if not isinstance(request_key, str) or not 1 <= len(request_key) <= 200:
            raise ValueError('Evaluation request key required')
        with self.engine.begin() as conn:
            self._active(conn, actor)
            record = conn.execute(select(records).where(records.c.id == investigation_id,
                records.c.owner_id == actor['id'], records.c.kind == 'investigation')).mappings().first()
            if not record:
                raise AccessDenied('Evaluation unavailable')
            source = record['payload']
            if (not isinstance(source, dict) or source.get('owner_id') != actor['id']
                    or source.get('program_id') != record['program_id']):
                raise ValueError('Investigation scope differs')
            score = evaluate_investigation(source, benchmark)
            digest = hashlib.sha256(json.dumps([investigation_id, source, benchmark],
                sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()
            identifier = str(uuid.uuid4())
            inserted = conn.execute(conflict_insert(conn, advisory_evaluations).values(
                id=identifier, owner_id=actor['id'], program_id=record['program_id'],
                investigation_id=investigation_id, request_key=request_key, input_sha256=digest,
                benchmark=benchmark, result=score, created_at=int(time.time())).on_conflict_do_nothing(
                    index_elements=['owner_id', 'request_key']).returning(advisory_evaluations.c.id)).scalar_one_or_none()
            row = conn.execute(select(advisory_evaluations).where(
                advisory_evaluations.c.owner_id == actor['id'],
                advisory_evaluations.c.request_key == request_key)).mappings().one()
            if row['input_sha256'] != digest:
                raise ValueError('Evaluation request key already used for different input')
            if inserted:
                audit(conn, actor['id'], 'advisory_evaluation_saved', inserted)
            return dict(row)

    def history(self, actor, investigation_id):
        with self.engine.connect() as conn:
            self._active(conn, actor)
            return [dict(row) for row in conn.execute(select(advisory_evaluations).where(
                advisory_evaluations.c.owner_id == actor['id'],
                advisory_evaluations.c.investigation_id == investigation_id).order_by(
                advisory_evaluations.c.created_at.desc(), advisory_evaluations.c.id).limit(200)).mappings()]

    def _verified_result(self, conn, actor, row):
        """Recompute comparisons from current owned source; history remains historical."""
        source = conn.execute(select(records).where(
            records.c.id == row['investigation_id'], records.c.owner_id == actor['id'],
            records.c.kind == 'investigation', records.c.program_id == row['program_id']
        )).mappings().first()
        if not source:
            raise ValueError('Evaluation source unavailable or changed')
        payload = source['payload']
        if (not isinstance(payload, dict) or payload.get('owner_id') != actor['id']
                or payload.get('program_id') != row['program_id']):
            raise ValueError('Evaluation source scope differs')
        try:
            encoded = json.dumps([row['investigation_id'], payload, row['benchmark']],
                sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
            expected = evaluate_investigation(payload, row['benchmark'])
            canonical = lambda value: json.dumps(value, sort_keys=True,
                separators=(',', ':'), allow_nan=False)
            consistent = (hashlib.sha256(encoded).hexdigest() == row['input_sha256']
                and canonical(row['result']) == canonical(expected))
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            raise ValueError('Evaluation provenance unavailable or incompatible') from exc
        if not consistent:
            raise ValueError('Evaluation source or saved result differs')
        return expected

    def compare(self, actor, baseline_id, candidate_id):
        with self.engine.connect() as conn:
            self._active(conn, actor)
            rows = {row['id']: row for row in conn.execute(select(advisory_evaluations).where(
                advisory_evaluations.c.owner_id == actor['id'],
                advisory_evaluations.c.id.in_([baseline_id, candidate_id]))).mappings()}
            if baseline_id not in rows or candidate_id not in rows:
                raise AccessDenied('Evaluation unavailable')
            baseline, candidate = rows[baseline_id], rows[candidate_id]
            self._verified_result(conn, actor, baseline)
            self._verified_result(conn, actor, candidate)
            if (baseline['program_id'] != candidate['program_id']
                    or baseline['result']['benchmark_sha256'] != candidate['result']['benchmark_sha256']
                    or baseline['result']['evaluation_version'] != candidate['result']['evaluation_version']):
                raise ValueError('Comparison requires identical benchmark, program and evaluator')
            left = baseline['result'].get('telemetry', {})
            right = candidate['result'].get('telemetry', {})
            comparable = (left.get('complete_coverage') is True and right.get('complete_coverage') is True
                and len(left.get('identities', [])) == 1 and len(right.get('identities', [])) == 1)
            return {'baseline_id': baseline_id, 'candidate_id': candidate_id,
                'agreement_rate_delta': candidate['result']['agreement_rate'] - baseline['result']['agreement_rate'],
                'scored_cases_delta': candidate['result']['scored_cases'] - baseline['result']['scored_cases'],
                'baseline_telemetry': left, 'candidate_telemetry': right,
                'telemetry_comparable': comparable,
                'mean_latency_ms_delta': right['mean_latency_ms'] - left['mean_latency_ms'] if comparable else None,
                'input_tokens_delta': right['input_tokens'] - left['input_tokens'] if comparable else None,
                'output_tokens_delta': right['output_tokens'] - left['output_tokens'] if comparable else None,
                'cost_comparison_available': False,
                'production_change_authorized': False, 'verified_learning': False}
