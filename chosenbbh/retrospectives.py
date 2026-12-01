"""Deterministic evidence retrospectives, never model/human training labels."""
import hashlib
import json
import time
import uuid
import re
from sqlalchemy import select, insert
from .database import (records, research_jobs, repository_authorizations,
    validation_jobs, validation_authorizations)
from .memory import ResearchMemory
from .finding_changes import snapshot_occurrences
from .retrospective_feedback import observation_commitments, feedback

VERSION = 'investigation-evidence-retrospective-v1'

# These describe persisted worker outcomes, never exception text or root causes.
FAILURE_CATEGORIES = frozenset({'scanner_failure', 'worker_failure',
    'model_assisted_failure', 'transport_failure', 'validation_failure',
    'lease_expired', 'attempt_limit', 'model_attempt_requires_review',
    'authorization_unavailable', 'worker_shutdown'})


def _snapshot(investigation_id, result):
    """One deterministic projection for publication and source revalidation."""
    if result.get('scan_outcome') in {'scanned', 'unchanged'}:
        findings = result['findings']
        if any(finding['status'] != 'suspected' for finding in findings):
            raise ValueError('Static observations cannot establish validation')
        metrics = {'static_observations': len(findings), 'controlled_read_reproductions': 0,
            'static_cache_outcome': result['scan_outcome'], 'controlled_read_outcome': None}
        gaps = sorted({gap for finding in findings for gap in finding.get('validation', {}).get('missing_evidence', [])})
        method = 'local_static_analysis'
    elif result.get('method') == 'controlled_cross_account_read':
        metrics = {'static_observations': 0,
            'controlled_read_reproductions': int(result['outcome'] == 'reproduced_cross_account_read'),
            'static_cache_outcome': None, 'controlled_read_outcome': result['outcome']}
        gaps = ['owner_context_review', 'implementation_root_cause', 'program_reporting_permission', 'duplicate_review']
        method = result['method']
    else:
        metrics = {'static_observations': None, 'controlled_read_reproductions': None,
            'static_cache_outcome': None, 'controlled_read_outcome': None}
        gaps = ['investigation_method_provenance']
        method = 'recorded_investigation_unspecified'
    return {'type': 'investigation_retrospective', 'version': VERSION,
        'investigation_id': investigation_id, 'method': method,
        'source_sha256': hashlib.sha256(json.dumps(result, sort_keys=True, allow_nan=False).encode()).hexdigest(),
        'metrics': metrics, 'missing_evidence': gaps,
        'questions': {'opportunity_worthwhile': None, 'method_appropriate': None,
            'false_positive_rate': None, 'original_finding': None, 'report_accepted': None,
            'verified_financial_return': None},
        'next_review': 'review_missing_evidence_and_verified_outcomes_before_strategy_changes',
        'verification_status': 'persisted_operational_evidence_not_verified_security_or_platform_outcome',
        'training_truth': False, 'automatic_strategy_change_authorized': False}


def save_retrospective(conn, investigation_id, result):
    """Called inside the same transaction as successful investigation publication."""
    source = conn.execute(select(records).where(records.c.id == investigation_id,
        records.c.kind == 'investigation')).mappings().one()
    if (source['payload'] != result or source['owner_id'] != result['owner_id']
            or source['program_id'] != result['program_id']):
        raise ValueError('Retrospective requires exact persisted evidence')
    payload = _snapshot(investigation_id, result)
    identifier = str(uuid.uuid5(uuid.NAMESPACE_URL, VERSION + ':' + investigation_id))
    existing = conn.execute(select(records.c.payload).where(records.c.id == identifier)).scalar_one_or_none()
    if existing is not None:
        if existing != payload:
            raise ValueError('Retrospective evidence changed')
        return identifier
    conn.execute(insert(records).values(id=identifier, owner_id=source['owner_id'],
        program_id=source['program_id'], kind='evolution', payload=payload, created_at=int(time.time())))
    return identifier


def _queue_coverage(conn, owner_id, program_id, limit):
    """Independent latest-job samples; counters are not dispatch/cost truth."""
    summaries = []
    states = {'queued', 'running', 'committing', 'paused', 'blocked',
        'cancelled', 'failed', 'succeeded'}
    for name, jobs, approvals in (
            ('repository_research', research_jobs, repository_authorizations),
            ('controlled_validation', validation_jobs, validation_authorizations)):
        columns = [jobs.c.id, jobs.c.state, jobs.c.attempts, jobs.c.error_code]
        if jobs is validation_jobs:
            columns.append(jobs.c.requests_reserved)
        rows = list(conn.execute(select(*columns)
            .select_from(jobs.join(approvals, jobs.c.authorization_id == approvals.c.id))
            .where(jobs.c.owner_id == owner_id, approvals.c.owner_id == owner_id,
                approvals.c.program_id == program_id)
            .order_by(jobs.c.created_at.desc(), jobs.c.id).limit(limit + 1)).mappings())
        truncated = len(rows) > limit
        sample = rows[:limit]
        counts = {state: 0 for state in sorted(states)}
        sources, excluded, attempts, reserved = [], 0, 0, 0
        failure_counts = {}
        unclassified_failures = 0
        for row in sample:
            if (row['state'] not in states or type(row['attempts']) is not int
                    or not 0 <= row['attempts'] <= 3
                    or jobs is validation_jobs and (type(row['requests_reserved']) is not int
                        or not 0 <= row['requests_reserved'] <= 4)):
                excluded += 1
                continue
            counts[row['state']] += 1
            attempts += row['attempts']
            if jobs is validation_jobs:
                reserved += row['requests_reserved']
            if row['state'] == 'failed':
                code = row['error_code']
                if type(code) is str and code in FAILURE_CATEGORIES:
                    failure_counts[code] = failure_counts.get(code, 0) + 1
                else:
                    unclassified_failures += 1
            # Preserve the public source contract; raw error strings stay private.
            sources.append({key: value for key, value in row.items() if key != 'error_code'})
        summaries.append({'queue': name, 'sampled_jobs': len(sample),
            'excluded_jobs': excluded, 'history_truncated': truncated,
            'recorded_failure_categories': dict(sorted(failure_counts.items())),
            'unclassified_failed_jobs': unclassified_failures,
            'failure_category_basis': 'stored_terminal_job_codes_not_verified_root_causes',
            'sample_complete': not truncated and not excluded,
            'state_counts': counts, 'recorded_attempt_counter_sum': attempts,
            'request_reservations_total': reserved if jobs is validation_jobs else None,
            'request_reservation_basis': 'reserved_before_transport_not_completed_requests'
                if jobs is validation_jobs else 'not_available_for_repository_queue',
            'sources': sources, 'cohort': 'independent_latest_jobs_by_creation',
            'counter_basis': 'stored_queue_counters_not_exact_dispatches_or_costs',
            'security_success_rate': None, 'verified_learning': False})
    return summaries


class Retrospectives:
    def __init__(self, engine):
        self.engine = engine

    def history(self, actor, program_id, limit=50):
        if not isinstance(program_id, str) or not 1 <= len(program_id) <= 200 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded program history required')
        with self.engine.connect() as conn:
            ResearchMemory(self.engine)._active(conn, actor['id'], actor['role'])
            return [dict(row) for row in conn.execute(select(records).where(
                records.c.owner_id == actor['id'], records.c.program_id == program_id,
                records.c.kind == 'evolution', records.c.payload['type'].as_string() == 'investigation_retrospective')
                .order_by(records.c.created_at.desc(), records.c.id).limit(limit)).mappings()]

    def strategy_review(self, actor, program_id, limit=200):
        """Bounded descriptive evidence, not an autonomous optimization decision."""
        if not isinstance(program_id, str) or not 1 <= len(program_id) <= 200 or type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('Bounded program review required')
        with self.engine.connect() as conn:
            ResearchMemory(self.engine)._active(conn, actor['id'], actor['role'])
            rows = list(conn.execute(select(records.c.id, records.c.payload).where(
                records.c.owner_id == actor['id'], records.c.program_id == program_id,
                records.c.kind == 'evolution', records.c.payload['type'].as_string() == 'investigation_retrospective')
                .order_by(records.c.created_at.desc(), records.c.id).limit(limit + 1)).mappings())
            queue_coverage = _queue_coverage(conn, actor['id'], program_id, limit)
            identifiers = sorted({row['payload'].get('investigation_id') for row in rows[:limit]
                if isinstance(row['payload'].get('investigation_id'), str)
                and len(row['payload']['investigation_id']) == 36})
            investigations = {}
            scanner_snapshots = {}
            commitments = {}
            # Source investigations can be large: retain their projections,
            # not all raw payloads, and fetch only 25 source rows at a time.
            for offset in range(0, len(identifiers), 25):
                for source in conn.execute(select(records).where(records.c.owner_id == actor['id'],
                        records.c.program_id == program_id, records.c.kind == 'investigation',
                        records.c.id.in_(identifiers[offset:offset + 25]))).mappings():
                    try:
                        if (source['payload']['owner_id'] == actor['id']
                                and source['payload']['program_id'] == program_id):
                            investigations[source['id']] = _snapshot(source['id'], source['payload'])
                            try:
                                commitments[source['id']] = observation_commitments(source['payload'])
                            except (ValueError, KeyError, TypeError, AttributeError):
                                commitments[source['id']] = None
                            try:
                                scanner_snapshots[source['id']] = snapshot_occurrences(source['payload'])
                            except (ValueError, KeyError, TypeError, AttributeError):
                                scanner_snapshots[source['id']] = None
                    except (ValueError, KeyError, TypeError, AttributeError):
                        continue
        truncated = len(rows) > limit
        rows = rows[:limit]
        methods, excluded, sources = {}, 0, []
        for row in rows:
            payload = row['payload']
            reference = payload.get('investigation_id')
            snapshot = investigations.get(reference) if isinstance(reference, str) else None
            consistent = (snapshot is not None
                and row['id'] == str(uuid.uuid5(uuid.NAMESPACE_URL, VERSION + ':' + reference))
                and payload == snapshot)
            if not consistent:
                excluded += 1
                continue
            method, metrics = payload.get('method'), payload.get('metrics')
            gaps = payload.get('missing_evidence')
            if (payload.get('version') != VERSION or not isinstance(metrics, dict) or not isinstance(method, str)
                    or set(metrics) != {'static_observations', 'controlled_read_reproductions', 'static_cache_outcome', 'controlled_read_outcome'}
                    or method not in {'local_static_analysis', 'controlled_cross_account_read', 'recorded_investigation_unspecified'}
                    or not isinstance(gaps, list) or len(gaps) > 100
                    or any(not isinstance(gap, str) or not 1 <= len(gap) <= 200 for gap in gaps)
                    or not isinstance(payload.get('investigation_id'), str) or len(payload['investigation_id']) != 36
                    or not isinstance(payload.get('source_sha256'), str) or not re.fullmatch(r'[0-9a-f]{64}', payload['source_sha256'])
                    or payload.get('training_truth') is not False
                    or payload.get('automatic_strategy_change_authorized') is not False):
                excluded += 1
                continue
            outcome = metrics.get('controlled_read_outcome')
            if (method == 'local_static_analysis' and (not isinstance(metrics.get('static_cache_outcome'), str)
                    or metrics.get('static_cache_outcome') not in {'scanned', 'unchanged'}
                    or type(metrics.get('static_observations')) is not int
                    or outcome is not None or metrics.get('controlled_read_reproductions') != 0)
                    or method == 'controlled_cross_account_read' and (not isinstance(outcome, str)
                    or outcome not in {'reproduced_cross_account_read', 'not_reproduced', 'inconclusive_control_baseline',
                        'inconclusive_anonymous_control', 'inconclusive_cross_account_response'}
                    or metrics.get('controlled_read_reproductions') != int(outcome == 'reproduced_cross_account_read')
                    or metrics.get('static_observations') != 0)
                    or method == 'recorded_investigation_unspecified' and any(value is not None for value in metrics.values())):
                excluded += 1
                continue
            for field, bound in [('static_observations', 1000), ('controlled_read_reproductions', 1)]:
                value = metrics.get(field)
                if value is not None and (type(value) is not int or not 0 <= value <= bound):
                    break
            else:
                sources.append({'retrospective_id': row['id'], 'investigation_id': payload['investigation_id'],
                    'source_sha256': payload['source_sha256']})
                group = methods.setdefault(method, {'method': method, 'investigations': 0,
                    'static_observations': 0, 'cache_hits': 0, 'controlled_read_reproductions': 0,
                    'not_reproduced_reads': 0, 'inconclusive_reads': 0, 'missing_metric_records': 0,
                    'scanner_snapshot_occurrences': 0, 'scanner_snapshot_records': 0,
                    'missing_scanner_snapshot_records': 0, 'fresh_static_scans_with_snapshot': 0,
                    'clean_static_scans': 0,
                    'evidence_gap_frequencies': {}})
                group['investigations'] += 1
                if metrics.get('static_observations') is None or metrics.get('controlled_read_reproductions') is None:
                    group['missing_metric_records'] += 1
                group['static_observations'] += metrics.get('static_observations') or 0
                group['controlled_read_reproductions'] += metrics.get('controlled_read_reproductions') or 0
                group['cache_hits'] += int(metrics.get('static_cache_outcome') == 'unchanged')
                if method == 'local_static_analysis':
                    count = scanner_snapshots.get(reference)
                    if count is None:
                        group['missing_scanner_snapshot_records'] += 1
                    else:
                        group['scanner_snapshot_records'] += 1
                        group['scanner_snapshot_occurrences'] += count
                        fresh = metrics['static_cache_outcome'] == 'scanned'
                        group['fresh_static_scans_with_snapshot'] += int(fresh)
                        group['clean_static_scans'] += int(fresh and count == 0)
                outcome = metrics.get('controlled_read_outcome')
                group['not_reproduced_reads'] += int(outcome == 'not_reproduced')
                group['inconclusive_reads'] += int(isinstance(outcome, str) and outcome.startswith('inconclusive_'))
                for gap in set(gaps):
                    if isinstance(gap, str) and 1 <= len(gap) <= 200:
                        frequencies = group['evidence_gap_frequencies']
                        frequencies[gap] = frequencies.get(gap, 0) + 1
                continue
            excluded += 1
        with self.engine.connect() as conn:
            ResearchMemory(self.engine)._active(conn, actor['id'], actor['role'])
            from .operating_costs import snapshot as cost_snapshot
            costs=cost_snapshot(conn,actor['id'],program_id)
            accepted = {row['investigation_id'] for row in sources}
            owner_feedback = feedback(conn, actor['id'], program_id,
                {identifier: commitments[identifier] or {} for identifier in accepted})
            owner_feedback['unavailable_investigation_projections'] = sum(
                commitments[identifier] is None for identifier in accepted)
            owner_feedback.update(cohort='accepted_retrospective_investigations',
                investigation_history_truncated=truncated, excluded_retrospectives=excluded)
            owner_feedback['sample_integrity_complete'] &= not (
                owner_feedback['unavailable_investigation_projections'] or truncated or excluded)
        suggestions = []
        if not costs['projection_complete']:
            suggestions.append({'code':'review_cost_integrity_and_coverage',
                'basis':'bounded_or_inconsistent_program_reservation_history',
                'action':'resolve_cost_history_before_interpreting_operating_costs'})
        elif costs['started_unsettled_maximum_microunits']:
            suggestions.append({'code':'review_unsettled_operating_costs',
                'basis':'started_reservations_without_recorded_settlement',
                'action':'reconcile_uncertain_usage_before_interpreting_research_costs'})
        if any(row['state_counts']['failed'] for row in queue_coverage):
            suggestions.append({'code': 'review_failed_job_reliability',
                'basis': 'recorded_failed_jobs_in_independent_bounded_queue_samples',
                'action': 'inspect_operational_failures_before_interpreting_published_evidence_yield'})
        for queue in queue_coverage:
            recurring = {code: count for code, count in queue['recorded_failure_categories'].items() if count >= 2}
            if recurring:
                suggestions.append({'code': 'review_recurring_operational_failures',
                    'queue': queue['queue'], 'recorded_failure_categories': recurring,
                    'cohort_complete': queue['sample_complete'],
                    'basis': 'at_least_two_terminal_jobs_with_same_known_code_in_bounded_queue_sample',
                    'action': 'inspect_failure_evidence_and_prepare_tested_engineering_proposal_before_changes'})
        if excluded or truncated:
            suggestions.append({'code': 'review_history_integrity_and_coverage',
                'basis': 'excluded_or_truncated_investigation_history',
                'action': 'resolve_source_integrity_and_sample_coverage_before_strategy_changes'})
        if 'recorded_investigation_unspecified' in methods:
            methods['recorded_investigation_unspecified']['static_observations'] = None
            methods['recorded_investigation_unspecified']['controlled_read_reproductions'] = None
        for group in methods.values():
            if group['method'] != 'local_static_analysis':
                for field in ('scanner_snapshot_occurrences', 'scanner_snapshot_records',
                        'missing_scanner_snapshot_records', 'fresh_static_scans_with_snapshot', 'clean_static_scans'):
                    group[field] = None
            elif group['scanner_snapshot_records'] == 0:
                group['scanner_snapshot_occurrences'] = None
        static = methods.get('local_static_analysis', {})
        if static.get('fresh_static_scans_with_snapshot', 0) >= 3 and static.get('static_observations', 0) > 0:
            suggestions.append({'code': 'review_static_evidence_gaps',
                'basis': 'multiple_static_investigations_with_unvalidated_observations',
                'action': 'review_context_and_missing_proof_before_proposing_further_method_allocation'})
        controlled = methods.get('controlled_cross_account_read', {})
        if controlled.get('inconclusive_reads', 0) >= 3:
            suggestions.append({'code': 'review_control_quality', 'basis': 'multiple_inconclusive_controlled_read_results',
                'action': 'review_test_controls_before_proposing_additional_authorized_reads'})
        if not owner_feedback['sample_integrity_complete']:
            suggestions.append({'code': 'review_feedback_integrity_and_coverage',
                'basis': 'incomplete_or_ambiguous_evidence_bound_owner_assessments',
                'action': 'resolve_feedback_provenance_before_interpreting_review_trends'})
        elif owner_feedback['decision_counts']['false_positive']:
            suggestions.append({'code': 'review_owner_false_positive_assessments',
                'basis': 'owner_assessments_bound_to_original_investigation_observations',
                'action': 'inspect_assessed_root_causes_and_controls_before_repeating_the_method'})
        return {'version': 'operational-strategy-review-v5', 'owner_feedback': owner_feedback,
            'operating_cost_observations':costs,
            'queue_coverage': queue_coverage, 'sampled_retrospectives': len(rows),
            'excluded_retrospectives': excluded, 'history_truncated': truncated,
            'source_integrity_enforced': True, 'sample_integrity_complete': owner_feedback['sample_integrity_complete'],
            'methods': [methods[key] for key in sorted(methods)], 'sources': sources,
            'recommendations': suggestions, 'verification_status': 'descriptive_operational_evidence',
            'method_ranking': None, 'false_positive_reduction': None, 'duplicate_accuracy': None,
            'report_acceptance_rate': None, 'cost_per_validated_finding': None, 'net_realized_profit': None,
            'automatic_strategy_change_authorized': False, 'verified_learning': False}
