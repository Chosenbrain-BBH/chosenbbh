"""Owner-only operational learning/update history; no quality or release claims."""
import re
import time
from sqlalchemy import exists, select
from .database import (records, research_jobs, software_proposals, software_development_attempts,
    software_inspections, software_execution_approvals, software_execution_attempts)
from .source_provenance import legacy_source_condition, retained_sources
from .discovery_access import _now_ms


def summary(engine, actor, runtime_history=None):
    result = {'version': 1, 'investigations': [], 'software_changes': [], 'truncated': False,
        'model_accuracy_improvement_verified': False, 'software_release_verification': 'unavailable'}
    if actor['role'] == 'reviewer':
        return result
    if runtime_history is not None and actor['role'] == 'owner':
        result['operator_runtime_history'] = runtime_history.history(actor)
    with engine.connect() as conn:
        if actor['role'] == 'owner':
            from .failure_sources import verify_source
            from .accounts import AccessDenied
            from .activity import snapshot
            failure_rows = list(conn.execute(select(records).where(
                records.c.owner_id == actor['id'], records.c.kind == 'evolution',
                records.c.payload['type'].as_string() == 'operational_failure_retrospective')
                .order_by(records.c.created_at.desc(), records.c.id.desc()).limit(11)).mappings())
            failures, excluded = [], 0
            for row in failure_rows[:10]:
                try:
                    verify_source(conn, actor, row)
                except (AccessDenied, ValueError):
                    excluded += 1
                    continue
                payload = row['payload']
                failures.append({'source_id': row['id'], 'program_id': row['program_id'],
                    'queue': payload['queue'], 'failure_category': payload['failure_category'],
                    'distinct_failed_jobs': payload['distinct_failed_jobs'],
                    'recorded_at': row['created_at'], 'root_cause_verified': False})
            result['failure_review'] = {'version': 1, 'sources': failures,
                'excluded_sources': excluded, 'history_truncated': len(failure_rows) > 10,
                'worker_observation': snapshot(conn, int(time.time()))['processes']['failure_review_worker']['status'],
                'worker_basis': 'shared_daemon_heartbeat_not_owned_review_completion',
                'engineering_improvement_verified': False, 'production_change_authorized': False}
        sources = list(conn.execute(select(records).where(
            records.c.owner_id == actor['id'], records.c.kind == 'investigation',
            legacy_source_condition(), exists(select(research_jobs.c.id).where(
                research_jobs.c.result_record_id == records.c.id,
                research_jobs.c.owner_id == actor['id'], research_jobs.c.state == 'succeeded')),
            records.c.payload['scan_outcome'].as_string().in_(['scanned', 'unchanged']))
            .order_by(records.c.created_at.desc(), records.c.id.desc()).limit(11)).mappings())
        # The new queue has no research_jobs row. Reuse its current retained
        # provenance/expiry gate rather than treating permanent retrospective
        # records or a forged legacy-job link as source authority. Read each
        # family within its own bound; display at most ten distinct sources.
        current = retained_sources(conn, actor['id'], limit=11)
        distinct = {row['id']: row for row in sources + current}
        sources = sorted(distinct.values(), key=lambda row: (row['created_at'], row['id']), reverse=True)
        proposals = list(conn.execute(select(software_proposals.c.id, software_proposals.c.payload,
            software_proposals.c.created_at, software_development_attempts.c.state)
            .outerjoin(software_development_attempts,
                software_development_attempts.c.proposal_id == software_proposals.c.id)
            .where(software_proposals.c.owner_id == actor['id'])
            .order_by(software_proposals.c.created_at.desc(), software_proposals.c.id.desc())
            .limit(11)).mappings())
    histories = {}
    with engine.connect() as conn:
        for proposal in proposals[:10]:
            inspections = list(conn.execute(select(software_inspections.c.id,
                software_inspections.c.state, software_inspections.c.created_at,
                software_inspections.c.finished_at).where(
                software_inspections.c.owner_id == actor['id'],
                software_inspections.c.proposal_id == proposal['id'])
                .order_by(software_inspections.c.created_at.desc(), software_inspections.c.id.desc())
                .limit(6)).mappings())
            executions = list(conn.execute(select(software_execution_attempts.c.id,
                software_execution_attempts.c.state, software_execution_attempts.c.created_at,
                software_execution_attempts.c.finished_at).join(software_execution_approvals,
                software_execution_attempts.c.approval_id == software_execution_approvals.c.id)
                .where(software_execution_attempts.c.owner_id == actor['id'],
                    software_execution_approvals.c.owner_id == actor['id'],
                    software_execution_approvals.c.proposal_id == proposal['id'])
                .order_by(software_execution_attempts.c.created_at.desc(), software_execution_attempts.c.id.desc())
                .limit(6)).mappings())
            histories[proposal['id']] = {'inspection_history': [dict(row) for row in inspections[:5]],
                'execution_history': [dict(row) for row in executions[:5]],
                'check_history_truncated': len(inspections) > 5 or len(executions) > 5}
    # Both source families were already bounded independently. Keep those
    # candidate summaries until the final retention fence, so an expiring
    # recent source cannot displace an otherwise visible older investigation.
    for row in sources:
        findings = row['payload'].get('findings')
        if not isinstance(findings, list) or len(findings) > 1000:
            continue
        item = {'record_id': row['id'], 'recorded_at': row['created_at'],
            'scan_outcome': row['payload']['scan_outcome'],
            'source_observations': len(findings), 'observations_with_advice_gaps': 0,
            'proposed_evidence_questions': 0, 'prior_advice_reviews': 0,
            'history_holds': 0, 'excluded_plans': 0, 'training_truth': False,
            'prior_assessment_reviews': 0, 'prior_assessment_questions': 0}
        for finding in findings:
            plan = finding.get('research_plan') if isinstance(finding, dict) else None
            if (not isinstance(plan, dict) or plan.get('version') not in
                    ('static-context-review-plan-v3', 'static-context-review-plan-v4', 'static-context-review-plan-v5')
                    or any(plan.get(key) is not False for key in
                        ('validation_performed', 'verified_duplicate', 'report_eligible',
                         'training_truth', 'automatic_execution_authorized'))):
                item['excluded_plans'] += 1
                continue
            if plan['version'] == 'static-context-review-plan-v5':
                from .investigation_plan import plan as current_plan
                if plan != current_plan(finding):
                    item['excluded_plans'] += 1
                    continue
                item['prior_assessment_reviews'] += int(plan.get('disposition') == 'prior_assessment_review')
                item['prior_assessment_questions'] += len(plan['prior_assessment_questions'])
            questions = plan.get('prior_advisory_questions', [])
            if (not isinstance(questions, list) or len(questions) > 30
                    or any(not isinstance(q, dict) or q.get('status') != 'unverified'
                        or q.get('basis') != 'prior_model_proposal'
                        or not isinstance(q.get('question'), str) or not 1 <= len(q['question']) <= 500
                        or not isinstance(q.get('request_sha256'), str)
                        or re.fullmatch(r'[0-9a-f]{64}', q['request_sha256']) is None
                        for q in questions)):
                item['excluded_plans'] += 1
                continue
            item['proposed_evidence_questions'] += len(questions)
            item['observations_with_advice_gaps'] += int(bool(questions))
            item['prior_advice_reviews'] += int(plan.get('disposition') == 'prior_advisory_review')
            item['history_holds'] += int(plan.get('disposition') == 'history_integrity_review')
        result['investigations'].append(item)
    for row in proposals[:10]:
        title = row['payload'].get('title')
        state = row['state']
        result['software_changes'].append({'proposal_id': row['id'], 'recorded_at': row['created_at'],
            'title': title[:200] if isinstance(title, str) else None,
            'development_state': state if isinstance(state, str) and len(state) <= 40 else 'not_started',
            'deployment_verified': False, **histories[row['id']]})
    deadlines = {row['id']: row['_retained_source']['retained_until']
        for row in sources if '_retained_source' in row}
    if deadlines:
        # Source validation precedes other history reads and metric formatting.
        # Never publish retained-derived IDs/counts past the original deadline.
        with engine.connect() as conn:
            final_now = _now_ms(conn) // 1000
        sources = [row for row in sources
            if row['id'] not in deadlines or deadlines[row['id']] > final_now]
        result['investigations'] = [item for item in result['investigations']
            if item['record_id'] not in deadlines or deadlines[item['record_id']] > final_now]
    result['truncated'] = len(sources) > 10 or len(proposals) > 10
    result['investigations'] = result['investigations'][:10]
    return result
