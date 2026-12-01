"""Private database facts for the owner control center; no synthetic earnings."""
import time
from sqlalchemy import select, func
from .accounts import AccessDenied
from .activity import snapshot as activity_snapshot
from .database import discovery_jobs, configuration_jobs, configuration_authorizations
from .database import (owned_web_probe_jobs, owned_web_recheck_jobs,
    source_security_jobs, source_security_recheck_jobs)
from .database import (users, records, finding_identities, report_identities, research_jobs,
    validation_jobs, repository_authorizations, validation_authorizations, operation_controls, system_controls, spending_budgets, spending_reservations,
    source_analysis_jobs, source_analysis_approvals, source_update_approvals, source_update_state,
    source_model_jobs, source_model_approvals)


def _execution_status(states, grants, process, stopped, paused):
    if stopped:status='emergency_stopped'
    elif paused is None:status='controls_unavailable'
    elif paused:status='paused'
    elif states.get('running',0) or states.get('committing',0):status='running_recorded'
    elif states.get('queued',0):status='queued_recorded'
    elif process['status']!='recently_observed':status='worker_not_recently_observed'
    elif grants==0:status='no_current_grants'
    else:status='idle_observed'
    return {'status':status,'active_unexpired_grant_count':grants,
        'worker_observation':process['status'],
        'queued_jobs':states.get('queued',0),
        'running_jobs':states.get('running',0)+states.get('committing',0),
        'execution_readiness_verified':False,
        'grant_count_basis':'owned_active_unexpired_rows_not_scope_credentials_or_budget_readiness',
        'worker_basis':'shared_daemon_heartbeat_not_tenant_readiness',
        'target_testing_authorized':None,'submission_authorized':None}


class Dashboard:
    def __init__(self, engine):
        self.engine = engine

    def snapshot(self, actor):
        with self.engine.connect() as connection:
            # All counts share one database snapshot rather than independently
            # sampling changing job/control/financial rows.
            conn = connection
            if self.engine.dialect.name == 'postgresql':
                conn = connection.execution_options(isolation_level='REPEATABLE READ')
            else:
                conn.exec_driver_sql('BEGIN')
            if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                    users.c.role == actor['role'], users.c.active.is_(True), users.c.role != 'reviewer')).first():
                raise AccessDenied('Owned dashboard unavailable')
            owner = actor['id']
            job_counts = {}
            completed = 0
            for table, name in [(research_jobs, 'research'), (validation_jobs, 'controlled_validation'), (configuration_jobs, 'configuration_review')]:
                job_counts[name] = {state: count for state, count in conn.execute(select(table.c.state,
                    func.count()).where(table.c.owner_id == owner).group_by(table.c.state))}
                completed += conn.execute(select(func.count()).select_from(table).join(records,
                    records.c.id == table.c.result_record_id).where(table.c.owner_id == owner,
                    table.c.state == 'succeeded', records.c.owner_id == owner,
                    records.c.kind == ('configuration_investigation' if name == 'configuration_review' else 'investigation'))).scalar_one()
            job_counts['retained_source_analysis'] = {state: count for state, count in conn.execute(
                select(source_analysis_jobs.c.state,func.count()).where(
                    source_analysis_jobs.c.owner_id == owner).group_by(source_analysis_jobs.c.state))}
            job_counts['retained_source_model'] = {state: count for state, count in conn.execute(
                select(source_model_jobs.c.state,func.count()).where(
                    source_model_jobs.c.owner_id == owner).group_by(source_model_jobs.c.state))}
            completed += conn.execute(select(func.count()).select_from(source_analysis_jobs)
                .join(source_analysis_approvals,source_analysis_approvals.c.id == source_analysis_jobs.c.approval_id)
                .join(source_update_approvals,source_update_approvals.c.id == source_analysis_approvals.c.source_approval_id)
                .join(records,records.c.id == source_analysis_jobs.c.id).where(
                    source_analysis_jobs.c.owner_id == owner,source_analysis_jobs.c.state == 'succeeded',
                    source_analysis_approvals.c.owner_id == owner,source_update_approvals.c.owner_id == owner,
                    records.c.owner_id == owner,records.c.kind == 'investigation',
                    records.c.program_id == source_update_approvals.c.configuration['program_id'].as_string(),
                    records.c.payload['asset_kind'].as_string() == 'retained_source_snapshot')).scalar_one()
            def count_records(kind, identities=None, condition=None):
                query = select(func.count()).select_from(records)
                if identities is not None:
                    query = query.join(identities, identities.c.record_id == records.c.id)
                query = query.where(records.c.owner_id == owner, records.c.kind == kind)
                if condition is not None:
                    query = query.where(condition)
                return conn.execute(query).scalar_one()
            stopped = conn.execute(select(system_controls.c.emergency_stopped).where(system_controls.c.id == 'global')).scalar_one()
            paused = conn.execute(select(operation_controls.c.paused).where(operation_controls.c.owner_id == owner)).scalar_one_or_none()
            spent, held = conn.execute(select(func.coalesce(func.sum(spending_budgets.c.spent_microunits), 0),
                func.coalesce(func.sum(spending_budgets.c.held_microunits), 0)).where(
                spending_budgets.c.owner_id == owner)).one()
            started_hold = conn.execute(select(func.coalesce(func.sum(spending_reservations.c.maximum_microunits), 0))
                .join(spending_budgets, spending_budgets.c.id == spending_reservations.c.budget_id).where(
                    spending_budgets.c.owner_id == owner, spending_reservations.c.state == 'started')).scalar_one()
            now = int(time.time())
            activity=activity_snapshot(conn,now)
            execution={}
            for name,table,process in (
                ('source_review',repository_authorizations,'research_worker'),
                ('controlled_validation',validation_authorizations,'controlled_validation_worker'),
                ('configuration_review',configuration_authorizations,'configuration_worker')):
                grants=conn.execute(select(func.count()).select_from(table).where(
                    table.c.owner_id==owner,table.c.active.is_(True),table.c.expires_at>now)).scalar_one()
                states=job_counts['research' if name=='source_review' else name]
                execution[name]=_execution_status(states,grants,activity['processes'][process],stopped,paused)
            retained_grants=conn.execute(select(func.count()).select_from(source_analysis_approvals)
                .join(source_update_approvals,source_update_approvals.c.id == source_analysis_approvals.c.source_approval_id)
                .join(source_update_state,source_update_state.c.approval_id == source_update_approvals.c.id).where(
                    source_analysis_approvals.c.owner_id == owner,source_analysis_approvals.c.active.is_(True),
                    source_analysis_approvals.c.expires_at > now,source_update_approvals.c.owner_id == owner,
                    source_update_approvals.c.active.is_(True),source_update_approvals.c.expires_at > now,
                    source_update_state.c.enabled.is_(True))).scalar_one()
            execution['retained_source_analysis']=_execution_status(
                job_counts['retained_source_analysis'],retained_grants,
                activity['processes']['source_pipeline_worker'],stopped,paused)
            execution['retained_source_analysis']['grant_count_basis']=(
                'owned_active_unexpired_analysis_and_source_approvals_with_enabled_watch_not_scope_or_budget_readiness')
            model_grants=conn.execute(select(func.count()).select_from(source_model_approvals).where(
                source_model_approvals.c.owner_id == owner,source_model_approvals.c.active.is_(True),
                source_model_approvals.c.expires_at > now)).scalar_one()
            execution['retained_source_model']=_execution_status(
                job_counts['retained_source_model'],model_grants,
                activity['processes']['source_model_worker'],stopped,paused)
            execution['retained_source_model'].update(
                grant_count_basis='owned_active_unexpired_model_approval_rows_not_remaining_calls_snapshot_scope_or_budget_readiness',
                worker_basis='finite_one_job_process_observation_not_daemon_or_provider_readiness',
                dispatch_mode='explicit_finite_one_job_no_catalog_discovery',
                automatic_dispatch_configured=False)
            web_probe_counts = {state: count for state, count in conn.execute(
                select(owned_web_probe_jobs.c.state, func.count()).where(
                    owned_web_probe_jobs.c.owner_id == owner)
                .group_by(owned_web_probe_jobs.c.state))}
            web_recheck_counts = {state: count for state, count in conn.execute(
                select(owned_web_recheck_jobs.c.state, func.count())
                .select_from(owned_web_recheck_jobs.join(owned_web_probe_jobs,
                    owned_web_recheck_jobs.c.scan_job_id == owned_web_probe_jobs.c.id))
                .where(owned_web_probe_jobs.c.owner_id == owner)
                .group_by(owned_web_recheck_jobs.c.state))}
            latest_web_probe = conn.execute(select(
                owned_web_probe_jobs.c.id, owned_web_probe_jobs.c.state,
                owned_web_probe_jobs.c.created_at, owned_web_probe_jobs.c.finished_at,
                owned_web_probe_jobs.c.result)
                .where(owned_web_probe_jobs.c.owner_id == owner)
                .order_by(owned_web_probe_jobs.c.created_at.desc(),
                          owned_web_probe_jobs.c.id.desc()).limit(1)).mappings().first()
            latest_web_probe_summary = None
            if latest_web_probe:
                latest_web_probe_summary = {key: latest_web_probe[key] for key in (
                    'id', 'state', 'created_at', 'finished_at')}
                tool_results = ((latest_web_probe['result'] or {}).get('tool_results', [])
                                if type(latest_web_probe['result']) is dict else [])
                latest_web_probe_summary['tools'] = [row.get('tool') for row in tool_results
                    if type(row) is dict and type(row.get('tool')) is str]
                latest_web_probe_summary['tool_observations'] = sum(
                    len(row.get('observations', [])) for row in tool_results
                    if type(row) is dict and type(row.get('observations')) is list)
            source_security_counts = {state: count for state, count in conn.execute(
                select(source_security_jobs.c.state, func.count()).where(
                    source_security_jobs.c.owner_id == owner)
                .group_by(source_security_jobs.c.state))}
            source_recheck_counts = {state: count for state, count in conn.execute(
                select(source_security_recheck_jobs.c.state, func.count())
                .select_from(source_security_recheck_jobs.join(source_security_jobs,
                    source_security_recheck_jobs.c.scan_job_id == source_security_jobs.c.id))
                .where(source_security_jobs.c.owner_id == owner)
                .group_by(source_security_recheck_jobs.c.state))}
            latest_source_security = conn.execute(select(
                source_security_jobs.c.id, source_security_jobs.c.state,
                source_security_jobs.c.created_at, source_security_jobs.c.finished_at,
                source_security_jobs.c.result)
                .where(source_security_jobs.c.owner_id == owner)
                .order_by(source_security_jobs.c.created_at.desc(),
                          source_security_jobs.c.id.desc()).limit(1)).mappings().first()
            latest_source_summary = None
            if latest_source_security:
                latest_source_summary = {key: latest_source_security[key] for key in (
                    'id', 'state', 'created_at', 'finished_at')}
                result = latest_source_security['result']
                latest_source_summary['finding_count'] = (
                    len(result.get('findings', [])) if type(result) is dict
                    and type(result.get('findings')) is list else 0)
                latest_source_summary['categories'] = (
                    result.get('categories', {}) if type(result) is dict
                    and type(result.get('categories')) is dict else {})
            return {'version': 'owner-control-snapshot-v1', 'observed_at': now,
                'scope': 'owned_records_only', 'jobs': job_counts,
                'owned_web_probe': {'jobs': web_probe_counts,
                    'latest': latest_web_probe_summary,
                    'worker': activity['processes']['owned_web_probe_worker'],
                    'rechecks': web_recheck_counts,
                    'recheck_worker': activity['processes']['owned_web_recheck_worker']},
                'source_security': {'jobs': source_security_counts,
                    'latest': latest_source_summary,
                    'worker': activity['processes']['source_security_worker'],
                    'rechecks': source_recheck_counts,
                    'recheck_worker': activity['processes']['source_security_recheck_worker']},
                'research_execution': {'version':'observed-research-execution-v1','stages':execution},
                'active_investigations': sum(group.get('running', 0) + group.get('committing', 0) for group in job_counts.values()),
                'active_investigations_basis': 'recorded_running_or_committing_job_states_not_worker_liveness',
                'completed_investigations': completed,
                'recorded_investigations': count_records('investigation'),
                'recorded_configuration_reviews': count_records('configuration_investigation'),
                'configuration_review_basis': 'literal_declarations_only_not_validated_vulnerabilities',
                'suspected_findings': count_records('finding', finding_identities, records.c.payload['status'].as_string() == 'suspected'),
                'suspected_findings_basis': 'all_owned_durable_suspected_finding_identities_including_test_and_unknown_context',
                'reproduced_findings_awaiting_context': count_records('finding', finding_identities,
                    records.c.payload['status'].as_string() == 'reproduced_pending_context_review'),
                'private_report_drafts': count_records('report', report_identities,
                    records.c.payload['submission_status'].as_string() == 'draft'),
                'controlled_access_reviews_open': count_records('action', condition=(
                    records.c.payload['action_type'].as_string() == 'controlled_access_review') & (
                    records.c.payload['status'].as_string() == 'open')),
                'static_context_reviews_open': count_records('action', condition=(
                    records.c.payload['action_type'].as_string() == 'validation_review') & (
                    records.c.payload['status'].as_string() == 'open')),
                'software_improvement_reviews_open': count_records('action', condition=(
                    records.c.payload['action_type'].as_string() == 'software_improvement_review') & (
                    records.c.payload['status'].as_string() == 'open')),
                'discovery_reviews_open': count_records('action', condition=(
                    records.c.payload['action_type'].as_string() == 'discovery_review') & (
                    records.c.payload['status'].as_string() == 'open')),
                'discovery_jobs': {state:count for state,count in conn.execute(select(discovery_jobs.c.state,
                    func.count()).where(discovery_jobs.c.owner_id == owner).group_by(discovery_jobs.c.state))},
                'validated_findings': None, 'acknowledged_submissions': None,
                'reports_awaiting_submission_review': None,
                'confirmed_earnings': None, 'payments_received': None, 'pending_payments': None,
                'invoice_reconciled_operating_costs': None, 'net_realized_profit': None,
                'spending': {'currency': 'USD', 'unit': 'microunits',
                    'recorded_usage_or_provider_cost': spent, 'reserved_maximum_cost': held,
                    'started_unsettled_maximum_cost': started_hold,
                    'verification': 'usage_rated_or_provider_reported_not_invoice_reconciled'},
                'controls': {'emergency_stopped': stopped, 'paused': paused},
                'health': {'database': 'available', 'worker_liveness': None, 'scheduler_liveness': None,
                    'model_quality': None, 'hosted_monitoring': None,
                    'process_activity': activity}}
