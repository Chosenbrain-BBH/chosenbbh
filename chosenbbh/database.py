"""Shared transactional persistence schema for the control API."""
from sqlalchemy import (MetaData, Table, Column, String, Integer, BigInteger, Boolean, JSON,
                        ForeignKey, ForeignKeyConstraint, UniqueConstraint, CheckConstraint,
                        create_engine, event)

from sqlalchemy.dialects.postgresql import JSONB

metadata = MetaData()
scanner_approvals = Table('scanner_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(200), nullable=False),
    Column('policy_reference', String(2000), nullable=False),
    Column('policy_sha256', String(64), nullable=False),
    Column('policy_collected_at', BigInteger, nullable=False),
    Column('policy_expires_at', BigInteger, nullable=False),
    Column('source_path', String(2000), nullable=False),
    Column('source_sha256', String(64), nullable=False),
    Column('tool', String(32), nullable=False),
    Column('expected_version', String(64), nullable=False),
    Column('expected_executable_path', String(2000), nullable=False),
    Column('expected_executable_sha256', String(64), nullable=False),
    Column('profile', JSON().with_variant(JSONB(), 'postgresql')),
    Column('binding_sha256', String(64), nullable=False),
    Column('expires_at', BigInteger, nullable=False),
    Column('retained_until', BigInteger, nullable=False),
    Column('active', Boolean, nullable=False),
    Column('created_at', BigInteger, nullable=False),
    CheckConstraint('policy_collected_at <= created_at AND created_at <= retained_until '
        'AND retained_until <= expires_at AND expires_at <= policy_expires_at',
        name='scanner_approval_time_order'),
    CheckConstraint('length(policy_sha256) = 64 AND length(source_sha256) = 64 '
        'AND length(expected_executable_sha256) = 64 AND length(binding_sha256) = 64',
        name='scanner_approval_hash_lengths'),
    UniqueConstraint('id', 'owner_id'))
scanner_jobs = Table('scanner_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('approval_id', String(36), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('dedupe_key', String(200), nullable=False),
    Column('state', String(32), nullable=False),
    Column('attempts', Integer, nullable=False),
    Column('available_at', BigInteger, nullable=False),
    Column('lease_token', String(64)), Column('lease_until', BigInteger),
    Column('error_code', String(100)),
    Column('result_record_id', String(36), ForeignKey('records.id')),
    Column('result_sha256', String(64)),
    Column('created_at', BigInteger, nullable=False), Column('finished_at', BigInteger),
    CheckConstraint('attempts >= 0', name='scanner_job_nonnegative_attempts'),
    CheckConstraint('(lease_token IS NULL AND lease_until IS NULL) '
        'OR (lease_token IS NOT NULL AND lease_until IS NOT NULL)',
        name='scanner_job_paired_lease'),
    CheckConstraint('(result_record_id IS NULL AND result_sha256 IS NULL) '
        'OR (result_record_id IS NOT NULL AND result_sha256 IS NOT NULL '
        'AND length(result_sha256) = 64)', name='scanner_job_paired_result'),
    CheckConstraint('finished_at IS NULL OR finished_at >= created_at',
        name='scanner_job_finished_after_creation'),
    ForeignKeyConstraint(['approval_id', 'owner_id'],
        ['scanner_approvals.id', 'scanner_approvals.owner_id']),
    UniqueConstraint('owner_id', 'dedupe_key'))
owned_web_probe_jobs = Table('owned_web_probe_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('origin', String(2048), nullable=False),
    Column('state', String(32), nullable=False),
    Column('attempts', Integer, nullable=False),
    Column('created_at', BigInteger, nullable=False),
    Column('started_at', BigInteger), Column('finished_at', BigInteger),
    Column('lease_token', String(64)), Column('lease_until', BigInteger),
    Column('request_budget', Integer, nullable=False),
    Column('result', JSON().with_variant(JSONB(), 'postgresql')),
    Column('error_code', String(100)),
    CheckConstraint('attempts >= 0 AND request_budget BETWEEN 1 AND 100',
                    name='owned_web_probe_job_limits'))
owned_web_recheck_jobs = Table('owned_web_recheck_jobs', metadata,
    Column('scan_job_id', String(36), ForeignKey('owned_web_probe_jobs.id'), primary_key=True),
    Column('state', String(32), nullable=False),
    Column('attempts', Integer, nullable=False),
    Column('created_at', BigInteger, nullable=False),
    Column('finished_at', BigInteger),
    Column('lease_token', String(64)),
    Column('lease_until', BigInteger),
    Column('result', JSON().with_variant(JSONB(), 'postgresql')),
    Column('error_code', String(100)))
authorized_targets = Table('authorized_targets', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('kind', String(32), nullable=False),
    Column('label', String(120), nullable=False),
    Column('origin', String(2048), nullable=False),
    Column('authorization_reference', String(2048), nullable=False),
    Column('authorization_state', String(32), nullable=False),
    Column('execution_supported', Boolean, nullable=False),
    Column('active', Boolean, nullable=False),
    Column('created_at', BigInteger, nullable=False),
    Column('revoked_at', BigInteger),
    CheckConstraint("kind IN ('owned_private', 'bug_bounty_program')",
                    name='authorized_target_kind'),
    CheckConstraint("authorization_state IN ('owner_attested', 'scope_required', 'revoked')",
                    name='authorized_target_state'),
    CheckConstraint('(active = TRUE AND revoked_at IS NULL) OR '
                    '(active = FALSE AND revoked_at IS NOT NULL)',
                    name='authorized_target_active_revoke_pair'),
    UniqueConstraint('owner_id', 'origin'))
target_authorization_expiries = Table('target_authorization_expiries', metadata,
    Column('target_id', String(36), ForeignKey('authorized_targets.id'), primary_key=True),
    Column('expires_at', BigInteger, nullable=False),
    Column('renewed_at', BigInteger, nullable=False),
    Column('renewed_by', String(36), ForeignKey('users.id'), nullable=False),
    CheckConstraint('expires_at > renewed_at',
                    name='target_authorization_expiry_order'))
owned_web_probe_schedules = Table('owned_web_probe_schedules', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('target_id', String(36), ForeignKey('authorized_targets.id'), nullable=False),
    Column('interval_seconds', Integer, nullable=False),
    Column('enabled', Boolean, nullable=False),
    Column('next_run_at', BigInteger, nullable=False),
    Column('last_queued_at', BigInteger),
    Column('created_at', BigInteger, nullable=False),
    CheckConstraint('interval_seconds BETWEEN 3600 AND 2592000',
                    name='owned_web_probe_schedule_interval'),
    CheckConstraint('last_queued_at IS NULL OR last_queued_at >= created_at',
                    name='owned_web_probe_schedule_queue_time'),
    UniqueConstraint('owner_id', 'target_id'))
team_notifications = Table('team_notifications', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('kind', String(64), nullable=False),
    Column('title', String(160), nullable=False),
    Column('body', String(1000), nullable=False),
    Column('reference', String(200), nullable=False),
    Column('created_at', BigInteger, nullable=False),
    UniqueConstraint('owner_id', 'kind', 'reference'))
team_notification_reads = Table('team_notification_reads', metadata,
    Column('notification_id', String(36), ForeignKey('team_notifications.id'),
           primary_key=True),
    Column('user_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('read_at', BigInteger, nullable=False))
source_projects = Table('source_projects', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('label', String(120), nullable=False),
    Column('relative_path', String(500), nullable=False),
    Column('authorization_reference', String(2048), nullable=False),
    Column('active', Boolean, nullable=False),
    Column('created_at', BigInteger, nullable=False),
    Column('revoked_at', BigInteger),
    CheckConstraint('(active = TRUE AND revoked_at IS NULL) OR '
                    '(active = FALSE AND revoked_at IS NOT NULL)',
                    name='source_project_active_revoke_pair'),
    UniqueConstraint('owner_id', 'relative_path'))
source_security_jobs = Table('source_security_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('project_id', String(36), ForeignKey('source_projects.id'), nullable=False),
    Column('state', String(32), nullable=False),
    Column('attempts', Integer, nullable=False),
    Column('created_at', BigInteger, nullable=False),
    Column('started_at', BigInteger),
    Column('finished_at', BigInteger),
    Column('lease_token', String(64)),
    Column('lease_until', BigInteger),
    Column('result', JSON().with_variant(JSONB(), 'postgresql')),
    Column('error_code', String(100)),
    CheckConstraint('attempts >= 0', name='source_security_job_attempts'))
source_security_recheck_jobs = Table('source_security_recheck_jobs', metadata,
    Column('scan_job_id', String(36), ForeignKey('source_security_jobs.id'),
           primary_key=True),
    Column('state', String(32), nullable=False),
    Column('attempts', Integer, nullable=False),
    Column('created_at', BigInteger, nullable=False),
    Column('finished_at', BigInteger),
    Column('lease_token', String(64)),
    Column('lease_until', BigInteger),
    Column('result', JSON().with_variant(JSONB(), 'postgresql')),
    Column('error_code', String(100)),
    CheckConstraint('attempts >= 0', name='source_security_recheck_attempts'))
scanner_model_approvals = Table('scanner_model_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('scanner_job_id', String(36), ForeignKey('scanner_jobs.id'), nullable=False),
    Column('scanner_approval_id', String(36), ForeignKey('scanner_approvals.id'), nullable=False),
    Column('budget_id', String(36), ForeignKey('spending_budgets.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False),
    Column('scanner_result_sha256', String(64), nullable=False),
    Column('policy_sha256', String(64), nullable=False),
    Column('source_sha256', String(64), nullable=False),
    Column('configuration', JSON().with_variant(JSONB(), 'postgresql'), nullable=False),
    Column('binding_sha256', String(64), nullable=False),
    Column('expires_at', Integer, nullable=False),
    Column('active', Boolean, nullable=False),
    Column('created_at', Integer, nullable=False),
    CheckConstraint('length(scanner_result_sha256) = 64 AND length(policy_sha256) = 64 '
        'AND length(source_sha256) = 64 AND length(binding_sha256) = 64',
        name='scanner_model_approval_hash_lengths'),
    UniqueConstraint('owner_id', 'request_key'))
scanner_model_attempts = Table('scanner_model_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('approval_id', String(36), ForeignKey('scanner_model_approvals.id'), nullable=False),
    Column('scanner_job_id', String(36), ForeignKey('scanner_jobs.id'), nullable=False),
    Column('reservation_id', String(36), ForeignKey('spending_reservations.id'), nullable=False, unique=True),
    Column('candidate_id', String(64), nullable=False),
    Column('observation_id', String(64), nullable=False),
    Column('tool_report_id', String(64), nullable=False),
    Column('model_evidence_id', String(64), nullable=False),
    Column('request_sha256', String(64), nullable=False),
    Column('state', String(24), nullable=False),
    Column('created_at', Integer, nullable=False),
    Column('count_started_at', Integer),
    Column('input_tokens_counted', Integer),
    Column('count_response_sha256', String(64)),
    Column('generation_started_at', Integer),
    Column('response_sha256', String(64)),
    CheckConstraint('state IN (\'reserved\', \'started\', \'held\', \'settled\')',
        name='scanner_model_attempt_state'),
    UniqueConstraint('approval_id', 'candidate_id'))
scanner_model_usage_receipts = Table('scanner_model_usage_receipts', metadata,
    Column('id', String(36), primary_key=True),
    Column('attempt_id', String(36), ForeignKey('scanner_model_attempts.id'), nullable=False, unique=True),
    Column('reservation_id', String(36), ForeignKey('spending_reservations.id'), nullable=False, unique=True),
    Column('approval_id', String(36), ForeignKey('scanner_model_approvals.id'), nullable=False),
    Column('request_sha256', String(64), nullable=False),
    Column('input_tokens', Integer, nullable=False),
    Column('output_tokens', Integer, nullable=False),
    Column('rated_microunits', BigInteger, nullable=False),
    Column('receipt_reference', String(2000), nullable=False),
    Column('created_at', Integer, nullable=False))
source_model_schedule_policies = Table('source_model_schedule_policies', metadata,
    Column('id', String(36), primary_key=True),
    Column('source_approval_id', String(36), ForeignKey('source_update_approvals.id'), nullable=False),
    Column('analysis_approval_id', String(36), ForeignKey('source_analysis_approvals.id'), nullable=False),
    Column('budget_id', String(36), ForeignKey('spending_budgets.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('configuration', JSON, nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('expires_at', Integer, nullable=False),
    Column('active', Boolean, nullable=False), Column('created_at', Integer, nullable=False),
    UniqueConstraint('owner_id','request_key'))
source_model_schedule_occurrences = Table('source_model_schedule_occurrences', metadata,
    Column('id', String(36), primary_key=True),
    Column('policy_id', String(36), ForeignKey('source_model_schedule_policies.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('source_analysis_id', String(36), ForeignKey('source_analysis_jobs.id'), nullable=False),
    Column('snapshot_id', String(36), ForeignKey('source_update_snapshots.attempt_id'), nullable=False),
    Column('observation_index', Integer, nullable=False), Column('occurrence_sha256', String(64), nullable=False),
    Column('request_sha256', String(64), nullable=False), Column('source_sha256', String(64), nullable=False),
    Column('evidence_sha256', String(64), nullable=False), Column('observation_sha256', String(64), nullable=False),
    Column('maximum_microunits', BigInteger, nullable=False),
    Column('approval_id', String(36), ForeignKey('source_model_approvals.id'), nullable=False, unique=True),
    Column('job_id', String(36), ForeignKey('source_model_jobs.id'), unique=True),
    Column('created_at', Integer, nullable=False),
    UniqueConstraint('owner_id','occurrence_sha256'))
source_model_approvals = Table('source_model_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('source_analysis_id', String(36), ForeignKey('source_analysis_jobs.id'), nullable=False),
    Column('snapshot_id', String(36), ForeignKey('source_update_snapshots.attempt_id'), nullable=False),
    Column('budget_id', String(36), ForeignKey('spending_budgets.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('configuration', JSON, nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('expires_at', Integer, nullable=False),
    Column('active', Boolean, nullable=False), Column('created_at', Integer, nullable=False),
    UniqueConstraint('owner_id','request_key'))
source_model_jobs = Table('source_model_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('approval_id', String(36), ForeignKey('source_model_approvals.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('source_record_id', String(36), ForeignKey('records.id'), nullable=False),
    Column('source_analysis_id', String(36), ForeignKey('source_analysis_jobs.id'), nullable=False),
    Column('snapshot_id', String(36), ForeignKey('source_update_snapshots.attempt_id'), nullable=False),
    Column('source_sha256', String(64), nullable=False), Column('manifest_sha256', String(64), nullable=False),
    Column('observation_index', Integer, nullable=False), Column('request_sha256', String(64), nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('state', String(32), nullable=False),
    Column('attempts', Integer, nullable=False), Column('created_at', Integer, nullable=False),
    Column('lease_token', String(64)), Column('lease_until', Integer), Column('error_code', String(100)),
    # Normalize advisory storage so duplicate keys cannot retain hidden source text.
    Column('payload', JSON().with_variant(JSONB(),'postgresql')),
    Column('expires_at', Integer, nullable=False), Column('redacted_at', Integer),
    UniqueConstraint('approval_id','observation_index'))
source_model_attempts = Table('source_model_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('job_id', String(36), ForeignKey('source_model_jobs.id'), nullable=False, unique=True),
    Column('approval_id', String(36), ForeignKey('source_model_approvals.id'), nullable=False),
    Column('reservation_id', String(36), ForeignKey('spending_reservations.id'), nullable=False, unique=True),
    Column('request_sha256', String(64), nullable=False), Column('lease_token', String(64), nullable=False),
    Column('created_at', Integer, nullable=False), Column('network_started_at', Integer),
    Column('count_started_at', Integer), Column('input_tokens_counted', Integer),
    Column('count_response_sha256', String(64)), Column('generation_started_at', Integer),
    Column('response_sha256', String(64)), Column('advice_sha256', String(64)))
source_model_usage_receipts = Table('source_model_usage_receipts', metadata,
    Column('id', String(36), primary_key=True),
    Column('attempt_id', String(36), ForeignKey('source_model_attempts.id'), nullable=False, unique=True),
    Column('reservation_id', String(36), ForeignKey('spending_reservations.id'), nullable=False, unique=True),
    Column('approval_id', String(36), ForeignKey('source_model_approvals.id'), nullable=False),
    Column('request_sha256', String(64), nullable=False),
    Column('input_tokens', Integer, nullable=False), Column('output_tokens', Integer, nullable=False),
    Column('rated_microunits', BigInteger, nullable=False), Column('receipt_reference', String(2000), nullable=False),
    Column('created_at', Integer, nullable=False))
source_analysis_approvals = Table('source_analysis_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('source_approval_id', String(36), ForeignKey('source_update_approvals.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('configuration', JSON, nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('expires_at', Integer, nullable=False),
    Column('active', Boolean, nullable=False), Column('created_at', Integer, nullable=False),
    UniqueConstraint('owner_id','request_key'))
source_analysis_jobs = Table('source_analysis_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('source_analysis_approvals.id'), nullable=False),
    Column('snapshot_id', String(36), ForeignKey('source_update_snapshots.attempt_id'), nullable=False),
    Column('batch_index', Integer, nullable=False), Column('manifest_sha256', String(64), nullable=False),
    Column('state', String(32), nullable=False), Column('attempts', Integer, nullable=False),
    Column('available_at', Integer, nullable=False), Column('created_at', Integer, nullable=False),
    Column('lease_token', String(64)), Column('lease_until', Integer), Column('error_code', String(100)),
    UniqueConstraint('snapshot_id','batch_index'))
source_update_approvals = Table('source_update_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False),
    Column('configuration', JSON, nullable=False), Column('binding_sha256', String(64), nullable=False),
    Column('expires_at', Integer, nullable=False), Column('active', Boolean, nullable=False),
    Column('created_at', Integer, nullable=False), UniqueConstraint('owner_id', 'request_key'))
source_update_state = Table('source_update_state', metadata,
    Column('approval_id', String(36), ForeignKey('source_update_approvals.id'), primary_key=True),
    Column('enabled', Boolean, nullable=False), Column('next_at', Integer, nullable=False),
    Column('running_attempt_id', String(36)), Column('lease_until', Integer),
    Column('last_commit', String(40)))
source_update_attempts = Table('source_update_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('approval_id', String(36), ForeignKey('source_update_approvals.id'), nullable=False),
    Column('due_at', Integer, nullable=False), Column('started_at', Integer, nullable=False),
    Column('finished_at', Integer), Column('state', String(40), nullable=False),
    Column('selected_commit', String(40)), Column('branch_response_sha256', String(64)),
    Column('result', JSON), UniqueConstraint('approval_id', 'due_at'))
source_update_requests = Table('source_update_requests', metadata,
    Column('id', String(36), primary_key=True),
    Column('approval_id', String(36), ForeignKey('source_update_approvals.id'), nullable=False),
    Column('attempt_id', String(36), ForeignKey('source_update_attempts.id'), nullable=False),
    Column('resource', String(20), nullable=False), Column('revision', String(100), nullable=False),
    Column('reserved_at_ms', BigInteger, nullable=False), UniqueConstraint('attempt_id', 'resource'))
source_update_snapshots = Table('source_update_snapshots', metadata,
    Column('attempt_id', String(36), ForeignKey('source_update_attempts.id'), primary_key=True),
    Column('approval_id', String(36), ForeignKey('source_update_approvals.id'), nullable=False),
    Column('source_bytes', Integer, nullable=False), Column('payload', JSON),
    Column('payload_sha256', String(64), nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer))
financial_reconciliations = Table('financial_reconciliations', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False),
    Column('input_sha256', String(64), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('binding_sha256', String(64), nullable=False),
    Column('created_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer), UniqueConstraint('owner_id', 'request_key'))
report_delivery_approvals = Table('report_delivery_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('report_id', String(36), ForeignKey('records.id'), nullable=False),
    Column('revision', Integer, nullable=False), Column('fingerprint', String(64), nullable=False),
    Column('platform_program_id', String(30), nullable=False),
    Column('request_key', String(200), nullable=False), Column('configuration', JSON, nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('active', Boolean, nullable=False),
    Column('created_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    UniqueConstraint('owner_id', 'request_key'),
    UniqueConstraint('owner_id', 'platform_program_id', 'fingerprint'))
report_delivery_attempts = Table('report_delivery_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('approval_id', String(36), ForeignKey('report_delivery_approvals.id'), nullable=False, unique=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_sha256', String(64), nullable=False), Column('token_digest', String(64), nullable=False),
    Column('state', String(32), nullable=False), Column('created_at', Integer, nullable=False),
    Column('lease_until', Integer, nullable=False),
    Column('network_reserved_at_ms', BigInteger), Column('finished_at', Integer),
    Column('acknowledgement', JSON), Column('acknowledgement_sha256', String(64)))
security_advisory_snapshots = Table('security_advisory_snapshots', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(200), nullable=False),
    Column('request_key', String(200), nullable=False),
    Column('policy_reference', String(2000), nullable=False),
    Column('input_sha256', String(64), nullable=False),
    Column('payload_sha256', String(64), nullable=False),
    Column('binding_sha256', String(64), nullable=False),
    Column('payload', JSON), Column('active', Boolean, nullable=False),
    Column('created_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer), UniqueConstraint('owner_id', 'request_key'))
advisory_collection_approvals = Table('advisory_collection_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('configuration', JSON, nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('expires_at', Integer, nullable=False),
    Column('active', Boolean, nullable=False), UniqueConstraint('owner_id', 'request_key'))
advisory_collection_limits = Table('advisory_collection_limits', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('day', Integer, nullable=False), Column('used', Integer, nullable=False),
    Column('next_at', BigInteger, nullable=False))
advisory_collection_requests = Table('advisory_collection_requests', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('advisory_collection_approvals.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('advisory_id_sha256', String(64), nullable=False),
    Column('created_at', Integer, nullable=False), Column('state', String(32), nullable=False),
    Column('retrieved_at', String(64)),
    Column('response_sha256', String(64)), Column('payload_sha256', String(64)),
    UniqueConstraint('owner_id', 'request_key'))
advisory_snapshot_sources = Table('advisory_snapshot_sources', metadata,
    Column('snapshot_id', String(36), ForeignKey('security_advisory_snapshots.id'), primary_key=True),
    Column('collection_request_id', String(36), ForeignKey('advisory_collection_requests.id'), nullable=False, unique=True),
    Column('source_binding_sha256', String(64), nullable=False))
advisory_refresh_schedules = Table('advisory_refresh_schedules', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('advisory_collection_approvals.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('configuration', JSON, nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('expires_at', Integer, nullable=False),
    Column('enabled', Boolean, nullable=False), Column('created_at', Integer, nullable=False),
    Column('next_at', Integer, nullable=False), Column('running_attempt_id', String(36)),
    Column('lease_until', Integer), UniqueConstraint('owner_id', 'request_key'))
advisory_refresh_attempts = Table('advisory_refresh_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('schedule_id', String(36), ForeignKey('advisory_refresh_schedules.id'), nullable=False),
    Column('due_at', Integer, nullable=False), Column('created_at', Integer, nullable=False),
    Column('state', String(32), nullable=False), Column('finished_at', Integer),
    Column('snapshot_id', String(36), ForeignKey('security_advisory_snapshots.id')),
    UniqueConstraint('schedule_id', 'due_at'))
repository_advisory_approvals = Table('repository_advisory_approvals', metadata,
    Column('authorization_id', String(36), ForeignKey('repository_authorizations.id'), primary_key=True),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('source_type', String(32), nullable=False), Column('source_id', String(36), nullable=False),
    Column('configuration', JSON, nullable=False), Column('binding_sha256', String(64), nullable=False),
    Column('active', Boolean, nullable=False))
investigation_advisory_contexts = Table('investigation_advisory_contexts', metadata,
    Column('record_id', String(36), ForeignKey('records.id'), primary_key=True),
    Column('authorization_id', String(36), ForeignKey('repository_authorizations.id'), nullable=False),
    Column('snapshot_id', String(36), ForeignKey('security_advisory_snapshots.id'), nullable=False),
    Column('approval_binding_sha256', String(64), nullable=False),
    Column('record_payload_sha256', String(64), nullable=False),
    Column('snapshot_binding_sha256', String(64), nullable=False),
    Column('payload_sha256', String(64), nullable=False), Column('binding_sha256', String(64), nullable=False),
    Column('payload', JSON), Column('created_at', Integer, nullable=False),
    Column('expires_at', Integer, nullable=False), Column('redacted_at', Integer))
users = Table("users", metadata,
    Column("id", String(36), primary_key=True), Column("email", String(254), nullable=False, unique=True),
    Column("password_hash", String(512), nullable=False), Column("role", String(20), nullable=False),
    Column("active", Boolean, nullable=False, default=True))
push_enqueue_state = Table('push_enqueue_state', metadata,
    Column('environment', String(16), primary_key=True),
    Column('record_cursor', String(36)))
push_devices = Table('push_devices', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('installation_id', String(36), nullable=False),
    Column('environment', String(16), nullable=False),
    Column('token_sha256', String(64), nullable=False),
    Column('token_ciphertext', String(2000)),
    Column('active', Boolean, nullable=False),
    Column('registered_at', BigInteger, nullable=False),
    Column('expires_at', BigInteger, nullable=False),
    Column('next_send_at', BigInteger, nullable=False),
    UniqueConstraint('owner_id', 'installation_id'),
    UniqueConstraint('environment', 'token_sha256'))
push_jobs = Table('push_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('device_id', String(36), ForeignKey('push_devices.id'), nullable=False),
    Column('record_id', String(36), ForeignKey('records.id'), nullable=False),
    Column('source_sha256', String(64), nullable=False),
    Column('source_run_id', String(36), ForeignKey('discovery_runs.id'), nullable=False),
    Column('state', String(20), nullable=False),
    Column('attempts', Integer, nullable=False),
    Column('available_at', BigInteger, nullable=False),
    Column('expires_at', BigInteger, nullable=False),
    Column('lease_token', String(64)), Column('lease_until', BigInteger),
    Column('created_at', BigInteger, nullable=False),
    UniqueConstraint('device_id', 'record_id', 'source_sha256'))
push_attempts = Table('push_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('job_id', String(36), ForeignKey('push_jobs.id'), nullable=False),
    Column('device_id', String(36), ForeignKey('push_devices.id'), nullable=False),
    Column('number', Integer, nullable=False),
    Column('reserved_at', BigInteger, nullable=False),
    Column('outcome', String(20), nullable=False),
    UniqueConstraint('job_id', 'number'))
scanner_review_push_state = Table('scanner_review_push_state', metadata,
    Column('environment', String(16), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('next_offset', Integer, nullable=False))
scanner_review_push_jobs = Table('scanner_review_push_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('device_id', String(36), ForeignKey('push_devices.id'), nullable=False),
    Column('route_id', String(64), nullable=False),
    Column('review_sha256', String(64), nullable=False),
    Column('state', String(20), nullable=False),
    Column('attempts', Integer, nullable=False),
    Column('available_at', BigInteger, nullable=False),
    Column('expires_at', BigInteger, nullable=False),
    Column('lease_token', String(64)), Column('lease_until', BigInteger),
    Column('created_at', BigInteger, nullable=False),
    UniqueConstraint('device_id', 'route_id', 'review_sha256'))
scanner_review_push_attempts = Table('scanner_review_push_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('job_id', String(36), ForeignKey('scanner_review_push_jobs.id'), nullable=False),
    Column('device_id', String(36), ForeignKey('push_devices.id'), nullable=False),
    Column('number', Integer, nullable=False),
    Column('reserved_at', BigInteger, nullable=False),
    Column('outcome', String(20), nullable=False),
    UniqueConstraint('job_id', 'number'))
invitations = Table("invitations", metadata,
    Column("digest", String(64), primary_key=True), Column("email", String(254), nullable=False),
    Column("role", String(20), nullable=False), Column("expires_at", Integer, nullable=False),
    Column("consumed", Boolean, nullable=False, default=False),
    Column("created_by", String(36), ForeignKey("users.id"), nullable=False))
team_memberships = Table("team_memberships", metadata,
    Column("user_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("invitation_digest", String(64), ForeignKey("invitations.digest"),
           nullable=False, unique=True),
    Column("active", Boolean, nullable=False),
    Column("created_at", Integer, nullable=False),
    Column("revoked_at", Integer),
    CheckConstraint("(active = TRUE AND revoked_at IS NULL) OR "
                    "(active = FALSE AND revoked_at IS NOT NULL)",
                    name="team_membership_active_revoke_pair"))
invitation_revocations = Table("invitation_revocations", metadata,
    Column("digest", String(64), ForeignKey("invitations.digest"), primary_key=True),
    Column("revoked_by", String(36), ForeignKey("users.id"), nullable=False),
    Column("revoked_at", Integer, nullable=False))
sessions = Table("sessions", metadata,
    Column("digest", String(64), primary_key=True),
    Column("user_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("expires_at", Integer, nullable=False), Column("revoked", Boolean, nullable=False, default=False))
records = Table("records", metadata,
    Column("id", String(36), primary_key=True),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("program_id", String(200), nullable=False), Column("kind", String(32), nullable=False),
    Column("payload", JSON, nullable=False), Column("created_at", Integer, nullable=False))
access_grants = Table("access_grants", metadata,
    Column("record_id", String(36), ForeignKey("records.id"), primary_key=True),
    Column("user_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("created_by", String(36), ForeignKey("users.id"), nullable=False))
audit_events = Table("audit_events", metadata,
    Column("id", String(36), primary_key=True),
    Column("actor_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("event", String(100), nullable=False), Column("reference", String(200), nullable=False),
    Column("created_at", Integer, nullable=False))
login_limits = Table("login_limits", metadata,
    Column("key", String(64), primary_key=True), Column("attempts", Integer, nullable=False),
    Column("window_start", Integer, nullable=False))
mfa_login_limits = Table("mfa_login_limits", metadata,
    Column("user_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("attempts", Integer, nullable=False),
    Column("window_start", Integer, nullable=False))
schema_revisions = Table("schema_revisions", metadata,
    Column("version", Integer, primary_key=True), Column("applied_at", Integer, nullable=False))
repository_authorizations = Table("repository_authorizations", metadata,
    Column("id", String(36), primary_key=True),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("approved_by", String(36), ForeignKey("users.id"), nullable=False),
    Column("program_id", String(200), nullable=False), Column("root", String(2000), nullable=False),
    Column("policy_reference", String(2000), nullable=False), Column("expires_at", Integer, nullable=False),
    Column("active", Boolean, nullable=False), Column("max_bytes", Integer, nullable=False),
    Column("max_files", Integer, nullable=False))
repository_language_approvals = Table('repository_language_approvals', metadata,
    Column('authorization_id', String(36), ForeignKey('repository_authorizations.id'), primary_key=True),
    Column('source_language', String(20), nullable=False))
configuration_authorizations = Table('configuration_authorizations', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(200), nullable=False), Column('root', String(2000), nullable=False),
    Column('paths', JSON, nullable=False), Column('profile', String(100), nullable=False),
    Column('policy_reference', String(2000), nullable=False), Column('max_bytes', Integer, nullable=False),
    Column('expires_at', Integer, nullable=False), Column('active', Boolean, nullable=False),
    Column('created_at', Integer, nullable=False))
configuration_jobs = Table('configuration_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('authorization_id', String(36), ForeignKey('configuration_authorizations.id'), nullable=False),
    Column('dedupe_key', String(200), nullable=False), Column('state', String(32), nullable=False),
    Column('attempts', Integer, nullable=False), Column('available_at', Integer, nullable=False),
    Column('lease_token', String(64)), Column('lease_until', Integer),
    Column('created_at', Integer, nullable=False), Column('error_code', String(100)),
    Column('result_record_id', String(36), ForeignKey('records.id')),
    UniqueConstraint('owner_id', 'dedupe_key'))
configuration_schedules = Table('configuration_schedules', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('authorization_id', String(36), ForeignKey('configuration_authorizations.id'), nullable=False, unique=True),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('interval_seconds', Integer, nullable=False), Column('enabled', Boolean, nullable=False),
    Column('next_run_at', Integer, nullable=False), Column('created_at', Integer, nullable=False))
operation_controls = Table("operation_controls", metadata,
    Column("owner_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("paused", Boolean, nullable=False), Column("daily_run_limit", Integer, nullable=False))
repository_dependency_approvals = Table('repository_dependency_approvals', metadata,
    Column('authorization_id', String(36), ForeignKey('repository_authorizations.id'), primary_key=True),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('manifest_paths', JSON, nullable=False), Column('policy_reference', String(2000), nullable=False),
    Column('active', Boolean, nullable=False), Column('created_at', Integer, nullable=False))
research_jobs = Table("research_jobs", metadata,
    Column("id", String(36), primary_key=True),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("authorization_id", String(36), ForeignKey("repository_authorizations.id"), nullable=False),
    Column("dedupe_key", String(200), nullable=False), Column("state", String(32), nullable=False),
    Column("attempts", Integer, nullable=False), Column("available_at", Integer, nullable=False),
    Column("lease_token", String(64)), Column("lease_until", Integer),
    Column("created_at", Integer, nullable=False), Column("error_code", String(100)),
    Column("result_record_id", String(36), ForeignKey("records.id")),
    UniqueConstraint("owner_id", "dedupe_key"))
run_quotas = Table("run_quotas", metadata,
    Column("owner_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("utc_day", Integer, primary_key=True), Column("used", Integer, nullable=False))
system_controls = Table("system_controls", metadata,
    Column("id", String(32), primary_key=True), Column("emergency_stopped", Boolean, nullable=False))
emergency_stop_locks = Table("emergency_stop_locks", metadata,
    Column("owner_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("created_at", BigInteger, nullable=False))
research_schedules = Table("research_schedules", metadata,
    Column("id", String(36), primary_key=True),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("authorization_id", String(36), ForeignKey("repository_authorizations.id"), nullable=False, unique=True),
    Column("approved_by", String(36), ForeignKey("users.id"), nullable=False),
    Column("interval_seconds", Integer, nullable=False), Column("next_run_at", Integer, nullable=False),
    Column("enabled", Boolean, nullable=False), Column("created_at", Integer, nullable=False))
finding_identities = Table("finding_identities", metadata,
    Column("fingerprint", String(64), primary_key=True),
    Column("record_id", String(36), ForeignKey("records.id"), nullable=False, unique=True),
    Column("last_seen_at", Integer, nullable=False))
finding_observations = Table("finding_observations", metadata,
    Column("id", String(36), primary_key=True),
    Column("fingerprint", String(64), ForeignKey("finding_identities.fingerprint"), nullable=False),
    Column("investigation_id", String(36), ForeignKey("records.id"), nullable=False),
    Column("evidence", JSON, nullable=False), Column("observed_at", String(40), nullable=False),
    UniqueConstraint("fingerprint", "investigation_id"))
report_identities = Table("report_identities", metadata,
    Column("fingerprint", String(64), primary_key=True),
    Column("record_id", String(36), ForeignKey("records.id"), nullable=False, unique=True))
analysis_cache = Table("analysis_cache", metadata,
    Column("authorization_id", String(36), ForeignKey("repository_authorizations.id"), primary_key=True),
    Column("investigation_id", String(36), ForeignKey("records.id"), nullable=False))


finding_reviews = Table("finding_reviews", metadata,
    Column("id", String(36), primary_key=True),
    Column("finding_id", String(36), ForeignKey("records.id"), nullable=False),
    Column("observation_id", String(36), ForeignKey("finding_observations.id"), nullable=False),
    Column("author_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("request_key", String(200), nullable=False), Column("payload", JSON, nullable=False),
    Column("created_at", Integer, nullable=False), UniqueConstraint("finding_id", "author_id", "request_key"))


account_mfa = Table("account_mfa", metadata,
    Column("user_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("secret_ciphertext", String(1000), nullable=False), Column("enabled", Boolean, nullable=False),
    Column("enrollment_expires_at", Integer, nullable=False), Column("last_step", Integer, nullable=False))
mfa_sessions = Table("mfa_sessions", metadata,
    Column("session_digest", String(64), ForeignKey("sessions.digest"), primary_key=True),
    Column("verified_at", Integer, nullable=False))


mfa_recovery_codes = Table("mfa_recovery_codes", metadata,
    Column("digest", String(64), primary_key=True),
    Column("user_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("used_at", Integer))
mfa_replacements = Table("mfa_replacements", metadata,
    Column("user_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("secret_ciphertext", String(1000), nullable=False),
    Column("original_ciphertext_sha256", String(64), nullable=False),
    Column("expires_at", Integer, nullable=False))


validation_authorizations = Table("validation_authorizations", metadata,
    Column("id", String(36), primary_key=True),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("approved_by", String(36), ForeignKey("users.id"), nullable=False),
    Column("program_id", String(200), nullable=False),
    Column("request_key", String(200), nullable=False),
    Column("policy_reference", String(2000), nullable=False),
    Column("expires_at", Integer, nullable=False), Column("active", Boolean, nullable=False),
    Column("plan", JSON, nullable=False), Column("binding_sha256", String(64), nullable=False),
    Column("created_at", Integer, nullable=False), UniqueConstraint("owner_id", "request_key"))


validation_credential_bundles = Table("validation_credential_bundles", metadata,
    Column("authorization_id", String(36), ForeignKey("validation_authorizations.id"), primary_key=True),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("secret_ciphertext", String(24000), nullable=False),
    Column("expires_at", Integer, nullable=False), Column("active", Boolean, nullable=False),
    Column("updated_at", Integer, nullable=False))


validation_jobs = Table("validation_jobs", metadata,
    Column("id", String(36), primary_key=True),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("authorization_id", String(36), ForeignKey("validation_authorizations.id"), nullable=False),
    Column("dedupe_key", String(200), nullable=False), Column("state", String(32), nullable=False),
    Column("attempts", Integer, nullable=False), Column("available_at", Integer, nullable=False),
    Column("lease_token", String(64)), Column("lease_until", Integer),
    Column("created_at", Integer, nullable=False), Column("error_code", String(100)),
    Column("result_record_id", String(36), ForeignKey("records.id")),
    Column("requests_reserved", Integer, nullable=False, default=0),
    UniqueConstraint("owner_id", "dedupe_key"))
validation_request_reservations = Table('validation_request_reservations', metadata,
    Column('job_id', String(36), ForeignKey('validation_jobs.id'), primary_key=True),
    Column('ordinal', Integer, primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('authorization_id', String(36), ForeignKey('validation_authorizations.id'), nullable=False),
    Column('reserved_at_ms', BigInteger, nullable=False))

validation_asset_keys = Table('validation_asset_keys', metadata,
    Column('authorization_id', String(36), ForeignKey('validation_authorizations.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(200), nullable=False), Column('pair_sha256', String(64), nullable=False))
validation_asset_attempts = Table('validation_asset_attempts', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('program_id', String(200), primary_key=True), Column('pair_sha256', String(64), primary_key=True),
    Column('first_job_id', String(36), ForeignKey('validation_jobs.id'), nullable=False),
    Column('created_at', Integer, nullable=False))

validation_rate_limits = Table("validation_rate_limits", metadata,
    Column("owner_id", String(36), ForeignKey("users.id"), primary_key=True),
    Column("program_id", String(200), primary_key=True),
    Column("next_request_at_ms", BigInteger, nullable=False))


report_revisions = Table("report_revisions", metadata,
    Column("report_id", String(36), ForeignKey("records.id"), primary_key=True),
    Column("revision", Integer, primary_key=True),
    Column("review_id", String(36), ForeignKey("finding_reviews.id")),
    Column("author_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("reason", String(2000), nullable=False), Column("payload", JSON, nullable=False),
    Column("payload_sha256", String(64), nullable=False), Column("created_at", Integer, nullable=False),
    UniqueConstraint("report_id", "review_id"))


spending_budgets = Table("spending_budgets", metadata,
    Column("id", String(36), primary_key=True), Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("approved_by", String(36), ForeignKey("users.id"), nullable=False),
    Column("program_id", String(200), nullable=False), Column("provider", String(100), nullable=False),
    Column("model", String(200), nullable=False), Column("policy_reference", String(2000), nullable=False),
    Column("request_key", String(200), nullable=False), Column("currency", String(3), nullable=False),
    Column("limit_microunits", BigInteger, nullable=False), Column("held_microunits", BigInteger, nullable=False),
    Column("spent_microunits", BigInteger, nullable=False), Column("expires_at", Integer, nullable=False),
    Column("active", Boolean, nullable=False), UniqueConstraint("owner_id", "request_key"))
spending_reservations = Table("spending_reservations", metadata,
    Column("id", String(36), primary_key=True), Column("budget_id", String(36), ForeignKey("spending_budgets.id"), nullable=False),
    Column("request_key", String(200), nullable=False), Column("request_sha256", String(64), nullable=False),
    Column("maximum_microunits", BigInteger, nullable=False), Column("actual_microunits", BigInteger),
    Column("state", String(32), nullable=False), Column("receipt_reference", String(2000)),
    Column("created_at", Integer, nullable=False), UniqueConstraint("budget_id", "request_key"))

model_assisted_jobs = Table("model_assisted_jobs", metadata,
    Column("job_id", String(36), ForeignKey("research_jobs.id"), primary_key=True),
    Column("lease_token", String(64), nullable=False), Column("started_at", Integer, nullable=False))

model_egress_approvals = Table("model_egress_approvals", metadata,
    Column("id", String(36), primary_key=True),
    Column("authorization_id", String(36), ForeignKey("repository_authorizations.id"), nullable=False),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("approved_by", String(36), ForeignKey("users.id"), nullable=False),
    Column("program_id", String(200), nullable=False), Column("provider", String(100), nullable=False),
    Column("model", String(200), nullable=False), Column("destination_origin", String(2048), nullable=False),
    Column("profile_sha256", String(64), nullable=False), Column("policy_reference", String(2000), nullable=False),
    Column("request_key", String(200), nullable=False), Column("max_input_bytes", Integer, nullable=False),
    Column("max_calls_per_job", Integer, nullable=False), Column("expires_at", Integer, nullable=False),
    Column("active", Boolean, nullable=False), UniqueConstraint("owner_id", "request_key"))
model_egress_attempts = Table("model_egress_attempts", metadata,
    Column("id", String(36), primary_key=True),
    Column("approval_id", String(36), ForeignKey("model_egress_approvals.id"), nullable=False),
    Column("job_id", String(36), ForeignKey("research_jobs.id"), nullable=False),
    Column("lease_token", String(64), nullable=False), Column("request_sha256", String(64), nullable=False),
    Column("created_at", Integer, nullable=False), UniqueConstraint("job_id", "request_sha256"))

model_price_policies = Table("model_price_policies", metadata,
    Column("id", String(36), primary_key=True),
    Column("budget_id", String(36), ForeignKey("spending_budgets.id"), nullable=False),
    Column("egress_id", String(36), ForeignKey("model_egress_approvals.id"), nullable=False),
    Column("owner_id", String(36), ForeignKey("users.id"), nullable=False),
    Column("approved_by", String(36), ForeignKey("users.id"), nullable=False),
    Column("input_microunits_per_million", BigInteger, nullable=False),
    Column("output_microunits_per_million", BigInteger, nullable=False),
    Column("fixed_microunits", BigInteger, nullable=False), Column("pricing_reference", String(2000), nullable=False),
    Column("profile_sha256", String(64), nullable=False), Column("expires_at", Integer, nullable=False),
    Column("active", Boolean, nullable=False), Column("request_key", String(200), nullable=False),
    UniqueConstraint("owner_id", "request_key"))
model_funded_attempts = Table("model_funded_attempts", metadata,
    Column("egress_attempt_id", String(36), ForeignKey("model_egress_attempts.id"), primary_key=True),
    Column("reservation_id", String(36), ForeignKey("spending_reservations.id"), nullable=False, unique=True),
    Column("price_policy_id", String(36), ForeignKey("model_price_policies.id"), nullable=False),
    Column("created_at", Integer, nullable=False))
model_usage_receipts = Table("model_usage_receipts", metadata,
    Column("id", String(36), primary_key=True),
    Column("reservation_id", String(36), ForeignKey("spending_reservations.id"), nullable=False, unique=True),
    Column("price_policy_id", String(36), ForeignKey("model_price_policies.id"), nullable=False),
    Column("egress_attempt_id", String(36), ForeignKey("model_funded_attempts.egress_attempt_id"), nullable=False, unique=True),
    Column("request_sha256", String(64), nullable=False), Column("input_tokens", Integer, nullable=False),
    Column("output_tokens", Integer, nullable=False), Column("rated_microunits", BigInteger, nullable=False),
    Column("receipt_reference", String(2000), nullable=False), Column("created_at", Integer, nullable=False))


model_job_requests = Table("model_job_requests", metadata,
    Column("job_id", String(36), ForeignKey("research_jobs.id"), primary_key=True),
    Column("price_policy_id", String(36), ForeignKey("model_price_policies.id"), nullable=False),
    Column("created_at", Integer, nullable=False))

model_network_attempts = Table("model_network_attempts", metadata,
    Column("egress_attempt_id", String(36), ForeignKey("model_funded_attempts.egress_attempt_id"), primary_key=True),
    Column("phase", String(32), primary_key=True),
    Column("input_tokens", Integer), Column("response_sha256", String(64)),
    Column("created_at", Integer, nullable=False))


advisory_evaluations = Table('advisory_evaluations', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(200), nullable=False),
    Column('investigation_id', String(36), ForeignKey('records.id'), nullable=False),
    Column('request_key', String(200), nullable=False),
    Column('input_sha256', String(64), nullable=False),
    Column('benchmark', JSON, nullable=False), Column('result', JSON, nullable=False),
    Column('created_at', Integer, nullable=False), UniqueConstraint('owner_id', 'request_key'))


process_activity = Table('process_activity', metadata,
    Column('id', String(36), primary_key=True), Column('kind', String(40), nullable=False),
    Column('observed_at', Integer, nullable=False), Column('stopped', Boolean, nullable=False))



software_proposals = Table('software_proposals', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(200), nullable=False),
    Column('source_record_id', String(36), ForeignKey('records.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('payload', JSON, nullable=False),
    Column('created_at', Integer, nullable=False), UniqueConstraint('owner_id', 'request_key'))
software_development_attempts = Table('software_development_attempts', metadata,
    Column('proposal_id', String(36), ForeignKey('software_proposals.id'), primary_key=True),
    Column('state', String(40), nullable=False), Column('payload', JSON, nullable=False),
    Column('created_at', Integer, nullable=False))


software_execution_approvals = Table('software_execution_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('proposal_id', String(36), ForeignKey('software_proposals.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('binding', JSON, nullable=False),
    Column('active', Boolean, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('created_at', Integer, nullable=False), UniqueConstraint('owner_id', 'request_key'))
software_execution_attempts = Table('software_execution_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('approval_id', String(36), ForeignKey('software_execution_approvals.id'), nullable=False, unique=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('state', String(40), nullable=False), Column('created_at', Integer, nullable=False),
    Column('finished_at', Integer))

software_response_containers = Table('software_response_containers', metadata,
    Column('attempt_id', String(36), ForeignKey('software_execution_attempts.id'), primary_key=True),
    Column('phase', String(16), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('resource_id', String(36), nullable=False, unique=True),
    Column('container_id', String(64), nullable=False, unique=True),
    Column('image', String(71), nullable=False),
    Column('snapshot_sha256', String(64), nullable=False),
    Column('created_at', Integer, nullable=False))

software_inspections = Table('software_inspections', metadata,
    Column('id', String(36), primary_key=True), Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('proposal_id', String(36), ForeignKey('software_proposals.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('binding', JSON, nullable=False),
    Column('state', String(40), nullable=False), Column('result', JSON),
    Column('created_at', Integer, nullable=False), Column('finished_at', Integer),
    UniqueConstraint('owner_id', 'proposal_id', 'request_key'))

engineering_approvals = Table('engineering_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('source_record_id', String(36), ForeignKey('records.id'), nullable=False),
    Column('budget_id', String(36), ForeignKey('spending_budgets.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('binding', JSON, nullable=False),
    Column('active', Boolean, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('created_at', Integer, nullable=False), UniqueConstraint('owner_id', 'request_key'))
engineering_attempts = Table('engineering_attempts', metadata,
    Column('id', String(36), primary_key=True),
    Column('approval_id', String(36), ForeignKey('engineering_approvals.id'), nullable=False, unique=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('reservation_id', String(36), ForeignKey('spending_reservations.id'), unique=True),
    Column('proposal_id', String(36), ForeignKey('software_proposals.id'), unique=True),
    Column('state', String(40), nullable=False), Column('result', JSON),
    Column('created_at', Integer, nullable=False), Column('finished_at', Integer))


discovery_credential_owners = Table('discovery_credential_owners', metadata,
    Column('identifier_sha256', String(64), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('created_at', Integer, nullable=False))
discovery_approvals = Table('discovery_approvals', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False),
    Column('configuration', JSON, nullable=False), Column('binding_sha256', String(64), nullable=False),
    Column('expires_at', Integer, nullable=False), Column('active', Boolean, nullable=False),
    Column('created_at', Integer, nullable=False), UniqueConstraint('owner_id', 'request_key'))
discovery_approval_versions = Table('discovery_approval_versions', metadata,
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), primary_key=True),
    Column('binding_sha256', String(64), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('configuration', JSON, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('recorded_at', Integer, nullable=False))
discovery_runs = Table('discovery_runs', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('approval_binding_sha256', String(64), nullable=False),
    Column('request_key', String(200), nullable=False), Column('token_digest', String(64), nullable=False),
    Column('state', String(40), nullable=False), Column('expires_at', Integer, nullable=False),
    Column('created_at', Integer, nullable=False), Column('finished_at', Integer),
    UniqueConstraint('owner_id', 'request_key'))
discovery_requests = Table('discovery_requests', metadata,
    Column('id', String(36), primary_key=True),
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_sha256', String(64), nullable=False), Column('request', JSON, nullable=False),
    Column('state', String(32), nullable=False), Column('response_sha256', String(64)),
    Column('object_count', Integer), Column('reserved_at_ms', BigInteger, nullable=False),
    Column('received_at', Integer), UniqueConstraint('run_id', 'request_sha256'))
discovery_rate_limits = Table('discovery_rate_limits', metadata,
    Column('platform', String(40), primary_key=True),
    Column('next_request_at_ms', BigInteger, nullable=False))

platform_report_observations = Table('platform_report_observations', metadata,
    Column('request_id', String(36), ForeignKey('discovery_requests.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('recorded_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer))

financial_collections = Table('financial_collections', metadata,
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('recorded_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer))

financial_source_reviews = Table('financial_source_reviews', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('run_id', String(36), ForeignKey('financial_collections.run_id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('approval_binding_sha256', String(64), nullable=False),
    Column('source_payload_sha256', String(64), nullable=False),
    Column('object_sha256', String(64), nullable=False), Column('account_scope_sha256', String(64), nullable=False),
    Column('resource', String(20), nullable=False), Column('object_identity', String(64), nullable=False),
    Column('request_key', String(200), nullable=False), Column('input_sha256', String(64), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('created_at', Integer, nullable=False),
    Column('expires_at', Integer, nullable=False), Column('state', String(30), nullable=False),
    Column('redacted_at', Integer), UniqueConstraint('owner_id', 'request_key'))
financial_source_review_heads = Table('financial_source_review_heads', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('account_scope_sha256', String(64), primary_key=True),
    Column('resource', String(20), primary_key=True), Column('object_identity', String(64), primary_key=True),
    Column('review_id', String(36), ForeignKey('financial_source_reviews.id'), nullable=False, unique=True))

intigriti_catalogs = Table('intigriti_catalogs', metadata,
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('recorded_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer))

bugcrowd_catalogs = Table('bugcrowd_catalogs', metadata,
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('recorded_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer))

yeswehack_catalogs = Table('yeswehack_catalogs', metadata,
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('recorded_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer))

bugcrowd_policy_links = Table('bugcrowd_policy_links', metadata,
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), primary_key=True),
    Column('child_request_sha256', String(64), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('parent_request_sha256', String(64), nullable=False),
    Column('parent_response_sha256', String(64), nullable=False))

bugcrowd_policies = Table('bugcrowd_policies', metadata,
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('recorded_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer))

intigriti_policies = Table('intigriti_policies', metadata,
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('recorded_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer))

bugcrowd_policy_reviews = Table('bugcrowd_policy_reviews', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(36), nullable=False),
    Column('policy_run_id', String(36), ForeignKey('bugcrowd_policies.run_id'), nullable=False),
    Column('request_key', String(100), nullable=False), Column('input_sha256', String(64), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('active', Boolean, nullable=False), Column('created_at_ms', BigInteger, nullable=False),
    Column('expires_at', Integer, nullable=False), Column('redacted_at', Integer),
    UniqueConstraint('owner_id','request_key'))
bugcrowd_policy_review_heads = Table('bugcrowd_policy_review_heads', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('program_id', String(36), primary_key=True),
    Column('review_id', String(36), ForeignKey('bugcrowd_policy_reviews.id'), nullable=False))

intigriti_policy_reviews = Table('intigriti_policy_reviews', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(36), nullable=False),
    Column('policy_run_id', String(36), ForeignKey('intigriti_policies.run_id'), nullable=False),
    Column('request_key', String(100), nullable=False), Column('input_sha256', String(64), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('active', Boolean, nullable=False), Column('created_at_ms', BigInteger, nullable=False),
    Column('expires_at', Integer, nullable=False), Column('redacted_at', Integer),
    UniqueConstraint('owner_id','request_key'))
intigriti_policy_review_heads = Table('intigriti_policy_review_heads', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('program_id', String(36), primary_key=True),
    Column('review_id', String(36), ForeignKey('intigriti_policy_reviews.id'), nullable=False))

yeswehack_policy_reviews = Table('yeswehack_policy_reviews', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('program_id', String(200), nullable=False),
    Column('policy_run_id', String(36), ForeignKey('yeswehack_catalogs.run_id'), nullable=False),
    Column('request_key', String(100), nullable=False), Column('input_sha256', String(64), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('active', Boolean, nullable=False), Column('created_at_ms', BigInteger, nullable=False),
    Column('expires_at', Integer, nullable=False), Column('redacted_at', Integer),
    UniqueConstraint('owner_id','request_key'))
yeswehack_policy_review_heads = Table('yeswehack_policy_review_heads', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('program_id', String(200), primary_key=True),
    Column('review_id', String(36), ForeignKey('yeswehack_policy_reviews.id'), nullable=False))


intigriti_validation_scope_bindings = Table('intigriti_validation_scope_bindings', metadata,
    Column('authorization_id', String(36), ForeignKey('validation_authorizations.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('review_id', String(36), ForeignKey('intigriti_policy_reviews.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('expires_at', Integer, nullable=False), Column('redacted_at', Integer))

bugcrowd_validation_scope_bindings = Table('bugcrowd_validation_scope_bindings', metadata,
    Column('authorization_id', String(36), ForeignKey('validation_authorizations.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('review_id', String(36), ForeignKey('bugcrowd_policy_reviews.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('expires_at', Integer, nullable=False), Column('redacted_at', Integer))

yeswehack_validation_scope_bindings = Table('yeswehack_validation_scope_bindings', metadata,
    Column('authorization_id', String(36), ForeignKey('validation_authorizations.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('review_id', String(36), ForeignKey('yeswehack_policy_reviews.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('expires_at', Integer, nullable=False), Column('redacted_at', Integer))

platform_report_links = Table('platform_report_links', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('draft_report_id', String(36), ForeignKey('records.id'), nullable=False),
    Column('draft_revision', Integer, nullable=False),
    Column('draft_payload_sha256', String(64), nullable=False),
    Column('observation_request_id', String(36), ForeignKey('platform_report_observations.request_id'), nullable=False),
    Column('source_payload_sha256', String(64), nullable=False),
    Column('source_approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('approval_binding_sha256', String(64), nullable=False),
    Column('platform', String(100), nullable=False), Column('platform_report_id', String(30), nullable=False),
    Column('platform_program_id', String(30), nullable=False),
    Column('request_key', String(200), nullable=False), Column('input_sha256', String(64), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('state', String(40), nullable=False),
    Column('created_at', Integer, nullable=False), Column('expires_at', Integer, nullable=False),
    Column('redacted_at', Integer),
    ForeignKeyConstraint(['draft_report_id', 'draft_revision'], ['report_revisions.report_id', 'report_revisions.revision']),
    UniqueConstraint('owner_id', 'request_key'))
platform_report_link_heads = Table('platform_report_link_heads', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('platform', String(100), primary_key=True), Column('platform_report_id', String(30), primary_key=True),
    Column('draft_report_id', String(36), ForeignKey('records.id'), nullable=False),
    Column('link_id', String(36), ForeignKey('platform_report_links.id'), nullable=False, unique=True),
    UniqueConstraint('owner_id', 'platform', 'draft_report_id'))


discovery_pages = Table('discovery_pages', metadata,
    Column('request_id', String(36), ForeignKey('discovery_requests.id'), primary_key=True),
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('created_at_ms', BigInteger, nullable=False))
opportunity_catalogs = Table('opportunity_catalogs', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), nullable=False, unique=True),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('created_at_ms', BigInteger, nullable=False))
opportunity_catalog_heads = Table('opportunity_catalog_heads', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('catalog_id', String(36), ForeignKey('opportunity_catalogs.id'), nullable=False))
opportunity_snapshots = Table('opportunity_snapshots', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('platform_id', String(30), nullable=False),
    Column('run_id', String(36), ForeignKey('discovery_runs.id'), nullable=False, unique=True),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('created_at_ms', BigInteger, nullable=False))
opportunity_programs = Table('opportunity_programs', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('platform_id', String(30), primary_key=True), Column('handle', String(100), nullable=False),
    Column('catalog_id', String(36), ForeignKey('opportunity_catalogs.id'), nullable=False),
    Column('page_id', String(36), ForeignKey('discovery_pages.request_id'), nullable=False),
    Column('entry', JSON, nullable=False),
    Column('snapshot_id', String(36), ForeignKey('opportunity_snapshots.id')))


discovery_schedules = Table('discovery_schedules', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approval_id', String(36), ForeignKey('discovery_approvals.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False),
    Column('configuration', JSON, nullable=False), Column('binding_sha256', String(64), nullable=False),
    Column('enabled', Boolean, nullable=False), Column('next_run_at', Integer, nullable=False),
    Column('last_handle', String(100)), Column('created_at', Integer, nullable=False),
    UniqueConstraint('owner_id', 'request_key'))
discovery_jobs = Table('discovery_jobs', metadata,
    Column('id', String(36), primary_key=True),
    Column('schedule_id', String(36), ForeignKey('discovery_schedules.id'), nullable=False),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('cycle_key', String(100), nullable=False), Column('resource', String(20), nullable=False),
    Column('platform_id', String(30), nullable=False), Column('state', String(40), nullable=False),
    Column('token_digest', String(64)), Column('lease_until', Integer),
    Column('catalog_id', String(36), ForeignKey('opportunity_catalogs.id')),
    Column('snapshot_id', String(36), ForeignKey('opportunity_snapshots.id')),
    Column('created_at', Integer, nullable=False), Column('finished_at', Integer),
    UniqueConstraint('schedule_id', 'cycle_key', 'resource', 'platform_id'))


opportunity_reviews = Table('opportunity_reviews', metadata,
    Column('id', String(36), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('platform_id', String(30), nullable=False),
    Column('snapshot_id', String(36), ForeignKey('opportunity_snapshots.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('input_sha256', String(64), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False),
    Column('active', Boolean, nullable=False), Column('created_at_ms', BigInteger, nullable=False),
    UniqueConstraint('owner_id', 'platform_id', 'request_key'))
opportunity_review_heads = Table('opportunity_review_heads', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('platform_id', String(30), primary_key=True),
    Column('review_id', String(36), ForeignKey('opportunity_reviews.id'), nullable=False))


validation_scope_bindings = Table('validation_scope_bindings', metadata,
    Column('authorization_id', String(36), ForeignKey('validation_authorizations.id'), primary_key=True),
    Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('review_id', String(36), ForeignKey('opportunity_reviews.id'), nullable=False),
    Column('payload', JSON, nullable=False), Column('payload_sha256', String(64), nullable=False))


inventory_retention_policies = Table('inventory_retention_policies', metadata,
    Column('id', String(36), primary_key=True), Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('approved_by', String(36), ForeignKey('users.id'), nullable=False),
    Column('request_key', String(200), nullable=False), Column('configuration', JSON, nullable=False),
    Column('binding_sha256', String(64), nullable=False), Column('active', Boolean, nullable=False),
    Column('created_at_ms', BigInteger, nullable=False), UniqueConstraint('owner_id', 'request_key'))
inventory_retention_state = Table('inventory_retention_state', metadata,
    Column('owner_id', String(36), ForeignKey('users.id'), primary_key=True),
    Column('policy_id', String(36), ForeignKey('inventory_retention_policies.id'), nullable=False),
    Column('expires_at_ms', BigInteger), Column('redacting', Boolean, nullable=False),
    Column('redaction_counts', JSON, nullable=False))
inventory_retention_events = Table('inventory_retention_events', metadata,
    Column('id', String(36), primary_key=True), Column('owner_id', String(36), ForeignKey('users.id'), nullable=False),
    Column('policy_id', String(36), ForeignKey('inventory_retention_policies.id'), nullable=False),
    Column('expired_at_ms', BigInteger, nullable=False), Column('completed_at_ms', BigInteger, nullable=False),
    Column('counts', JSON, nullable=False))


def make_engine(url: str):
    options = {"pool_pre_ping": True}
    if url.startswith("sqlite:"):
        options["connect_args"] = {"check_same_thread": False}
    elif not url.startswith("postgresql+psycopg://"):
        raise ValueError("Use PostgreSQL+psycopg or development SQLite")
    engine = create_engine(url, **options)
    if engine.dialect.name == "sqlite":
        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")
    return engine


def initialize_database(engine):
    """Apply versioned additive migrations without replacing existing records."""
    from .migrations import upgrade
    upgrade(engine)
