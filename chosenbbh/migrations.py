"""Versioned additive schema upgrades. Never delete populated tables."""
import time
from sqlalchemy import select, insert, inspect
from .database import metadata, schema_revisions, system_controls

BASE_TABLES = ("users", "invitations", "sessions", "records", "access_grants", "audit_events", "login_limits")
JOB_TABLES = ("repository_authorizations", "operation_controls", "research_jobs", "run_quotas")
REVISIONS = {1: BASE_TABLES, 2: JOB_TABLES, 3: ("system_controls",), 4: ("research_schedules",),
             5: ("finding_identities", "finding_observations", "report_identities"), 6: ("analysis_cache",), 7: ("finding_reviews",), 8: ("account_mfa", "mfa_sessions"), 9: ("mfa_recovery_codes", "mfa_replacements"), 10: ("validation_authorizations",), 11: ("validation_credential_bundles",), 12: ("validation_jobs", "validation_rate_limits"), 13: ("report_revisions",), 14: ("spending_budgets", "spending_reservations"), 15: ("model_assisted_jobs",), 16: ("model_egress_approvals", "model_egress_attempts"), 17: ("model_price_policies", "model_funded_attempts", "model_usage_receipts"), 18: ("model_job_requests",), 19: ("model_network_attempts",), 20: ("advisory_evaluations",), 21: ("process_activity",), 22: ("software_proposals", "software_development_attempts"), 23: ("software_inspections",), 24: ("discovery_credential_owners", "discovery_approvals", "discovery_runs", "discovery_requests", "discovery_rate_limits"), 25: ("discovery_pages", "opportunity_catalogs", "opportunity_catalog_heads", "opportunity_snapshots", "opportunity_programs")}


REVISIONS[26] = ('discovery_schedules', 'discovery_jobs')
REVISIONS[27] = ('opportunity_reviews', 'opportunity_review_heads')
REVISIONS[28] = ('validation_scope_bindings',)
REVISIONS[29] = ('inventory_retention_policies', 'inventory_retention_state', 'inventory_retention_events')
REVISIONS[30] = ('invitation_revocations',)
REVISIONS[31] = ('validation_request_reservations',)
REVISIONS[32] = ('validation_asset_keys', 'validation_asset_attempts')
REVISIONS[33] = ('repository_dependency_approvals',)
REVISIONS[34] = ('platform_report_observations',)
REVISIONS[35] = ('platform_report_links', 'platform_report_link_heads')
REVISIONS[36] = ('financial_collections',)
REVISIONS[37] = ('intigriti_catalogs',)
REVISIONS[38] = ('intigriti_policies',)
REVISIONS[39] = ('intigriti_policy_reviews','intigriti_policy_review_heads')
REVISIONS[40] = ('intigriti_validation_scope_bindings',)
REVISIONS[41] = ('bugcrowd_catalogs',)
REVISIONS[42] = ('bugcrowd_policy_links', 'bugcrowd_policies')
REVISIONS[43] = ('bugcrowd_policy_reviews', 'bugcrowd_policy_review_heads')
REVISIONS[44] = ('bugcrowd_validation_scope_bindings',)
REVISIONS[45] = ('financial_source_reviews','financial_source_review_heads')
REVISIONS[46] = ('push_devices', 'push_jobs', 'push_attempts')
REVISIONS[47] = ('push_enqueue_state',)
REVISIONS[48] = ('security_advisory_snapshots',)
REVISIONS[49] = ('advisory_collection_approvals', 'advisory_collection_limits', 'advisory_collection_requests')
REVISIONS[50] = ('advisory_snapshot_sources',)
REVISIONS[51] = ('advisory_refresh_schedules', 'advisory_refresh_attempts')
REVISIONS[52] = ('repository_advisory_approvals', 'investigation_advisory_contexts')
REVISIONS[53] = ('engineering_approvals', 'engineering_attempts')
REVISIONS[54] = ('software_execution_approvals', 'software_execution_attempts')
REVISIONS[55] = ('yeswehack_catalogs',)
REVISIONS[56] = ('yeswehack_policy_reviews','yeswehack_policy_review_heads')
REVISIONS[57] = ('yeswehack_validation_scope_bindings',)
REVISIONS[58] = ('software_response_containers',)
REVISIONS[59] = ('report_delivery_approvals', 'report_delivery_attempts')
REVISIONS[60] = ('repository_language_approvals',)
REVISIONS[61] = ('financial_reconciliations',)
REVISIONS[62] = ('configuration_authorizations', 'configuration_jobs', 'configuration_schedules')
REVISIONS[63] = ('discovery_approval_versions',)
REVISIONS[64] = ('source_update_approvals', 'source_update_state',
    'source_update_attempts', 'source_update_requests', 'source_update_snapshots')
REVISIONS[65] = ('source_analysis_approvals','source_analysis_jobs')
REVISIONS[66] = ('source_model_approvals','source_model_jobs','source_model_attempts','source_model_usage_receipts')
REVISIONS[67] = ('source_model_schedule_policies','source_model_schedule_occurrences')
REVISIONS[68] = ('scanner_approvals', 'scanner_jobs')
REVISIONS[69] = ('scanner_model_approvals', 'scanner_model_attempts', 'scanner_model_usage_receipts')
REVISIONS[70] = ('scanner_review_push_state', 'scanner_review_push_jobs',
    'scanner_review_push_attempts')
REVISIONS[71] = ('owned_web_probe_jobs',)
REVISIONS[72] = ('owned_web_recheck_jobs',)
REVISIONS[73] = ('authorized_targets',)
REVISIONS[74] = ('owned_web_probe_schedules',)
REVISIONS[75] = ('team_notifications', 'team_notification_reads')
REVISIONS[76] = ('source_projects', 'source_security_jobs',
    'source_security_recheck_jobs')
REVISIONS[77] = ('team_memberships',)
REVISIONS[78] = ('emergency_stop_locks',)
REVISIONS[79] = ('target_authorization_expiries',)
REVISIONS[80] = ('mfa_login_limits',)


def verify_table(conn, table, *, reflection=None):
    """Reject structural drift before accounts or jobs use an incompatible schema."""
    inspector = inspect(conn) if reflection is None else None
    def reflected(method, index):
        if reflection is None:
            return getattr(inspector, method)(table.name)
        return reflection[index][(None, table.name)]
    def reject():
        raise RuntimeError("Database schema differs from expected table: " + table.name)
    if (not inspector.has_table(table.name) if reflection is None else table.name not in reflection[0]):
        reject()
    actual = {column["name"]: column for column in reflected('get_columns', 1)}
    if set(actual) != set(table.columns.keys()):
        reject()
    for column in table.columns:
        column_info = actual[column.name]
        expected_type = str(column.type.compile(dialect=conn.dialect)).upper()
        actual_type = str(column_info["type"].compile(dialect=conn.dialect)).upper()
        if expected_type != actual_type or column.nullable != column_info["nullable"]:
            reject()
    if set(reflected('get_pk_constraint', 2)["constrained_columns"]) != set(table.primary_key.columns.keys()):
        reject()
    from sqlalchemy import UniqueConstraint
    expected_unique = {frozenset(c.columns.keys()) for c in table.constraints if isinstance(c, UniqueConstraint)}
    actual_unique = {frozenset(c["column_names"]) for c in reflected('get_unique_constraints', 3)}
    if expected_unique != actual_unique:
        reject()
    expected_foreign = {(tuple(c.parent.name for c in constraint.elements),
                         constraint.elements[0].column.table.name,
                         tuple(c.column.name for c in constraint.elements))
                        for constraint in table.foreign_key_constraints}
    actual_foreign = {(tuple(c["constrained_columns"]), c["referred_table"], tuple(c["referred_columns"]))
                      for c in reflected('get_foreign_keys', 4)}
    if expected_foreign != actual_foreign:
        reject()


def upgrade(engine):
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            from sqlalchemy import text
            conn.execute(text("SELECT pg_advisory_xact_lock(71398401)"))
        schema_revisions.create(conn, checkfirst=True)
        verify_table(conn, schema_revisions)
        applied = set(conn.execute(select(schema_revisions.c.version)).scalars())
        if applied - REVISIONS.keys():
            raise RuntimeError("Database schema is newer than this software")
        for version, tables in REVISIONS.items():
            if version in applied:
                for name in tables:
                    verify_table(conn, metadata.tables[name])
                continue
            for name in tables:
                table = metadata.tables[name]
                table.create(conn, checkfirst=True)
                verify_table(conn, table)
            if version == 32:
                from .asset_attempts import backfill
                backfill(conn)
            if version == 77:
                from .teams import backfill_memberships
                backfill_memberships(conn)
            if version == 78:
                from .jobs import backfill_emergency_stop_locks
                backfill_emergency_stop_locks(conn)
                from .control import remove_cross_team_grants
                remove_cross_team_grants(conn)
            if version == 79:
                from .authorized_targets import backfill_expiries
                backfill_expiries(conn)
            conn.execute(insert(schema_revisions).values(version=version, applied_at=int(time.time())))
            if version == 3:
                conn.execute(insert(system_controls).values(id="global", emergency_stopped=False))


def require_current(engine):
    with engine.connect() as conn:
        verify_table(conn, schema_revisions)
        applied = set(conn.execute(select(schema_revisions.c.version)).scalars())
        if applied != set(REVISIONS):
            raise RuntimeError("Database needs migration or software version reconciliation")
        # Fresh reflection per call; batch catalog reads without caching decisions.
        names = [name for tables in REVISIONS.values() for name in tables]
        inspector = inspect(conn)
        reflection = (
            set(inspector.get_table_names()),
            inspector.get_multi_columns(filter_names=names),
            inspector.get_multi_pk_constraint(filter_names=names),
            inspector.get_multi_unique_constraints(filter_names=names),
            inspector.get_multi_foreign_keys(filter_names=names),
        )
        for name in names:
            verify_table(conn, metadata.tables[name], reflection=reflection)
