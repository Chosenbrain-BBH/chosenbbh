"""Trusted daemon loop observations, never tenant/provider readiness assertions."""
import time
import uuid
from sqlalchemy import select, insert, update, delete
from sqlalchemy.exc import OperationalError
from .database import process_activity

KINDS = ('source_security_recheck_worker', 'source_security_worker', 'owned_web_recheck_worker', 'owned_web_probe_worker', 'scanner_advisory_worker', 'scanner_worker', 'source_model_worker', 'source_retention_worker', 'source_pipeline_worker', 'configuration_scheduler', 'configuration_worker', 'failure_review_worker', 'report_delivery_worker', 'financial_worker', 'catalog_worker', 'research_worker', 'observation_model_worker', 'controlled_validation_worker', 'scheduler', 'discovery_worker', 'notification_worker', 'advisory_refresh_worker', 'engineering_worker', 'software_recovery_worker', 'software_comparison_worker', 'software_response_worker', 'inventory_retention_worker')
FRESHNESS_SECONDS = 120
RETENTION_SECONDS = 86400


class ProcessActivity:
    def __init__(self, engine, kind):
        if kind not in KINDS:
            raise ValueError('Unknown process kind')
        self.engine, self.kind = engine, kind
        self.identifier = str(uuid.uuid4())
        self.registered = False

    def pulse(self):
        now = int(time.time())
        with self.engine.begin() as conn:
            conn.execute(delete(process_activity).where(process_activity.c.observed_at < now - RETENTION_SECONDS))
            changed = conn.execute(update(process_activity).where(process_activity.c.id == self.identifier).values(
                observed_at=now, stopped=False))
            if changed.rowcount == 0:
                conn.execute(insert(process_activity).values(id=self.identifier, kind=self.kind,
                    observed_at=now, stopped=False))
        self.registered = True

    def stop(self):
        if self.registered:
            try:
                with self.engine.begin() as conn:
                    conn.execute(update(process_activity).where(process_activity.c.id == self.identifier).values(stopped=True))
            except OperationalError:
                # A failed shutdown write leaves an observation to expire, never an endless healthy state.
                pass


def snapshot(conn, now):
    result = {}
    for kind in KINDS:
        latest = conn.execute(select(process_activity.c.observed_at).where(process_activity.c.kind == kind,
            process_activity.c.stopped.is_(False), process_activity.c.observed_at <= now)
            .order_by(process_activity.c.observed_at.desc()).limit(1)).scalar_one_or_none()
        result[kind] = {'status': 'not_observed' if latest is None else
            'recently_observed' if now - latest <= FRESHNESS_SECONDS else 'stale',
            'observed_at': latest}
    return {'basis': 'shared_daemon_loop_heartbeat_not_process_or_tenant_readiness',
        'freshness_seconds': FRESHNESS_SECONDS, 'processes': result}
