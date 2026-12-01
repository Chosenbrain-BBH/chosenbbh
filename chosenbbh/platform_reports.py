"""Private minimized report-state receipts, separate from local drafts and earnings."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from sqlalchemy import select, insert, update, or_
from .accounts import AccessDenied, audit
from .database import (platform_report_observations as observations, discovery_requests as receipts,
    discovery_approvals as approvals, discovery_runs as runs, users, make_engine)
from .hackerone_reports import ReportRequest, VERSION, validate_object
from .migrations import require_current


def capture(conn, owner, approval, run_id, request, result):
    from .discovery_access import _digest, _request, _now_ms, REPORT_PROFILE
    configuration = approval['configuration']
    if (type(request) is not ReportRequest or configuration['profile'] != REPORT_PROFILE
            or request.report_id not in configuration['report_ids'] or result.get('version') != VERSION
            or len(result['objects']) != 1):
        raise AccessDenied('Reviewed report receipt required')
    row = validate_object(result['objects'][0], request)
    if row['reporter_username'].lower() != configuration['account_reference']:
        raise AccessDenied('Report reporter differs from reviewed account assertion')
    receipt = conn.execute(select(receipts).where(receipts.c.run_id == run_id,
        receipts.c.owner_id == owner, receipts.c.request_sha256 == _digest(_request(request)),
        receipts.c.state == 'received', receipts.c.response_sha256 == result['response_sha256'])).mappings().one()
    metadata = {key: value for key, value in row.items() if key not in {'reporter_username', 'reporter_platform_id'}}
    payload = {'version': VERSION, 'report': metadata, 'source_url': request.url,
        'response_sha256': result['response_sha256'], 'source_authenticity_verified': True,
        'reporter_identifier_sha256': hashlib.sha256(row['reporter_platform_id'].encode()).hexdigest(),
        'reporter_matches_reviewed_account': True, 'platform_account_identity_verified': False,
        'local_submission_linked': False, 'training_truth': False,
        'financial_data': None, 'testing_authorized': False, 'submission_authorized': False}
    now = _now_ms(conn) // 1000
    conn.execute(insert(observations).values(request_id=receipt['id'], owner_id=owner,
        approval_id=approval['id'], payload=payload, payload_sha256=_digest(payload), recorded_at=now,
        expires_at=min(now + configuration['metadata_retention_seconds'], approval['expires_at'])))
    audit(conn, owner, 'platform_report_state_observed', receipt['id'])


def capture_apps(conn, owner, approval, run_id, request, result):
    """Retain only transport-minimized Apps metadata under the reviewed TTL."""
    from .discovery_access import _digest, _request, _now_ms, YESWEHACK_APPS_REPORT_PROFILE
    from .yeswehack_apps_reports import ReportListRequest, VERSION as APPS_VERSION
    config = approval['configuration']
    if (type(request) is not ReportListRequest or config['profile'] != YESWEHACK_APPS_REPORT_PROFILE
            or request.size != config['report_page_size'] or result.get('version') != APPS_VERSION):
        raise AccessDenied('Reviewed Apps report page required')
    receipt = conn.execute(select(receipts).where(receipts.c.run_id == run_id,
        receipts.c.owner_id == owner, receipts.c.request_sha256 == _digest(_request(request)),
        receipts.c.state == 'received', receipts.c.response_sha256 == result['response_sha256'])).mappings().one()
    fields = {'report_id', 'workflow_state', 'program_slug', 'created_at', 'changed_at'}
    if any(type(row) is not dict or set(row) != fields for row in result['objects']):
        raise AccessDenied('Minimized Apps report metadata required')
    payload = {'version': APPS_VERSION, 'reports': result['objects'], 'source_url': request.url,
        'response_sha256': result['response_sha256'], 'source_authenticity_verified': True,
        'platform_account_identity_verified': False, 'local_submission_linked': False,
        'atomic_account_snapshot_verified': False, 'training_truth': False,
        'financial_data': None, 'testing_authorized': False, 'submission_authorized': False}
    now = _now_ms(conn) // 1000
    conn.execute(insert(observations).values(request_id=receipt['id'], owner_id=owner,
        approval_id=approval['id'], payload=payload, payload_sha256=_digest(payload), recorded_at=now,
        expires_at=min(now + config['metadata_retention_seconds'], approval['expires_at'])))
    audit(conn, owner, 'platform_report_state_observed', receipt['id'])


class PlatformReports:
    def __init__(self, engine):
        self.engine = engine

    def history(self, actor, limit=100, *, platform="hackerone"):
        from .discovery_access import REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE
        profiles = {"hackerone": REPORT_PROFILE, "yeswehack": YESWEHACK_APPS_REPORT_PROFILE}
        if platform not in profiles:
            raise ValueError("Supported report history platform required")
        require_current(self.engine)
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError('Bounded platform report history required')
        with self.engine.connect() as conn:
            return self._history(conn, actor, limit, profile=profiles[platform])

    def _history(self, conn, actor, limit, *, request_id=None, approval_id=None, report_id=None, profile=None):
        """Same private provenance gate inside an existing review transaction."""
        from .discovery_access import _digest, _now_ms, _configuration, _binding, _request, REPORT_PROFILE
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'], users.c.active.is_(True),
                users.c.role == actor['role'], users.c.role.in_(['owner', 'researcher']))).first():
            raise AccessDenied('Private platform report history unavailable')
        profile = profile or REPORT_PROFILE
        now = _now_ms(conn) // 1000
        rows = conn.execute(select(observations,
            approvals.c.configuration.label('_configuration'), approvals.c.binding_sha256.label('_binding'),
            approvals.c.approved_by.label('_approver'), approvals.c.expires_at.label('_approval_expiry'),
            receipts.c.request.label('_request'), receipts.c.request_sha256.label('_request_sha'),
            receipts.c.response_sha256.label('_response_sha'),
            runs.c.approval_binding_sha256.label('_recorded_binding'))
            .join(approvals, approvals.c.id == observations.c.approval_id)
            .join(users, users.c.id == approvals.c.approved_by)
            .join(receipts, receipts.c.id == observations.c.request_id).join(runs, runs.c.id == receipts.c.run_id)
            .where(observations.c.owner_id == actor['id'], observations.c.redacted_at.is_(None),
                True if request_id is None else observations.c.request_id == request_id,
                True if approval_id is None else approvals.c.id == approval_id,
                True if report_id is None else receipts.c.request['report_id'].as_string() == report_id,
                approvals.c.configuration['profile'].as_string() == profile,
                approvals.c.owner_id == actor['id'], receipts.c.owner_id == actor['id'], runs.c.owner_id == actor['id'],
                runs.c.approval_id == approvals.c.id,
                observations.c.expires_at > now, approvals.c.active.is_(True), approvals.c.expires_at > now,
                users.c.active.is_(True), users.c.role == 'owner',
                runs.c.state == 'completed').order_by(observations.c.recorded_at.desc(), observations.c.request_id).limit(limit)).mappings()
        result = []
        for row in rows:
            try:
                from .discovery_history import approval_version
                config, historic_expiry, historic_binding = approval_version(conn,
                    approval_id=row['approval_id'], owner_id=actor['id'],
                    approved_by=row['_approver'], configuration=row['_configuration'],
                    expires_at=row['_approval_expiry'], binding_sha256=row['_binding'],
                    recorded_binding_sha256=row['_recorded_binding'])
                payload = row['payload']
                if profile == REPORT_PROFILE:
                    request = ReportRequest(payload['report']['platform_id'])
                    if request.report_id not in config['report_ids']:
                        raise ValueError()
                else:
                    from .yeswehack_apps_reports import ReportListRequest, VERSION as APPS_VERSION
                    request = ReportListRequest(row['_request']['page'], row['_request']['size'])
                    if payload['version'] != APPS_VERSION or request.size != config['report_page_size']:
                        raise ValueError()
                if (config['profile'] != profile
                        or _binding(actor['id'], row['_approver'], config, historic_expiry) != historic_binding
                        or _digest(payload) != row['payload_sha256'] or row['_request'] != _request(request)
                        or _digest(row['_request']) != row['_request_sha']
                        or payload['source_url'] != request.url or payload['response_sha256'] != row['_response_sha']):
                    raise ValueError()
            except (ValueError, TypeError, KeyError):
                raise AccessDenied('Platform observation provenance differs') from None
            projected = {key: row[key] for key in observations.c.keys()}
            if profile == REPORT_PROFILE:
                from .hackerone_reports import state_context
                try:
                    projected['reported_state_context'] = state_context(payload['report']['state'])
                except (ValueError, KeyError, TypeError):
                    raise AccessDenied('Platform report state context unavailable') from None
            result.append(projected)
        return result


    def expire(self, limit=100):
        from .discovery_access import _now_ms
        require_current(self.engine)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('Bounded report retention maintenance required')
        with self.engine.begin() as conn:
            now = _now_ms(conn) // 1000
            ids = list(conn.execute(select(observations.c.request_id).join(approvals,
                approvals.c.id == observations.c.approval_id).where(observations.c.redacted_at.is_(None),
                or_(observations.c.expires_at <= now, approvals.c.active.is_(False), approvals.c.expires_at <= now))
                .order_by(observations.c.expires_at, observations.c.request_id).limit(limit)).scalars())
            changed = 0
            for identifier in ids:
                row = conn.execute(select(observations.c.owner_id).where(observations.c.request_id == identifier)).scalar_one()
                count = conn.execute(update(observations).where(observations.c.request_id == identifier,
                    observations.c.redacted_at.is_(None)).values(payload={}, redacted_at=now)).rowcount
                if count:
                    changed += count
                    audit(conn, row, 'platform_report_metadata_redacted', identifier)
            return changed

    def collect(self, owner, approval_id, request_key, credential_path, *, checkpoint=None, publish_hook=None):
        from .discovery_access import DiscoveryAccess, REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE
        access = DiscoveryAccess(self.engine)
        with self.engine.connect() as conn:
            approval = access._allowed(conn, owner, approval_id, lock=False)
        profile = approval['configuration']['profile']
        if profile not in (REPORT_PROFILE, YESWEHACK_APPS_REPORT_PROFILE):
            raise AccessDenied('Separate report read approval required')
        if checkpoint is not None:
            checkpoint()
        session = access.session(owner, approval_id, request_key, credential_path, checkpoint=checkpoint)
        try:
            if profile == REPORT_PROFILE:
                for identifier in approval['configuration']['report_ids']:
                    if checkpoint is not None:
                        checkpoint()
                    session.get(ReportRequest(identifier))
            else:
                from .yeswehack_apps_reports import ReportListRequest
                request = ReportListRequest(size=approval['configuration']['report_page_size'])
                seen = set()
                advertised_count = None
                while request is not None:
                    if checkpoint is not None:
                        checkpoint()
                    page = session.get(request)
                    if advertised_count is None:
                        advertised_count = page['advertised_object_count']
                    elif page['advertised_object_count'] != advertised_count:
                        raise AccessDenied('Report count changed during pagination')
                    identifiers = {row['report_id'] for row in page['objects']}
                    if seen & identifiers:
                        raise AccessDenied('Report pagination contains repeated identities')
                    seen.update(identifiers)
                    request = page['next_request']
                    # Reserve enforces the exact grant; hold an incomplete collection
                    # without issuing a request beyond its explicit bound.
                    if request is not None and request.page > approval['configuration']['max_requests_per_run']:
                        raise AccessDenied('Report collection exceeds reviewed request bound')
                if len(seen) != advertised_count:
                    raise AccessDenied('Report collection differs from advertised count')
            # The completed-run visibility gate and scheduler lease fence must
            # commit together. Received copies stay private if publication fails.
            with self.engine.begin() as conn:
                access._complete(conn, owner, session.id, session._token)
                if publish_hook is not None:
                    publish_hook(conn, session.id)
            self.expire()
            return session.id
        except Exception:
            access.fail(owner, session.id, session._token)
            raise


def main():
    parser = argparse.ArgumentParser(description='Read explicitly approved HackerOne reports or Apps hunter report pages')
    parser.add_argument('--owner-id', required=True)
    parser.add_argument('--approval-id', required=True)
    parser.add_argument('--request-key', required=True)
    parser.add_argument('--credential-file', type=Path, required=True)
    args = parser.parse_args()
    url = os.environ.get('CHOSENBBH_DATABASE_URL')
    if not url or (url.startswith('sqlite:') and os.environ.get('CHOSENBBH_ENV') != 'development'):
        parser.error('Shared database required; SQLite needs explicit development mode')
    engine = make_engine(url)
    try:
        identifier = PlatformReports(engine).collect(args.owner_id, args.approval_id, args.request_key, args.credential_file)
        print(json.dumps({'completed_read_run': identifier, 'submission_performed': False, 'financial_data': None}))
    finally:
        engine.dispose()


if __name__ == '__main__':
    main()
