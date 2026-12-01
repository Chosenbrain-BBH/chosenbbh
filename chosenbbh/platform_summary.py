"""Bounded receipt evidence for implemented readers, never blanket entitlement."""
import re
from sqlalchemy import select
from .accounts import AccessDenied
from .database import users, discovery_approvals as approvals, discovery_runs as runs, discovery_requests as receipts
from .discovery_access import (PROFILE, INVENTORY_PROFILE, NAMED_PROGRAM_PROFILE, REPORT_PROFILE,
    FINANCIAL_PROFILE, INTIGRITI_PROFILE, BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE, YESWEHACK_APPS_REPORT_PROFILE,
    _configuration, _binding, _digest, _request, DiscoveryRequest, FinancialRequest, ReportRequest,
    IntigritiRequest, BugcrowdRequest, BugcrowdPolicyRequest, YesWeHackRequest, _now_ms)

FEATURES = {
    'hackerone': ('HackerOne', [
        ('programme_information', (PROFILE, INVENTORY_PROFILE), None),
        ('named_programme_information', (NAMED_PROGRAM_PROFILE,), None),
        ('known_report_reads', (REPORT_PROFILE,), None),
        ('earnings_records', (FINANCIAL_PROFILE,), 'earnings'),
        ('payout_records', (FINANCIAL_PROFILE,), 'payouts')]),
    'bugcrowd': ('Bugcrowd', [('programme_metadata', (BUGCROWD_PROFILE,), None),
        ('programme_policy', (BUGCROWD_POLICY_PROFILE,), None)]),
    'intigriti': ('Intigriti', [('programme_information', (INTIGRITI_PROFILE,), None)]),
    'yeswehack': ('YesWeHack', [('programme_information', (YESWEHACK_PROFILE,), None),
        ('hunter_report_metadata', (YESWEHACK_APPS_REPORT_PROFILE,), None)]),
}


def _canonical(profile, value):
    if profile == YESWEHACK_APPS_REPORT_PROFILE:
        from .yeswehack_apps_reports import ReportListRequest
        request = ReportListRequest(value['page'], value['size'])
    elif profile == FINANCIAL_PROFILE:
        request = FinancialRequest(value['resource'], value['page'], value['size'])
    elif profile == REPORT_PROFILE:
        request = ReportRequest(value['report_id'])
    elif profile == INTIGRITI_PROFILE:
        request = IntigritiRequest(value['resource'], value['program_id'], value['version_id'], value['offset'], value['limit'])
    elif profile == BUGCROWD_PROFILE:
        request = BugcrowdRequest(value['offset'], value['limit'])
    elif profile == BUGCROWD_POLICY_PROFILE:
        request = BugcrowdPolicyRequest(value['resource'], value['identity'])
    elif profile == YESWEHACK_PROFILE:
        request = YesWeHackRequest(value['resource'], value['program_id'], value['page'])
    else:
        request = DiscoveryRequest(value['resource'], value['handle'], value['page'], value['size'])
    return _request(request)


def _scope_matches(config, request):
    profile = config['profile']
    if profile == YESWEHACK_APPS_REPORT_PROFILE:
        return request['size'] == config['report_page_size']
    if profile == FINANCIAL_PROFILE:
        return request['resource'] == config['financial_resource']
    if profile == REPORT_PROFILE:
        return request['report_id'] in config['report_ids']
    if profile == NAMED_PROGRAM_PROFILE:
        return (request['handle'] == config['program_review_proposal']['program_handle']
            and request['resource'] in ('program', 'structured_scopes', 'scope_exclusions'))
    if profile == YESWEHACK_PROFILE and request['resource'] == 'program':
        return request['program_id'] in config['program_ids']
    if profile == BUGCROWD_POLICY_PROFILE and request['resource'] in ('program', 'engagements'):
        return request['identity'] in config['program_ids']
    return True


def summary(engine, actor):
    result = {'version': 1, 'platforms': [], 'observed_at': None,
        'basis': 'stored_completed_read_receipts_not_current_credentials_or_entitlements'}
    if actor['role'] == 'reviewer':
        return result
    with engine.connect() as conn:
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.active.is_(True), users.c.role == actor['role'],
                users.c.role.in_(['owner', 'researcher']))).first():
            raise AccessDenied('Platform read history unavailable')
        result['observed_at'] = _now_ms(conn) // 1000
        for platform, (label, features) in FEATURES.items():
            item = {'platform': platform, 'label': label, 'readers': [],
                'account_identity_verified': False, 'current_credentials_verified': False,
                'testing_authorized': False, 'submission_authorized': False}
            for operation, profiles, resource in features:
                query = select(receipts, approvals.c.id.label('_approval_id'), approvals.c.configuration,
                    approvals.c.approved_by, approvals.c.binding_sha256,
                    approvals.c.expires_at.label('approval_expiry'), runs.c.approval_binding_sha256)
                query = query.join(runs, runs.c.id == receipts.c.run_id).join(approvals,
                    approvals.c.id == runs.c.approval_id).where(
                    receipts.c.owner_id == actor['id'], runs.c.owner_id == actor['id'],
                    approvals.c.owner_id == actor['id'], receipts.c.state == 'received',
                    runs.c.state == 'completed', approvals.c.configuration['profile'].as_string().in_(profiles))
                if resource is not None:
                    query = query.where(approvals.c.configuration['financial_resource'].as_string() == resource)
                rows = list(conn.execute(query.order_by(receipts.c.received_at.desc(), receipts.c.id).limit(11)).mappings())
                feature = {'operation': operation, 'reader_implemented': True,
                    'latest_completed_read_at': None, 'state': 'not_verified',
                    'integrity_exclusions': 0, 'history_truncated': len(rows) > 10}
                for row in rows[:10]:
                    try:
                        from .discovery_history import approval_version
                        config, expiry, binding = approval_version(conn,
                            approval_id=row['_approval_id'], owner_id=actor['id'],
                            approved_by=row['approved_by'], configuration=row['configuration'],
                            expires_at=row['approval_expiry'], binding_sha256=row['binding_sha256'],
                            recorded_binding_sha256=row['approval_binding_sha256'])
                        if (row['approval_binding_sha256'] != binding
                                or _digest(row['request']) != row['request_sha256']
                                or _canonical(config['profile'], row['request']) != row['request']
                                or not _scope_matches(config, row['request'])
                                or not isinstance(row['response_sha256'], str)
                                or re.fullmatch(r'[0-9a-f]{64}', row['response_sha256']) is None
                                or type(row['received_at']) is not int or row['received_at'] > result['observed_at']
                                or row['received_at'] < 0):
                            raise ValueError('Receipt commitment differs')
                        feature.update(latest_completed_read_at=row['received_at'], state='read_recorded')
                        break
                    except (ValueError, TypeError, KeyError, AccessDenied):
                        feature['integrity_exclusions'] += 1
                item['readers'].append(feature)
            result['platforms'].append(item)
    return result
