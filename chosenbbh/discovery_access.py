"""Durable read-only discovery approvals and once-only request sessions.

No target-testing grants, opportunity promotion, secrets, or default activation.
Each platform shares a conservative installation-wide request bucket.
The daily owner quota conservatively counts requests across all platforms.
Declared account references remain owner assertions, not verified identities.
"""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import secrets
import time
import uuid

from sqlalchemy import select, update, func, cast, BigInteger
from sqlalchemy.exc import DBAPIError

from .accounts import AccessDenied, audit
from .database import (users, operation_controls, system_controls, discovery_approvals as approvals,
    discovery_runs as runs, discovery_requests as requests, discovery_rate_limits as rates,
    discovery_credential_owners as credentials)
from .hackerone_discovery import DiscoveryRequest, DiscoveryResponseInvalid, _handle
from .hackerone_reports import ReportRequest, report_id
from .hackerone_financial import FinancialRequest
from .hackerone_transport import HackerOneReader, credential_metadata
from .intigriti_discovery import DiscoveryRequest as IntigritiRequest
from .intigriti_transport import IntigritiReader, credential_metadata as intigriti_credential_metadata
from .bugcrowd_discovery import DiscoveryRequest as BugcrowdRequest
from .bugcrowd_transport import BugcrowdReader, credential_metadata as bugcrowd_credential_metadata
from .bugcrowd_policy import PolicyRequest as BugcrowdPolicyRequest, identity as bugcrowd_identity
from .bugcrowd_policy_transport import BugcrowdPolicyReader
from .yeswehack_discovery import DiscoveryRequest as YesWeHackRequest, _slug as yeswehack_slug
from .yeswehack_transport import YesWeHackReader, credential_metadata as yeswehack_credential_metadata
from .yeswehack_apps_reports import ReportListRequest as AppsReportRequest
from .yeswehack_apps_transport import YesWeHackAppsReportsReader, credential_metadata as apps_credential_metadata
from .migrations import require_current
from .persistence import conflict_insert, approval_transaction

PROFILE = 'hackerone-read-discovery-v1'
INVENTORY_PROFILE = 'hackerone-program-inventory-v2'
NAMED_PROGRAM_PROFILE = 'hackerone-named-program-review-v1'
REPORT_PROFILE = 'hackerone-known-report-read-v1'
FINANCIAL_PROFILE = 'hackerone-financial-read-v1'
INTIGRITI_PROFILE = 'intigriti-program-read-v1'
BUGCROWD_PROFILE = 'bugcrowd-program-read-v1'
BUGCROWD_POLICY_PROFILE = 'bugcrowd-policy-read-v1'
YESWEHACK_PROFILE = 'yeswehack-program-read-v1'
YESWEHACK_APPS_REPORT_PROFILE = 'yeswehack-apps-hunter-report-read-v1'
CONFIG_FIELDS = {'profile', 'platform', 'account_reference', 'credential_sha256',
    'credential_identifier_sha256', 'policy_reference', 'daily_request_limit', 'max_requests_per_run'}


def _sha(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('SHA-256 commitment required')
    return value


def _key(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 200 or '\x00' in value:
        raise ValueError('Bounded idempotency key required')


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
        separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _configuration(value):
    named = isinstance(value, dict) and value.get('profile') == NAMED_PROGRAM_PROFILE
    report = isinstance(value, dict) and value.get('profile') == REPORT_PROFILE
    financial = isinstance(value, dict) and value.get('profile') == FINANCIAL_PROFILE
    intigriti = isinstance(value, dict) and value.get('profile') == INTIGRITI_PROFILE
    yeswehack = isinstance(value, dict) and value.get('profile') == YESWEHACK_PROFILE
    apps = isinstance(value, dict) and value.get('profile') == YESWEHACK_APPS_REPORT_PROFILE
    policy = isinstance(value, dict) and value.get('profile') == BUGCROWD_POLICY_PROFILE
    bugcrowd = isinstance(value, dict) and value.get('profile') in (BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE)
    fields = CONFIG_FIELDS
    if named:
        fields = fields | {'program_review_proposal', 'program_review_sha256',
            'policy_text_retention_approved', 'audit_metadata_retention_approved'}
        if 'max_runs_per_approval' in value:
            fields = fields | {'max_runs_per_approval'}
            if type(value['max_runs_per_approval']) is not int or value['max_runs_per_approval'] != 1:
                raise ValueError('One-shot named-program approval requires exactly one run')
    if intigriti or bugcrowd or yeswehack:
        fields = fields | {'metadata_retention_seconds', 'audit_metadata_retention_approved'}
    if apps:
        fields = fields | {'metadata_retention_seconds', 'audit_metadata_retention_approved', 'report_page_size'}
    if policy or yeswehack:
        fields = fields | {'program_ids', 'policy_text_retention_approved'}
    if report or financial:
        fields = fields | {'metadata_retention_seconds', 'audit_metadata_retention_approved',
            'report_ids' if report else 'financial_resource'}
    if (not isinstance(value, dict) or set(value) != fields or not isinstance(value['profile'], str)
            or value['profile'] not in {PROFILE, INVENTORY_PROFILE, NAMED_PROGRAM_PROFILE, REPORT_PROFILE, FINANCIAL_PROFILE, INTIGRITI_PROFILE, BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE, YESWEHACK_APPS_REPORT_PROFILE}
            or value['platform'] != ('yeswehack' if yeswehack or apps else 'bugcrowd' if bugcrowd else 'intigriti' if intigriti else 'hackerone') or _handle(value['account_reference']) != value['account_reference'].lower()
            or not isinstance(value['policy_reference'], str) or not 1 <= len(value['policy_reference']) <= 2000
            or '\x00' in value['policy_reference']
            or type(value['daily_request_limit']) is not int or not 1 <= value['daily_request_limit'] <= 1000
            or type(value['max_requests_per_run']) is not int or not 1 <= value['max_requests_per_run'] <= 100):
        raise ValueError('Exact reviewed read-only discovery profile required')
    if named:
        proposal = value['program_review_proposal']
        if (not isinstance(proposal, dict)
                or _digest(proposal) != _sha(value['program_review_sha256'])
                or value['policy_text_retention_approved'] is not True
                or value['audit_metadata_retention_approved'] is not True
                or value['max_requests_per_run'] != proposal.get('max_requests')
                or value['daily_request_limit'] < value['max_requests_per_run']
                or any(value[key] != proposal.get(key) for key in (
                    'account_reference', 'credential_sha256', 'credential_identifier_sha256'))):
            raise ValueError('Exact named-program proposal and retention consent required')
    if report or financial or intigriti or bugcrowd or yeswehack or apps:
        if (type(value['metadata_retention_seconds']) is not int
                or value['audit_metadata_retention_approved'] is not True
                or not 3600 <= value['metadata_retention_seconds'] <= 30 * 86400):
            raise ValueError('Reviewed metadata lifetime required')
    if apps:
        AppsReportRequest(size=value['report_page_size'])
        if value['metadata_retention_seconds'] > 86400:
            raise ValueError('Apps report metadata requires at most 24 hours')
    if policy or yeswehack:
        ids = value['program_ids']
        if (type(ids) is not list or not 1 <= len(ids) <= 20
                or any((yeswehack_slug if yeswehack else bugcrowd_identity)(item) != item for item in ids)
                or ids != sorted(set(ids)) or value['policy_text_retention_approved'] is not True
                or value['max_requests_per_run'] < 2):
            raise ValueError('Named programs and separate policy-text retention consent required')
    if financial:
        FinancialRequest(value['financial_resource'])
    if report:
        ids = value['report_ids']
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 10
                or len(ids) > value['max_requests_per_run'] or len(ids) > value['daily_request_limit']
                or any(report_id(item) != item for item in ids) or ids != sorted(set(ids))
                or type(value['metadata_retention_seconds']) is not int
                or value['audit_metadata_retention_approved'] is not True
                or not 3600 <= value['metadata_retention_seconds'] <= 30 * 86400):
            raise ValueError('Exact report IDs and reviewed metadata lifetime required')
    _sha(value['credential_sha256'])
    _sha(value['credential_identifier_sha256'])


def _binding(owner, approver, configuration, expires):
    return _digest({'owner_id': owner, 'approved_by': approver,
        'configuration': configuration, 'expires_at': expires})


def _now_ms(conn):
    # Use the database clock rather than independent worker host clocks.
    # PostgreSQL integer casts round numeric values; floor first so a
    # submillisecond event cannot be recorded in the next millisecond/second.
    expression = (func.floor(func.extract('epoch', func.clock_timestamp()) * 1000)
        if conn.dialect.name == 'postgresql'
        else (func.julianday('now') - 2440587.5) * 86400000)
    return conn.execute(select(cast(expression, BigInteger))).scalar_one()


def _request(request):
    if type(request) is AppsReportRequest:
        checked = AppsReportRequest(request.page,request.size)
        return {'resource':'hunter_report_list','page':checked.page,'size':checked.size,'url':checked.url}
    if type(request) is YesWeHackRequest:
        checked = YesWeHackRequest(request.resource, request.program_id, request.page)
        return {'resource': checked.resource, 'program_id': checked.program_id, 'page': checked.page, 'url': checked.url}
    if type(request) is BugcrowdPolicyRequest:
        checked = BugcrowdPolicyRequest(request.resource, request.identity)
        return {'resource': checked.resource, 'identity': checked.identity, 'url': checked.url}
    if type(request) is BugcrowdRequest:
        checked = BugcrowdRequest(request.offset, request.limit)
        return {'resource': checked.resource, 'offset': checked.offset, 'limit': checked.limit, 'url': checked.url}
    if type(request) is IntigritiRequest:
        checked = IntigritiRequest(request.resource, request.program_id, request.version_id, request.offset, request.limit)
        return {'resource': checked.resource, 'program_id': checked.program_id,
            'version_id': checked.version_id, 'offset': checked.offset, 'limit': checked.limit, 'url': checked.url}
    if type(request) is FinancialRequest:
        checked = FinancialRequest(request.resource, request.page, request.size)
        return {'resource':checked.resource, 'page':checked.page, 'size':checked.size, 'url':checked.url}
    if type(request) is ReportRequest:
        checked = ReportRequest(request.report_id)
        return {'resource': checked.resource, 'report_id': checked.report_id, 'url': checked.url}
    if type(request) is not DiscoveryRequest:
        raise ValueError('Exact discovery request required')
    checked = DiscoveryRequest(request.resource, request.handle, request.page, request.size)
    return {'resource': checked.resource, 'handle': checked.handle,
        'page': checked.page, 'size': checked.size, 'url': checked.url}


class DiscoveryAccess:
    def __init__(self, engine):
        self.engine = engine

    def approve(self, approver_id, owner_id, *, account_reference, credential_sha256,
                credential_identifier_sha256, policy_reference, expires_at,
                daily_request_limit, max_requests_per_run, request_key, profile=PROFILE,
                report_ids=None, metadata_retention_seconds=None, audit_metadata_retention_approved=None,
                financial_resource=None, program_ids=None, policy_text_retention_approved=None,
                program_review_proposal=None, program_review_sha256=None, max_runs_per_approval=None,
                report_page_size=None, _connection=None):
        require_current(self.engine)
        _key(request_key)
        configuration = {'profile': profile, 'platform': 'yeswehack' if profile in (YESWEHACK_PROFILE,YESWEHACK_APPS_REPORT_PROFILE) else 'bugcrowd' if profile in (BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE) else 'intigriti' if profile == INTIGRITI_PROFILE else 'hackerone',
            'account_reference': _handle(account_reference).lower(),
            'credential_sha256': credential_sha256,
            'credential_identifier_sha256': credential_identifier_sha256,
            'policy_reference': policy_reference, 'daily_request_limit': daily_request_limit,
            'max_requests_per_run': max_requests_per_run}
        if profile == NAMED_PROGRAM_PROFILE:
            if program_ids is not None or report_ids is not None or metadata_retention_seconds is not None:
                raise ValueError('Named program review has no unrelated resource allowance')
            configuration.update(program_review_proposal=program_review_proposal,
                program_review_sha256=program_review_sha256,
                policy_text_retention_approved=policy_text_retention_approved,
                audit_metadata_retention_approved=audit_metadata_retention_approved)
            if max_runs_per_approval is not None:
                configuration['max_runs_per_approval'] = max_runs_per_approval
        elif program_review_proposal is not None or program_review_sha256 is not None:
            raise ValueError('Program proposal requires its separate named review profile')
        if profile != NAMED_PROGRAM_PROFILE and max_runs_per_approval is not None:
            raise ValueError('One-shot run limit requires the named-program profile')
        if profile in (BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE):
            configuration.update(program_ids=program_ids, policy_text_retention_approved=policy_text_retention_approved)
        elif profile != NAMED_PROGRAM_PROFILE and (program_ids is not None or policy_text_retention_approved is not None):
            raise ValueError('Policy terms require separate policy consent')
        if profile == YESWEHACK_APPS_REPORT_PROFILE:
            if report_ids is not None or financial_resource is not None:
                raise ValueError('Apps report metadata grants no financial or known-report reads')
            configuration.update(report_page_size=report_page_size,metadata_retention_seconds=metadata_retention_seconds,
                audit_metadata_retention_approved=audit_metadata_retention_approved)
        elif profile in (INTIGRITI_PROFILE, BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE, YESWEHACK_PROFILE):
            if report_ids is not None or financial_resource is not None:
                raise ValueError('Program discovery has no report/financial read permission')
            configuration.update(metadata_retention_seconds=metadata_retention_seconds,
                audit_metadata_retention_approved=audit_metadata_retention_approved)
        elif profile == REPORT_PROFILE:
            configuration.update(report_ids=report_ids, metadata_retention_seconds=metadata_retention_seconds,
                audit_metadata_retention_approved=audit_metadata_retention_approved)
        elif profile == FINANCIAL_PROFILE:
            if report_ids is not None:
                raise ValueError('Financial approval has no report-read IDs')
            configuration.update(financial_resource=financial_resource,
                metadata_retention_seconds=metadata_retention_seconds,
                audit_metadata_retention_approved=audit_metadata_retention_approved)
        elif profile != NAMED_PROGRAM_PROFILE and (report_ids is not None or metadata_retention_seconds is not None or audit_metadata_retention_approved is not None):
            raise ValueError('Report metadata requires a separate reviewed profile')
        if profile != FINANCIAL_PROFILE and financial_resource is not None:
            raise ValueError('Financial resource requires its separate reviewed profile')
        if profile != YESWEHACK_APPS_REPORT_PROFILE and report_page_size is not None:
            raise ValueError('Apps page size requires a separate Apps report profile')
        _configuration(configuration)
        if (not isinstance(expires_at, datetime) or expires_at.tzinfo is None
                or expires_at.utcoffset() is None):
            raise ValueError('Timezone-aware discovery expiry required')
        expires = int(expires_at.timestamp())
        binding = _binding(owner_id, approver_id, configuration, expires)
        identifier = str(uuid.uuid4())
        with approval_transaction(self.engine, _connection) as conn:
            now = _now_ms(conn) // 1000
            if not now < expires <= now + 30 * 86400:
                raise ValueError('Discovery approval must expire within thirty days')
            self._accounts(conn, owner_id, approver_id, lock=True)
            if profile == NAMED_PROGRAM_PROFILE:
                self._named_program_binding(conn, owner_id, configuration, expires)
            # Token identifiers can never migrate silently to another tenant,
            # including through expired/revoked approvals or a new file layout.
            conn.execute(conflict_insert(conn, credentials).values(
                identifier_sha256=credential_identifier_sha256, owner_id=owner_id, created_at=now)
                .on_conflict_do_nothing(index_elements=[credentials.c.identifier_sha256]))
            if conn.execute(select(credentials.c.owner_id).where(
                    credentials.c.identifier_sha256 == credential_identifier_sha256)).scalar_one() != owner_id:
                raise AccessDenied('Discovery credential is bound to another tenant')
            conn.execute(conflict_insert(conn, approvals).values(id=identifier,
                owner_id=owner_id, approved_by=approver_id, request_key=request_key,
                configuration=configuration, binding_sha256=binding, expires_at=expires,
                active=True, created_at=now).on_conflict_do_nothing(
                    index_elements=[approvals.c.owner_id, approvals.c.request_key]))
            row = conn.execute(select(approvals).where(approvals.c.owner_id == owner_id,
                approvals.c.request_key == request_key)).mappings().one()
            if (row['binding_sha256'] != binding
                    or _binding(row['owner_id'], row['approved_by'], row['configuration'], row['expires_at']) != binding
                    or not row['active'] or row['expires_at'] <= now):
                raise AccessDenied('Approval replay cannot change or renew discovery permission')
            conn.execute(conflict_insert(conn, operation_controls).values(owner_id=owner_id,
                paused=False, daily_run_limit=10).on_conflict_do_nothing(index_elements=[operation_controls.c.owner_id]))
            if row['id'] == identifier:
                audit(conn, approver_id, 'discovery_read_approval_registered', identifier)
            return row['id']

    def _accounts(self, conn, owner_id, approver_id, *, lock):
        for identifier, roles in sorted({owner_id: ('owner', 'researcher'), approver_id: ('owner',)}.items()):
            if lock:
                found = conn.execute(update(users).where(users.c.id == identifier,
                    users.c.active.is_(True), users.c.role.in_(roles)).values(active=True)).rowcount == 1
            else:
                found = conn.execute(select(users.c.id).where(users.c.id == identifier,
                    users.c.active.is_(True), users.c.role.in_(roles))).first()
            if not found:
                raise AccessDenied('Discovery requires active research and approving accounts')

    def _allowed(self, conn, owner_id, approval_id, *, lock, _transport=False, _startup=False):
        if _transport and lock:raise AccessDenied('Transport check cannot replace transactional validation')
        if type(_startup) is not bool or _startup and (lock or _transport):
            raise AccessDenied('Startup metadata cannot authorize execution or transport')
        if lock:
            system = conn.execute(update(system_controls).where(system_controls.c.id == 'global',
                system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount == 1
            control = conn.execute(update(operation_controls).where(operation_controls.c.owner_id == owner_id,
                operation_controls.c.paused.is_(False)).values(paused=False)).rowcount == 1
        else:
            system = conn.execute(select(system_controls.c.id).where(system_controls.c.id == 'global',
                True if _startup else system_controls.c.emergency_stopped.is_(False))).first()
            control = conn.execute(select(operation_controls.c.owner_id).where(operation_controls.c.owner_id == owner_id,
                True if _startup else operation_controls.c.paused.is_(False))).first()
        if not system or not control:
            raise AccessDenied('Discovery is stopped or paused')
        row = conn.execute(select(approvals).where(approvals.c.id == approval_id,
            approvals.c.owner_id == owner_id)).mappings().first()
        if not row:
            raise AccessDenied('Discovery approval unavailable')
        self._accounts(conn, owner_id, row['approved_by'], lock=lock)
        if lock:
            if conn.execute(update(approvals).where(approvals.c.id == approval_id,
                    approvals.c.active.is_(True), approvals.c.expires_at > _now_ms(conn) // 1000)
                    .values(active=True)).rowcount != 1:
                raise AccessDenied('Discovery approval unavailable')
            row = conn.execute(select(approvals).where(approvals.c.id == approval_id)).mappings().one()
        if not row['active'] or row['expires_at'] <= _now_ms(conn) // 1000:
            raise AccessDenied('Discovery approval unavailable')
        try:
            _configuration(row['configuration'])
            if _binding(row['owner_id'], row['approved_by'], row['configuration'], row['expires_at']) != row['binding_sha256']:
                raise ValueError()
        except (ValueError, TypeError, KeyError):
            raise AccessDenied('Discovery approval binding differs') from None
        if row['configuration']['profile'] == INVENTORY_PROFILE:
            from .inventory_retention import check
            check(conn, owner_id, required=True, collection=True)
        if row['configuration']['profile'] == NAMED_PROGRAM_PROFILE:
            if _transport:
                self._named_program_transport_binding(conn,owner_id,row['configuration'],row['expires_at'])
            else:
                self._named_program_binding(conn, owner_id, row['configuration'], row['expires_at'])
        credential_owner = conn.execute(select(credentials.c.owner_id).where(
            credentials.c.identifier_sha256 == row['configuration']['credential_identifier_sha256'])).scalar_one_or_none()
        if credential_owner != owner_id:
            raise AccessDenied('Discovery credential binding unavailable')
        return dict(row)

    def _named_program_transport_binding(self,conn,owner_id,configuration,expires):
        """Live commitments during I/O; full content proof surrounds each request.

        No cross-checkpoint permission cache. Request reservation, receipt storage
        and final publication still reconstruct and validate all source content.
        """
        from .database import opportunity_programs,discovery_pages
        from .opportunities import Opportunities
        from .inventory_retention import check
        proposal=configuration['program_review_proposal']
        state=check(conn,owner_id,required=True,collection=True)
        if (state['expires_at_ms'] is None or expires*1000>state['expires_at_ms']
                or state['configuration']['retention_seconds']>proposal['retention_seconds']):
            raise AccessDenied('Named programme retention binding unavailable')
        head=Opportunities(self.engine)._head(conn,owner_id)
        if (not head or head['id']!=proposal['catalog_id'] or head['payload_sha256']!=proposal['catalog_payload_sha256']
                or head['payload']['approval_id']!=proposal['catalog_approval_id']
                or head['payload']['approval_binding_sha256']!=proposal['catalog_approval_binding_sha256']):
            raise AccessDenied('Named programme catalogue commitment changed')
        original=conn.execute(select(approvals).where(approvals.c.id==proposal['catalog_approval_id'],
            approvals.c.owner_id==owner_id)).mappings().first()
        if (not original or original['binding_sha256']!=proposal['catalog_approval_binding_sha256']
                or _binding(original['owner_id'],original['approved_by'],original['configuration'],original['expires_at'])!=original['binding_sha256']
                or original['configuration']['profile']!=INVENTORY_PROFILE
                or any(original['configuration'][key]!=proposal[key] for key in
                    ('account_reference','credential_sha256','credential_identifier_sha256'))):
            raise AccessDenied('Named programme account provenance changed')
        source_run=conn.execute(select(runs).where(runs.c.id==head['run_id'],runs.c.owner_id==owner_id)).mappings().first()
        if (not source_run or source_run['state']!='completed' or source_run['approval_id']!=original['id']
                or source_run['approval_binding_sha256']!=original['binding_sha256']):
            raise AccessDenied('Named programme catalogue run changed')
        program=conn.execute(select(opportunity_programs).where(opportunity_programs.c.owner_id==owner_id,
            opportunity_programs.c.platform_id==proposal['platform_id'])).mappings().first()
        if (not program or program['catalog_id']!=head['id'] or program['handle']!=proposal['program_handle']
                or _digest(program['entry'])!=proposal['catalog_entry_sha256']):
            raise AccessDenied('Named programme entry commitment changed')
        sources=head['payload']['sources']
        if not isinstance(sources,list) or not 1<=len(sources)<=100:
            raise AccessDenied('Bounded catalogue source commitments required')
        ids=[value['request_id'] for value in sources]
        if len(set(ids))!=len(ids) or program['page_id'] not in ids:
            raise AccessDenied('Named programme source commitments changed')
        rows={row['request_id']:row for row in conn.execute(select(discovery_pages.c.request_id,
            discovery_pages.c.payload_sha256,discovery_pages.c.payload['retrieved_at'].label('collected'))
            .where(discovery_pages.c.owner_id==owner_id,discovery_pages.c.run_id==head['run_id'],
                discovery_pages.c.request_id.in_(ids))).mappings()}
        receipts={row['id']:row for row in conn.execute(select(requests).where(
            requests.c.owner_id==owner_id,requests.c.run_id==head['run_id']).limit(101)).mappings()}
        if len(receipts)!=len(ids):raise AccessDenied('Named programme receipt commitments changed')
        now=_now_ms(conn)//1000
        total=0
        for source in sources:
            row=rows.get(source['request_id'])
            receipt=receipts.get(source['request_id'])
            if (not receipt or receipt['state']!='received' or receipt['request']!=source['request']
                    or receipt['request_sha256']!=_digest(source['request'])
                    or receipt['response_sha256']!=source['response_sha256']
                    or type(receipt['object_count']) is not int or not 0<=receipt['object_count']<=100):
                raise AccessDenied('Named programme receipt commitment changed')
            total+=receipt['object_count']
            if (not row or row['payload_sha256']!=source['payload_sha256']
                    or type(row['collected']) is not int or not 0<=now-row['collected']<=86400):
                raise AccessDenied('Named programme source commitment or freshness changed')
        if total!=head['payload']['program_count']:
            raise AccessDenied('Named programme catalogue cardinality changed')

    def _named_program_binding(self, conn, owner_id, configuration, expires):
        from .opportunities import Opportunities
        from .inventory_retention import check
        role = conn.execute(select(users.c.role).where(users.c.id == owner_id)).scalar_one()
        Opportunities(self.engine)._validate_program_review_proposal(conn,
            {'id':owner_id, 'role':role}, configuration['program_review_proposal'],
            configuration['program_review_sha256'])
        state = check(conn, owner_id, required=True, collection=True)
        proposal = configuration['program_review_proposal']
        # Never extend the existing catalog lifecycle or promise a shorter
        # lifetime than the actual installed retention policy enforces.
        if (state['expires_at_ms'] is None or expires * 1000 > state['expires_at_ms']
                or state['configuration']['retention_seconds'] > proposal['retention_seconds']):
            raise AccessDenied('Named program approval exceeds enforced catalog retention')

    def rotate_yeswehack_apps_credential(self, approver_id, owner_id, approval_id, *,
            expected_binding_sha256, credential_path, reviewed_credential_sha256):
        """Explicit operator rotation, preserving resource scope and quota history.

        Existing schedule bindings remain held until separately rebound. No
        expiry extension, account verification claim or automatic activation.
        """
        from .yeswehack_apps_transport import credential_metadata
        require_current(self.engine)
        _sha(expected_binding_sha256)
        _sha(reviewed_credential_sha256)
        metadata = credential_metadata(credential_path)
        if metadata['credential_sha256'] != reviewed_credential_sha256:
            raise AccessDenied('Renewed credential differs from operator review')
        with approval_transaction(self.engine, None) as conn:
            row = self._allowed(conn, owner_id, approval_id, lock=True)
            if (row['approved_by'] != approver_id
                    or row['binding_sha256'] != expected_binding_sha256
                    or row['configuration']['profile'] != YESWEHACK_APPS_REPORT_PROFILE):
                raise AccessDenied('Exact approving owner and current Apps binding required')
            configuration = dict(row['configuration'])
            if configuration['credential_sha256'] == metadata['credential_sha256']:
                raise AccessDenied('Credential rotation requires a changed credential')
            identifier = metadata['credential_identifier_sha256']
            conn.execute(conflict_insert(conn, credentials).values(
                identifier_sha256=identifier, owner_id=owner_id,
                created_at=_now_ms(conn) // 1000).on_conflict_do_nothing(
                    index_elements=[credentials.c.identifier_sha256]))
            if conn.execute(select(credentials.c.owner_id).where(
                    credentials.c.identifier_sha256 == identifier)).scalar_one() != owner_id:
                raise AccessDenied('Renewed credential belongs to another tenant')
            configuration.update(credential_sha256=metadata['credential_sha256'],
                                 credential_identifier_sha256=identifier)
            from .database import discovery_approval_versions as versions
            conn.execute(conflict_insert(conn, versions).values(
                approval_id=approval_id, binding_sha256=row['binding_sha256'],
                owner_id=owner_id, approved_by=approver_id,
                configuration=row['configuration'], expires_at=row['expires_at'],
                recorded_at=_now_ms(conn) // 1000).on_conflict_do_nothing(
                    index_elements=[versions.c.approval_id, versions.c.binding_sha256]))
            expires = min(row['expires_at'], metadata['expires_at'])
            binding = _binding(owner_id, approver_id, configuration, expires)
            conn.execute(update(approvals).where(approvals.c.id == approval_id).values(
                configuration=configuration, expires_at=expires, binding_sha256=binding))
            audit(conn, approver_id, 'yeswehack_apps_credential_rotated', approval_id)
            return {'approval_id': approval_id, 'binding_sha256': binding,
                    'expires_at': expires, 'schedule_rebinding_required': True,
                    'account_identity_verified': False}

    def revoke(self, approver_id, approval_id, *, _connection=None):
        require_current(self.engine)
        with approval_transaction(self.engine, _connection) as conn:
            # Match queue/request lock order while allowing revocation during stop.
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            if conn.execute(update(users).where(users.c.id == approver_id,
                    users.c.active.is_(True), users.c.role == 'owner').values(active=True)).rowcount != 1:
                raise AccessDenied('Discovery revocation requires its active approving owner')
            if conn.execute(update(approvals).where(approvals.c.id == approval_id,
                    approvals.c.approved_by == approver_id).values(active=False)).rowcount != 1:
                raise AccessDenied('Discovery approval unavailable')
            from .database import discovery_schedules, discovery_jobs
            selected = select(discovery_schedules.c.id).where(
                discovery_schedules.c.approval_id == approval_id)
            conn.execute(update(discovery_jobs).where(
                discovery_jobs.c.schedule_id.in_(selected), discovery_jobs.c.state == 'queued')
                .values(state='blocked_requires_review', finished_at=_now_ms(conn) // 1000))
            conn.execute(update(discovery_schedules).where(
                discovery_schedules.c.approval_id == approval_id).values(enabled=False))
            audit(conn, approver_id, 'discovery_read_approval_revoked', approval_id)

    def start(self, owner_id, approval_id, request_key):
        require_current(self.engine)
        _key(request_key)
        identifier, token = str(uuid.uuid4()), secrets.token_hex(32)
        # Admit at most two retries within three monotonic seconds. This does
        # not bound a running statement: existing driver timeouts still apply.
        retry_until = time.monotonic() + 3
        for attempt in range(3):
            retry_error = None
            with self.engine.connect() as conn:
                with conn.begin() as transaction:
                    try:
                        approval = self._allowed(conn, owner_id, approval_id, lock=True)
                        # Count every state; failed/complete runs consume one-shot grants.
                        if approval['configuration'].get('max_runs_per_approval') == 1 and conn.execute(
                                select(runs.c.id).where(runs.c.approval_id == approval_id).limit(1)).first():
                            raise AccessDenied('One-shot discovery approval already consumed; fresh approval required')
                        now = _now_ms(conn) // 1000
                        conn.execute(conflict_insert(conn, runs).values(id=identifier, owner_id=owner_id,
                            approval_id=approval_id, approval_binding_sha256=approval['binding_sha256'], request_key=request_key,
                            token_digest=hashlib.sha256(token.encode()).hexdigest(), state='running',
                            expires_at=min(approval['expires_at'], now + 900), created_at=now)
                            .on_conflict_do_nothing(index_elements=[runs.c.owner_id, runs.c.request_key]))
                        created = conn.execute(select(runs.c.id).where(runs.c.owner_id == owner_id,
                            runs.c.request_key == request_key)).scalar_one()
                        if created != identifier:
                            raise AccessDenied('Discovery run already recorded; automatic replay is forbidden')
                        audit(conn, owner_id, 'discovery_read_session_started', identifier)
                    except DBAPIError as error:
                        if (conn.dialect.name != 'postgresql' or conn.dialect.driver != 'psycopg'
                                or not isinstance(error.orig, conn.dialect.dbapi.errors.LockNotAvailable)
                                or error.orig.sqlstate != '55P03' or error.connection_invalidated
                                or conn.invalidated or conn.closed):
                            raise
                        # Only a known statement lock failure is eligible. A
                        # rollback failure propagates, as do commit/close errors
                        # outside this catch. No provider or request exists here.
                        transaction.rollback()
                        if conn.invalidated or conn.closed or conn.in_transaction():
                            raise
                        retry_error = error
            if retry_error is None:
                return identifier, token
            if attempt == 2 or time.monotonic() + .05 >= retry_until:
                raise retry_error
            time.sleep(.05)
            if time.monotonic() >= retry_until:
                raise retry_error

    def _run(self, conn, owner_id, run_id, token, *, lock, _transport=False):
        if not isinstance(token, str) or not re.fullmatch('[0-9a-f]{64}', token):
            raise AccessDenied('Discovery session unavailable')
        row = conn.execute(select(runs).where(runs.c.id == run_id,
            runs.c.owner_id == owner_id)).mappings().first()
        if not row or not hmac.compare_digest(row['token_digest'], hashlib.sha256(token.encode()).hexdigest()):
            raise AccessDenied('Discovery session unavailable')
        approval = self._allowed(conn, owner_id, row['approval_id'], lock=lock,_transport=_transport)
        if lock:
            if conn.execute(update(runs).where(runs.c.id == run_id, runs.c.state == 'running',
                    runs.c.expires_at > _now_ms(conn) // 1000).values(state='running')).rowcount != 1:
                raise AccessDenied('Discovery session is expired or terminal')
            row = conn.execute(select(runs).where(runs.c.id == run_id)).mappings().one()
        if (row['state'] != 'running' or row['expires_at'] <= _now_ms(conn) // 1000
                or row['approval_id'] != approval['id']
                or row['approval_binding_sha256'] != approval['binding_sha256']):
            raise AccessDenied('Discovery session binding is expired, terminal or changed')
        return dict(row), approval

    def check(self, owner_id, run_id, token):
        with self.engine.connect() as conn:
            _, approval = self._run(conn, owner_id, run_id, token, lock=False)
            return approval

    def _check_transport(self,owner_id,run_id,token):
        with self.engine.connect() as conn:
            _,approval=self._run(conn,owner_id,run_id,token,lock=False,_transport=True)
            return approval

    def _reserve_once(self, owner_id, run_id, token, request):
        metadata = _request(request)
        digest = _digest(metadata)
        with self.engine.begin() as conn:
            _, approval = self._run(conn, owner_id, run_id, token, lock=True)
            profile = approval['configuration']['profile']
            if ((type(request) is AppsReportRequest) != (profile == YESWEHACK_APPS_REPORT_PROFILE)
                    or type(request) is AppsReportRequest and request.size != approval['configuration']['report_page_size']
                    or (type(request) is YesWeHackRequest) != (profile == YESWEHACK_PROFILE)
                    or type(request) is YesWeHackRequest and request.resource == 'program' and request.program_id not in approval['configuration']['program_ids']
                    or (type(request) is IntigritiRequest) != (profile == INTIGRITI_PROFILE)
                    or (type(request) is BugcrowdRequest) != (profile == BUGCROWD_PROFILE)
                    or (type(request) is BugcrowdPolicyRequest) != (profile == BUGCROWD_POLICY_PROFILE)
                    or (type(request) is FinancialRequest) != (profile == FINANCIAL_PROFILE)
                    or type(request) is FinancialRequest and request.resource != approval['configuration']['financial_resource']
                    or (type(request) is ReportRequest) != (profile == REPORT_PROFILE)
                    or type(request) is ReportRequest and request.report_id not in approval['configuration']['report_ids']):
                raise AccessDenied('Request differs from reviewed report/discovery boundary')
            if type(request) is BugcrowdPolicyRequest:
                from .bugcrowd_policies import authorize_request
                authorize_request(conn, owner_id, run_id, request, approval['configuration'])
            if profile == NAMED_PROGRAM_PROFILE:
                from .named_program_review import authorize_request
                authorize_request(conn, owner_id, run_id, request, approval['configuration'])
            if type(request) is DiscoveryRequest and request.resource in {'program', 'scope_exclusions'} and profile not in (INVENTORY_PROFILE, NAMED_PROGRAM_PROFILE):
                raise AccessDenied('Extended inventory endpoint requires a new reviewed approval')
            if conn.execute(select(requests.c.id).where(requests.c.run_id == run_id,
                    requests.c.request_sha256 == digest)).first():
                raise AccessDenied('Discovery request cannot be replayed')
            count = conn.execute(select(func.count()).select_from(requests).where(requests.c.run_id == run_id)).scalar_one()
            now = _now_ms(conn)
            start = now // 86400000 * 86400000
            used = conn.execute(select(func.count()).select_from(requests).where(requests.c.owner_id == owner_id,
                requests.c.reserved_at_ms >= start, requests.c.reserved_at_ms < start + 86400000)).scalar_one()
            configuration = approval['configuration']
            if count >= configuration['max_requests_per_run'] or used >= configuration['daily_request_limit']:
                raise AccessDenied('Discovery request quota exhausted')
            conn.execute(conflict_insert(conn, rates).values(platform=configuration['platform'], next_request_at_ms=0)
                .on_conflict_do_nothing(index_elements=[rates.c.platform]))
            advanced = conn.execute(update(rates).where(rates.c.platform == configuration['platform'],
                rates.c.next_request_at_ms <= now).values(next_request_at_ms=now + 1250)).rowcount
            if advanced != 1:
                next_at = conn.execute(select(rates.c.next_request_at_ms).where(rates.c.platform == configuration['platform'])).scalar_one()
                return max(.001, (next_at - now) / 1000)
            inserted = conn.execute(conflict_insert(conn, requests).values(id=str(uuid.uuid4()), run_id=run_id,
                owner_id=owner_id, request_sha256=digest, request=metadata,
                state='reserved', reserved_at_ms=now).on_conflict_do_nothing(
                    index_elements=[requests.c.run_id, requests.c.request_sha256]).returning(requests.c.id)).scalar_one_or_none()
            if inserted is None:
                raise AccessDenied('Discovery request cannot be replayed')
            # Account/global-control row locks serialize every quota reservation.
            audit(conn, owner_id, 'discovery_request_reserved', run_id)
            return 0

    def reserve(self, owner_id, run_id, token, request):
        while True:
            wait = self._reserve_once(owner_id, run_id, token, request)
            if wait == 0:
                return
            self.check(owner_id, run_id, token)
            time.sleep(min(wait, .1))

    def receive(self, owner_id, run_id, token, request, result):
        metadata = _request(request)
        if (not isinstance(result, dict) or result.get('source_url') != metadata['url']
                or result.get('source_authenticity_verified') is not True
                or result.get('testing_authorized') is not False or result.get('submission_authorized') is not False
                or not isinstance(result.get('objects'), list)
                or len(result['objects']) > (request.size if type(request) is FinancialRequest else request.object_limit)):
            raise ValueError('Transport-bound minimized discovery receipt required')
        response_sha = _sha(result.get('response_sha256'))
        with self.engine.begin() as conn:
            _, approval = self._run(conn, owner_id, run_id, token, lock=True)
            changed = conn.execute(update(requests).where(requests.c.run_id == run_id,
                requests.c.owner_id == owner_id, requests.c.request_sha256 == _digest(metadata),
                requests.c.state == 'reserved').values(state='received', response_sha256=response_sha,
                    object_count=len(result['objects']), received_at=_now_ms(conn) // 1000)).rowcount
            if changed != 1:
                raise AccessDenied('Discovery request receipt unavailable or already recorded')
            if approval['configuration']['profile'] == BUGCROWD_POLICY_PROFILE:
                from .bugcrowd_policies import capture_links
                capture_links(conn, owner_id, run_id, request, result)
            if approval['configuration']['profile'] == REPORT_PROFILE:
                from .platform_reports import capture
                capture(conn, owner_id, approval, run_id, request, result)
            if approval['configuration']['profile'] == YESWEHACK_APPS_REPORT_PROFILE:
                from .platform_reports import capture_apps
                capture_apps(conn, owner_id, approval, run_id, request, result)
            if approval['configuration']['profile'] in (INVENTORY_PROFILE, NAMED_PROGRAM_PROFILE):
                from .opportunities import capture_page
                capture_page(conn, owner_id, run_id, request, result)

    def finish(self, owner_id, run_id, token):
        with self.engine.begin() as conn:
            self._complete(conn, owner_id, run_id, token)

    def _complete(self, conn, owner_id, run_id, token):
        self._run(conn, owner_id, run_id, token, lock=True)
        states = list(conn.execute(select(requests.c.state).where(requests.c.run_id == run_id)).scalars())
        if not states or any(state != 'received' for state in states):
            raise AccessDenied('Discovery session has no completed receipts or an uncertain request')
        conn.execute(update(runs).where(runs.c.id == run_id).values(state='completed', finished_at=_now_ms(conn) // 1000))
        audit(conn, owner_id, 'discovery_read_session_completed', run_id)

    def fail(self, owner_id, run_id, token, *, response_failure=None):
        # Preserve outstanding quota/receipts after revocation/expiry. This only
        # fences the token's own running session, never renews an approval.
        if not isinstance(token, str):
            raise AccessDenied('Discovery session unavailable')
        if response_failure is not None and (type(response_failure) is not str
                or response_failure not in DiscoveryResponseInvalid.CODES):
            raise ValueError('Fixed discovery response failure category required')
        with self.engine.begin() as conn:
            changed = conn.execute(update(runs).where(runs.c.id == run_id, runs.c.owner_id == owner_id,
                runs.c.token_digest == hashlib.sha256(token.encode()).hexdigest(), runs.c.state == 'running')
                .values(state='failed_requires_review', finished_at=_now_ms(conn) // 1000)).rowcount
            if changed == 1 and response_failure is not None:
                audit(conn, owner_id, 'discovery_response_rejected_' + response_failure, run_id)

    def session(self, owner_id, approval_id, request_key, credential_path, *, checkpoint=None, peer_profile=None):
        if checkpoint is not None:
            checkpoint()
        require_current(self.engine)
        with self.engine.connect() as conn:
            approval = self._allowed(conn, owner_id, approval_id, lock=False)
        if approval['configuration']['profile'] == FINANCIAL_PROFILE:
            raise AccessDenied('Financial approval requires the separate financial collector')
        if approval['configuration']['profile'] == INVENTORY_PROFILE:
            from .inventory_retention import check
            with self.engine.connect() as conn:
                check(conn, owner_id, required=True, collection=True)
        if peer_profile is not None and approval['configuration']['profile'] not in (INVENTORY_PROFILE,NAMED_PROGRAM_PROFILE):
            raise AccessDenied('Managed HackerOne peers require inventory or exact named-program profile')
        yeswehack = approval['configuration']['profile'] == YESWEHACK_PROFILE
        apps = approval['configuration']['profile'] == YESWEHACK_APPS_REPORT_PROFILE
        intigriti = approval['configuration']['profile'] == INTIGRITI_PROFILE
        policy = approval['configuration']['profile'] == BUGCROWD_POLICY_PROFILE
        bugcrowd = approval['configuration']['profile'] in (BUGCROWD_PROFILE, BUGCROWD_POLICY_PROFILE)
        actual = (apps_credential_metadata if apps else yeswehack_credential_metadata if yeswehack else bugcrowd_credential_metadata if bugcrowd else intigriti_credential_metadata if intigriti else credential_metadata)(credential_path)
        if apps:
            actual = {name:actual[name] for name in ('credential_sha256','credential_identifier_sha256')}
        if any(approval['configuration'][name] != value for name, value in actual.items()):
            raise AccessDenied('Discovery credential differs from reviewed approval')
        run_id, token = self.start(owner_id, approval_id, request_key)
        try:
            # Catalog pages can approach the 1MiB body bound. Keep a finite
            # inventory-only cumulative allowance includes every uncached live
            # authority check, while each network operation stays within10seconds.
            # Grants/leases and replay behavior remain independently fenced.
            return DiscoverySession(self, owner_id, run_id, token, credential_path,
                approval['configuration']['credential_sha256'], approval['configuration']['max_requests_per_run'], checkpoint,
                peer_profile=peer_profile, timeout=15 if approval['configuration']['profile']==NAMED_PROGRAM_PROFILE
                    else 10 if approval['configuration']['profile']==INVENTORY_PROFILE else 5,
                request_timeout=30 if approval['configuration']['profile']==INVENTORY_PROFILE else None,
                reader_type=YesWeHackAppsReportsReader if apps else YesWeHackReader if yeswehack else BugcrowdPolicyReader if policy else BugcrowdReader if bugcrowd else IntigritiReader if intigriti else HackerOneReader)
        except Exception:
            self.fail(owner_id, run_id, token)
            raise

    def history(self, actor, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded discovery history required')
        with self.engine.connect() as conn:
            if not conn.execute(select(users.c.id).where(users.c.id == actor['id'], users.c.active.is_(True),
                    users.c.role == actor['role'], users.c.role.in_(['owner', 'researcher']))).first():
                raise AccessDenied('Discovery history unavailable')
            owner = actor['id']
            approval_rows = [dict(row) for row in conn.execute(select(approvals).where(approvals.c.owner_id == owner)
                .order_by(approvals.c.created_at.desc(), approvals.c.id).limit(limit)).mappings()]
            run_rows = [{name: value for name, value in row.items() if name != 'token_digest'} for row in conn.execute(
                select(runs).where(runs.c.owner_id == owner).order_by(runs.c.created_at.desc(), runs.c.id).limit(limit)).mappings()]
            request_rows = [dict(row) for row in conn.execute(select(requests).where(requests.c.owner_id == owner)
                .order_by(requests.c.reserved_at_ms.desc(), requests.c.id).limit(limit)).mappings()]
            from .database import opportunity_catalog_heads
            available = bool(conn.execute(select(opportunity_catalog_heads.c.catalog_id).where(
                opportunity_catalog_heads.c.owner_id == owner)).first())
        return {'approvals': approval_rows, 'runs': run_rows, 'requests': request_rows,
            'limit_per_collection': limit, 'testing_authorized': False, 'submission_authorized': False,
            'platform_account_identity_verified': False, 'opportunity_inventory_available': available}


class DiscoverySession:
    """Trusted transport wiring, not a public path/secret execution endpoint."""
    def __init__(self, access, owner_id, run_id, token, path, digest, maximum, checkpoint=None, *, reader_type=HackerOneReader, peer_profile=None, timeout=5, request_timeout=None):
        self.id = run_id
        self._access, self._owner, self._token = access, owner_id, token
        def check():
            if checkpoint is not None:
                checkpoint()
            access._check_transport(owner_id, run_id, token)
        options={'timeout':timeout} if timeout!=5 else {}
        if request_timeout is not None:
            options['request_timeout']=request_timeout
        if peer_profile is not None:
            if reader_type is not HackerOneReader:
                raise AccessDenied('Managed peers are restricted to the HackerOne reader')
            from .managed_hackerone_transport import ManagedHackerOneReader
            reader_type=ManagedHackerOneReader
            options['peer_profile']=peer_profile
        self._reader = reader_type(**options, credential_path=path, credential_sha256=digest,
            checkpoint=check,
            before_request=lambda request: access.reserve(owner_id, run_id, token, request), request_limit=maximum)

    def get(self, request):
        try:
            result = self._reader.get(request)
            self._access.receive(self._owner, self.id, self._token, request, result)
            return result
        except Exception as error:
            category = error.code if type(error) is DiscoveryResponseInvalid else None
            self._access.fail(self._owner, self.id, self._token, response_failure=category)
            raise

    def finish(self):
        self._access.finish(self._owner, self.id, self._token)


def hold_after_restore(conn):
    invalidated = conn.execute(update(approvals).where(approvals.c.active.is_(True)).values(active=False)).rowcount
    conn.execute(update(runs).where(runs.c.state == 'running').values(state='held_after_restore'))
    return invalidated
