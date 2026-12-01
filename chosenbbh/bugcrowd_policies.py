"""Named-program policy reads with receipt-bound traversal and private retention.

Source labels/text remain untrusted observations, never testing permission.
Child commitments preserve provenance without policy text in audit receipts.
"""
from sqlalchemy import select, insert
from .accounts import AccessDenied
from .database import (bugcrowd_policies, bugcrowd_policy_links as links,
    discovery_requests as receipts, discovery_runs as runs, discovery_approvals as approvals)
from .discovery_access import BUGCROWD_POLICY_PROFILE, _request, _digest, _now_ms, _configuration, _binding
from .intigriti_catalogs import IntigritiCatalogs
from .bugcrowd_policy import PolicyRequest, collect, decode_page, validate_collection, identity
from .bugcrowd_policy_transport import BugcrowdPolicyReader
from .bugcrowd_transport import credential_metadata


def authorize_request(conn, owner, run, request, config):
    if request.resource == 'program':
        if request.identity not in config['program_ids'] or conn.execute(select(receipts.c.id).where(
                receipts.c.run_id == run)).first():
            raise AccessDenied('Policy run requires one reviewed named program first')
        return
    linked = conn.execute(select(links).where(links.c.run_id == run,
        links.c.owner_id == owner, links.c.child_request_sha256 == _digest(_request(request)))).mappings().first()
    parent = None if linked is None else conn.execute(select(receipts).where(
        receipts.c.run_id == run, receipts.c.owner_id == owner,
        receipts.c.request_sha256 == linked['parent_request_sha256'],
        receipts.c.response_sha256 == linked['parent_response_sha256'],
        receipts.c.state == 'received', receipts.c.object_count == 1)).mappings().first()
    if parent is None:
        raise AccessDenied('Engagement requires its received program linkage')
    metadata = parent['request']
    if (metadata.get('resource') != 'program' or metadata.get('identity') not in config['program_ids']
            or _digest(metadata) != parent['request_sha256']
            or metadata != _request(PolicyRequest('program', metadata['identity']))):
        raise AccessDenied('Policy parent receipt provenance differs')


def capture_links(conn, owner, run, request, result):
    if type(request) is not PolicyRequest:
        raise AccessDenied('Policy receipt requires its exact purpose')
    if request.resource != 'program':
        return
    if len(result['objects']) != 1 or result['objects'][0]['id'] != request.identity:
        raise ValueError('Policy parent observation differs')
    ids = result['objects'][0]['engagement_ids']
    if type(ids) is not list or len(ids) > 99 or len(set(ids)) != len(ids):
        raise ValueError('Bounded observed engagement linkage required')
    for selected in ids:
        identity(selected)
        conn.execute(insert(links).values(run_id=run, owner_id=owner,
            child_request_sha256=_digest(_request(PolicyRequest('engagement', selected))),
            parent_request_sha256=_digest(_request(request)),
            parent_response_sha256=result['response_sha256']))


def _verify_receipts(conn, owner, run, payload):
    validate_collection(payload)
    config = conn.execute(select(approvals.c.configuration).join(runs,
        runs.c.approval_id == approvals.c.id).where(runs.c.id == run,
        runs.c.owner_id == owner, approvals.c.owner_id == owner)).scalar_one_or_none()
    if (not config or config.get('profile') != BUGCROWD_POLICY_PROFILE
            or payload['program']['id'] not in config['program_ids']):
        raise AccessDenied('Policy differs from named-program consent')
    rows = list(conn.execute(select(receipts).where(receipts.c.run_id == run)).mappings())
    if len(rows) != len(payload['pages']):
        raise AccessDenied('Policy differs from complete request history')
    indexed = {row['request_sha256']: row for row in rows}
    for page in payload['pages']:
        metadata = _request(PolicyRequest(page['resource'], page['identity']))
        receipt = indexed.get(_digest(metadata))
        if (not receipt or receipt['owner_id'] != owner or receipt['state'] != 'received'
                or receipt['request'] != metadata or _digest(receipt['request']) != _digest(metadata)
                or receipt['response_sha256'] != page['response_sha256']
                or type(receipt['object_count']) is not int or receipt['object_count'] != 1
                or type(receipt['received_at']) is not int
                or type(receipt['reserved_at_ms']) is not int
                or receipt['received_at'] < receipt['reserved_at_ms']//1000):
            raise AccessDenied('Policy page receipt provenance differs')
    parent = payload['pages'][0]
    expected = {(_digest(_request(PolicyRequest('engagement', selected))),
        _digest(_request(PolicyRequest('program', parent['identity']))), parent['response_sha256'])
        for selected in payload['program']['engagement_ids']}
    actual = list(conn.execute(select(links).where(links.c.run_id == run)).mappings())
    if (any(row['owner_id'] != owner for row in actual) or len(actual) != len(expected)
            or {(row['child_request_sha256'], row['parent_request_sha256'], row['parent_response_sha256'])
                for row in actual} != expected):
        raise AccessDenied('Policy observed traversal commitments differ')


class BugcrowdPolicies(IntigritiCatalogs):
    collections = bugcrowd_policies
    profile = BUGCROWD_POLICY_PROFILE
    platform = 'bugcrowd'
    request_type = PolicyRequest
    reader_type = BugcrowdPolicyReader
    credential_metadata = staticmethod(credential_metadata)
    decode_page = staticmethod(decode_page)
    verify_receipts = staticmethod(_verify_receipts)
    recorded_event = 'bugcrowd_policy_recorded'

    def _publish(self,conn,owner,run,token,payload):
        super()._publish(conn,owner,run,token,payload)
        from .bugcrowd_policy_tasks import publish
        row=conn.execute(select(bugcrowd_policies).where(bugcrowd_policies.c.run_id==run)).mappings().one()
        if self._latest_run(conn,owner,payload['program']['id'])==run:
            publish(conn,owner,row)

    def collect(self, owner, approval_id, request_key, credential_path, *, program_id,
                checkpoint=None, publish_hook=None):
        return self._collect(owner, approval_id, request_key, credential_path,
            PolicyRequest('program', program_id), checkpoint=checkpoint, publish_hook=publish_hook)

    @staticmethod
    def _payload(request, read, check, config):
        if request.identity not in config['program_ids']:
            raise AccessDenied('Policy program is outside reviewed consent')
        return collect(request, read=read, checkpoint=check,
            max_engagements=config['max_requests_per_run'] - 1)

    @staticmethod
    def _summary(row):
        payload = row['payload']
        return {**{name:row[name] for name in ('run_id', 'approval_id', 'recorded_at',
            'expires_at', 'payload_sha256')}, 'collection_sha256':payload['collection_sha256'],
            'platform':'bugcrowd', 'program_id':payload['program']['id'],
            'engagement_count':len(payload['engagements']), 'page_count':len(payload['pages']),
            'transport_receipts_verified':True,
            'advertised_relationship_coverage_verified':payload['advertised_relationship_coverage_verified'],
            'platform_account_identity_verified':False, 'researcher_access_verified':False,
            'testing_authorized':False, 'submission_authorized':False,
            'complete_policy_verified':False, 'currency_verified':False,
            'confirmed_award':False, 'training_truth':False, 'current_platform_policy_verified':False}

    def detail(self, actor, run_id, *, offset=0, limit=10, max_age_seconds=86400):
        if (type(run_id) is not str or not 1 <= len(run_id) <= 36
                or type(offset) is not int or not 0 <= offset <= 99
                or type(limit) is not int or not 1 <= limit <= 20):
            raise ValueError('Bounded private policy page required')
        row, freshness = self._observation(actor, run_id, max_age_seconds=max_age_seconds)
        return {**self._summary(row), 'freshness':freshness, 'program':row['payload']['program'],
            'engagements':row['payload']['engagements'][offset:offset+limit],
            'offset':offset, 'limit':limit,
            'more_engagements_available':offset+limit < len(row['payload']['engagements'])}

    def _observation(self, actor, run_id, *, max_age_seconds=86400):
        if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 30*86400:
            raise ValueError('Bounded policy observation age required')
        identity(run_id)
        rows = list(self._rows(actor, 1, run_id=run_id))
        if not rows:
            raise AccessDenied('Private Bugcrowd policy unavailable')
        row = rows[0]
        with self.engine.connect() as conn:
            approval = dict(conn.execute(select(approvals).where(approvals.c.id==row['approval_id'])).mappings().one())
            freshness = self._freshness(conn, actor['id'], row, max_age_seconds)
            # Freshness inspects additional receipts after the shared readback;
            # fence authority again after every source/time validation.
            self._current_authority(conn, actor, row, approval)
        return row, freshness

    @staticmethod
    def _latest_run(conn, owner, program_id):
        return conn.execute(select(bugcrowd_policies.c.run_id).join(receipts,
            receipts.c.run_id==bugcrowd_policies.c.run_id).where(
                bugcrowd_policies.c.owner_id==owner,receipts.c.owner_id==owner,
                receipts.c.request['resource'].as_string()=='program',
                receipts.c.request['identity'].as_string()==program_id)
            .order_by(receipts.c.reserved_at_ms.desc(),bugcrowd_policies.c.run_id).limit(1)).scalar_one_or_none()

    @staticmethod
    def _freshness(conn, owner, row, maximum):
        _verify_receipts(conn, owner, row['run_id'], row['payload'])
        current=list(conn.execute(select(receipts).where(receipts.c.run_id==row['run_id'])).mappings())
        now=_now_ms(conn)//1000; times=[]
        timeline=conn.execute(select(runs.c.created_at,runs.c.finished_at,
            approvals.c.created_at.label('approved_at')).join(approvals,approvals.c.id==runs.c.approval_id)
            .where(runs.c.id==row['run_id'])).mappings().one()
        if (any(type(timeline[key]) is not int or timeline[key]<=0 for key in ('created_at','finished_at','approved_at'))
                or timeline['approved_at']>timeline['created_at']
                or not timeline['created_at']<=timeline['finished_at']<=row['recorded_at']):
            raise AccessDenied('Policy run/consent collection timeline differs')
        for receipt in current:
            received,reserved=receipt['received_at'],receipt['reserved_at_ms']
            if (type(received) is not int or type(reserved) is not int or reserved<=0
                    or not timeline['created_at']<=reserved//1000<=received<=timeline['finished_at']):
                raise AccessDenied('Policy receipt collection time differs')
            times.append(received)
        oldest,newest=min(times),max(times)
        parent=next(receipt for receipt in current if receipt['request']['resource']=='program')
        later=conn.execute(select(receipts).where(receipts.c.owner_id==owner,
            receipts.c.run_id!=row['run_id'],receipts.c.reserved_at_ms>=parent['reserved_at_ms'],
            receipts.c.request['resource'].as_string()=='program',
            receipts.c.request['identity'].as_string()==row['payload']['program']['id'])
            .order_by(receipts.c.reserved_at_ms.desc(),receipts.c.id).limit(1)).mappings().first()
        if later is not None:
            expected=_request(PolicyRequest('program',row['payload']['program']['id']))
            provenance=conn.execute(select(runs.c.owner_id,runs.c.approval_binding_sha256,
                approvals.c.owner_id.label('approval_owner'),approvals.c.approved_by,
                approvals.c.configuration,approvals.c.expires_at,approvals.c.binding_sha256)
                .join(approvals,approvals.c.id==runs.c.approval_id).where(runs.c.id==later['run_id'])).mappings().first()
            try:
                if provenance is None:raise ValueError()
                config=provenance['configuration'];_configuration(config)
                valid=(later['request']==expected and later['request_sha256']==_digest(expected)
                    and provenance['owner_id']==owner and provenance['approval_owner']==owner
                    and config['profile']==BUGCROWD_POLICY_PROFILE
                    and row['payload']['program']['id'] in config['program_ids']
                    and provenance['approval_binding_sha256']==provenance['binding_sha256']
                    and _binding(owner,provenance['approved_by'],config,provenance['expires_at'])==provenance['binding_sha256'])
            except (ValueError,TypeError,KeyError):valid=False
            if not valid:raise AccessDenied('Later policy attempt provenance differs')
        status=('future_dated' if newest>now else 'later_read_attempt' if later is not None
            else 'recently_collected' if now-oldest<=maximum else 'stale')
        return {'status':status,'observed_at':now,'max_age_seconds':maximum,
            'oldest_collected_at':oldest,'newest_collected_at':newest,
            'oldest_age_seconds':None if newest>now else now-oldest,
            'basis':'verified_request_receipt_collection_times',
            'later_program_read_attempt':later is not None,
            'current_platform_policy_verified':False,'policy_review_required':True,
            'testing_authorized':False}
