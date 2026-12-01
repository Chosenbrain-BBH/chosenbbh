"""Private receipt-bound policy observations; never testing authorization."""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import intigriti_policies, discovery_requests as receipts, discovery_approvals as approvals
from .discovery_access import _request, _digest, _now_ms
from .intigriti_catalogs import IntigritiCatalogs
from .intigriti_discovery import DiscoveryRequest
from .intigriti_policy_collection import collect
from .intigriti_policy_integrity import validate_collection


def _verify_receipts(conn, owner, run, payload):
    validate_collection(payload)
    rows = list(conn.execute(select(receipts).where(receipts.c.run_id == run)).mappings())
    if len(rows) != len(payload['pages']):
        raise AccessDenied('Policy differs from complete request history')
    indexed = {row['request_sha256']:row for row in rows}
    for page in payload['pages']:
        request = DiscoveryRequest(page['resource'], page['program_id'], page['version_id'])
        metadata = _request(request)
        receipt = indexed.get(_digest(metadata))
        if (not receipt or receipt['owner_id'] != owner or receipt['state'] != 'received'
                or _digest(receipt['request']) != _digest(metadata)
                or receipt['response_sha256'] != page['response_sha256']
                or type(receipt['object_count']) is not int or receipt['object_count'] != 1):
            raise AccessDenied('Policy version receipt provenance differs')


class IntigritiPolicies(IntigritiCatalogs):
    # Share the original consent, atomic completion, private readback and bounded
    # redaction lifecycle. Keep policy payloads separate from catalog jobs.
    collections = intigriti_policies
    verify_receipts = staticmethod(_verify_receipts)
    recorded_event = 'intigriti_policy_recorded'

    def collect(self, owner, approval_id, request_key, credential_path, *, program_id,
                checkpoint=None, publish_hook=None):
        request = DiscoveryRequest('program', program_id)
        return self._collect(owner, approval_id, request_key, credential_path, request,
            checkpoint=checkpoint, publish_hook=publish_hook)

    @staticmethod
    def _payload(request, read, check, config):
        return collect(request, read=read, checkpoint=check)

    @staticmethod
    def _summary(row):
        payload = row['payload']
        return {**{name:row[name] for name in ('run_id', 'approval_id', 'recorded_at',
            'expires_at', 'payload_sha256')}, 'collection_sha256':payload['collection_sha256'],
            'platform':'intigriti', 'program_id':payload['program_id'],
            'page_count':len(payload['pages']), 'domains_available':payload['domains_available'],
            'rules_available':payload['rules_available'], 'transport_receipts_verified':True,
            'platform_account_identity_verified':False, 'testing_authorized':False,
            'submission_authorized':False, 'complete_policy_verified':False}

    def _publish(self, conn, owner, run, token, payload):
        super()._publish(conn,owner,run,token,payload)
        if self._latest_run(conn,owner,payload['program_id'])==run:
            from .bugcrowd_policy_tasks import publish
            row=conn.execute(select(intigriti_policies).where(intigriti_policies.c.run_id==run)).mappings().one()
            publish(conn,owner,row,platform='intigriti')

    @staticmethod
    def _latest_run(conn,owner,program_id):
        return conn.execute(select(intigriti_policies.c.run_id).join(receipts,
            receipts.c.run_id==intigriti_policies.c.run_id).where(
                intigriti_policies.c.owner_id==owner,receipts.c.owner_id==owner,
                receipts.c.request['resource'].as_string()=='program',
                receipts.c.request['program_id'].as_string()==program_id)
            .order_by(receipts.c.reserved_at_ms.desc(),intigriti_policies.c.run_id).limit(1)).scalar_one_or_none()

    def detail(self, actor, run_id, *, max_age_seconds=86400):
        row,freshness=self._observation(actor,run_id,max_age_seconds=max_age_seconds)
        return {**self._summary(row), 'program':row['payload']['program'], 'freshness':freshness}

    def _observation(self, actor, run_id, *, max_age_seconds=86400):
        if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 30*86400:
            raise ValueError('Bounded policy observation age required')
        if type(run_id) is not str or not 1 <= len(run_id) <= 36:
            raise ValueError('Bounded policy identity required')
        rows = list(self._rows(actor, 1, run_id=run_id))
        if not rows:
            raise AccessDenied('Private Intigriti policy unavailable')
        row = rows[0]
        with self.engine.connect() as conn:
            approval = dict(conn.execute(select(approvals).where(approvals.c.id==row['approval_id'])).mappings().one())
            freshness = self._freshness(conn, actor['id'], row, max_age_seconds)
            self._current_authority(conn, actor, row, approval)
        return row,freshness

    @staticmethod
    def _freshness(conn, owner, row, maximum):
        _verify_receipts(conn, owner, row['run_id'], row['payload'])
        now = _now_ms(conn)//1000
        current = list(conn.execute(select(receipts).where(receipts.c.run_id==row['run_id'])).mappings())
        times = []
        for receipt in current:
            received, reserved = receipt['received_at'], receipt['reserved_at_ms']
            if (type(received) is not int or type(reserved) is not int or reserved <= 0
                    or received < reserved//1000 or received > row['recorded_at']):
                raise AccessDenied('Policy receipt collection time differs')
            times.append(received)
        oldest, newest = min(times), max(times)
        detail_reserved = next(receipt['reserved_at_ms'] for receipt in current
            if receipt['request']['resource']=='program')
        # A later failed/unfinished read must not make old observations appear
        # current. Use actual program-detail reservations, not publication age.
        later = conn.execute(select(receipts).where(receipts.c.owner_id==owner,
            receipts.c.run_id!=row['run_id'], receipts.c.reserved_at_ms>detail_reserved,
            receipts.c.request['resource'].as_string()=='program',
            receipts.c.request['program_id'].as_string()==row['payload']['program_id'])
            .order_by(receipts.c.reserved_at_ms.desc(),receipts.c.id).limit(1)).mappings().first()
        if later is not None:
            request = DiscoveryRequest('program',row['payload']['program_id'])
            if _digest(later['request'])!=_digest(_request(request)) or later['request_sha256']!=_digest(_request(request)):
                raise AccessDenied('Later policy read provenance differs')
        status = ('future_dated' if newest>now else 'later_read_attempt' if later is not None
            else 'recently_collected' if now-oldest<=maximum else 'stale')
        return {'status':status,'observed_at':now,'max_age_seconds':maximum,
            'oldest_collected_at':oldest,'newest_collected_at':newest,
            'oldest_age_seconds':None if newest>now else now-oldest,
            'basis':'verified_request_receipt_collection_times',
            'later_program_read_attempt':later is not None,
            'current_platform_policy_verified':False,'policy_review_required':True,
            'testing_authorized':False}
