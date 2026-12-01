"""Private YesWeHack IDs/codes bound to original consent and durable receipts.

Reuse the existing atomic publication, tenant readback and redaction lifecycle.
Catalog visibility is never researcher entitlement or testing authorization.
"""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import yeswehack_catalogs, discovery_requests as receipts
from .discovery_access import YESWEHACK_PROFILE, _request, _digest
from .intigriti_catalogs import IntigritiCatalogs
from .yeswehack_collection import collect, collect_program, validate_collection
from .yeswehack_discovery import DiscoveryRequest, decode_page
from .yeswehack_transport import YesWeHackReader, credential_metadata


def _verify_receipts(conn, owner, run, payload):
    validate_collection(payload)
    rows = list(conn.execute(select(receipts).where(receipts.c.run_id == run)).mappings())
    if len(rows) != len(payload['pages']):
        raise AccessDenied('YesWeHack catalog differs from complete request history')
    indexed = {row['request_sha256']: row for row in rows}
    for page in payload['pages']:
        request = (DiscoveryRequest('program', payload['objects'][0]['slug'])
            if payload['resource'] == 'program' else DiscoveryRequest(page=page['page']))
        metadata = _request(request)
        receipt = indexed.get(_digest(metadata))
        if (not receipt or receipt['owner_id'] != owner or receipt['state'] != 'received'
                or _digest(receipt['request']) != _digest(metadata)
                or receipt['response_sha256'] != page['response_sha256']
                or type(receipt['object_count']) is not int
                or receipt['object_count'] != page['object_count']):
            raise AccessDenied('YesWeHack catalog page receipt provenance differs')


class YesWeHackCatalogs(IntigritiCatalogs):
    collections = yeswehack_catalogs
    profile = YESWEHACK_PROFILE
    platform = 'yeswehack'
    request_type = DiscoveryRequest
    reader_type = YesWeHackReader
    credential_metadata = staticmethod(credential_metadata)
    decode_page = staticmethod(decode_page)
    verify_receipts = staticmethod(_verify_receipts)
    recorded_event = 'yeswehack_catalog_recorded'

    @classmethod
    def _summary(cls, row):
        return dict(super()._summary(row), researcher_access_verified=False,
            account_catalog_complete_verified=False, atomic_snapshot_verified=False,
            training_truth=False, resource=row['payload']['resource'])

    def collect(self, owner, approval_id, request_key, credential_path, *, checkpoint=None, publish_hook=None):
        return self._collect(owner, approval_id, request_key, credential_path, DiscoveryRequest(),
            checkpoint=checkpoint, publish_hook=publish_hook)

    def collect_program(self, owner, approval_id, request_key, credential_path, program_id,
                        *, checkpoint=None, publish_hook=None):
        return self._collect(owner, approval_id, request_key, credential_path,
            DiscoveryRequest('program', program_id), checkpoint=checkpoint, publish_hook=publish_hook)

    def review_context(self, actor, run_id):
        """Receipt-bound human-review input; observations never grant scope."""
        detail = self.detail(actor, run_id, limit=1)
        if detail['resource'] != 'program' or len(detail['objects']) != 1:
            raise AccessDenied('Named program details required for policy review')
        return self.context_data(detail)

    @staticmethod
    def context_data(detail):
        """Pure retained-data commitments; callers must verify provenance/access."""
        program = detail['objects'][0]
        scopes = program['scopes']
        # Position disambiguates repeated observations. The content commitment
        # changes whenever a scope's type/value changes; no domain inference.
        observed = [{'observation_id':_digest({'position':index,'scope':scope}),
            'position':index, **scope} for index,scope in enumerate(scopes or [])]
        from .yeswehack_scope_matching import exclusion_observations
        return {'version':'yeswehack-policy-review-context-v1',
            'run_id':detail['run_id'], 'approval_id':detail['approval_id'],
            'program_id':program['slug'], 'source_payload_sha256':detail['payload_sha256'],
            'context_sha256':_digest({'approval_id':detail['approval_id'],'program':program}),
            'expires_at':detail['expires_at'], 'recorded_at':detail['recorded_at'], 'program':program,
            'scope_observations':observed, 'scope_list_available':scopes is not None,
            'exclusion_observations':exclusion_observations(program),
            'assessment_required':True, 'testing_authorized':False,
            'submission_authorized':False, 'complete_policy_verified':False,
            'instructions_trusted':False, 'training_truth':False}

    @staticmethod
    def _payload(request, read, check, config):
        if request.resource == 'program':
            if request.program_id not in config['program_ids'] or config['policy_text_retention_approved'] is not True:
                raise AccessDenied('Named program policy retention consent required')
            return collect_program(request, read=read, checkpoint=check)
        return collect(request, read=read, checkpoint=check,
            max_pages=config['max_requests_per_run'])
