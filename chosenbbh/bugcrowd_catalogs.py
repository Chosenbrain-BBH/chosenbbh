"""Private Bugcrowd IDs/codes bound to original consent and durable receipts.

Reuse the existing atomic publication, tenant readback and redaction lifecycle.
Catalog visibility is never researcher entitlement or testing authorization.
"""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import bugcrowd_catalogs, discovery_requests as receipts
from .discovery_access import BUGCROWD_PROFILE, _request, _digest
from .intigriti_catalogs import IntigritiCatalogs
from .bugcrowd_collection import collect, validate_collection
from .bugcrowd_discovery import DiscoveryRequest, decode_page
from .bugcrowd_transport import BugcrowdReader, credential_metadata


def _verify_receipts(conn, owner, run, payload):
    validate_collection(payload)
    rows = list(conn.execute(select(receipts).where(receipts.c.run_id == run)).mappings())
    if len(rows) != len(payload['pages']):
        raise AccessDenied('Bugcrowd catalog differs from complete request history')
    indexed = {row['request_sha256']: row for row in rows}
    for page in payload['pages']:
        metadata = _request(DiscoveryRequest(page['offset'], page['limit']))
        receipt = indexed.get(_digest(metadata))
        if (not receipt or receipt['owner_id'] != owner or receipt['state'] != 'received'
                or _digest(receipt['request']) != _digest(metadata)
                or receipt['response_sha256'] != page['response_sha256']
                or type(receipt['object_count']) is not int
                or receipt['object_count'] != page['object_count']):
            raise AccessDenied('Bugcrowd catalog page receipt provenance differs')


class BugcrowdCatalogs(IntigritiCatalogs):
    collections = bugcrowd_catalogs
    profile = BUGCROWD_PROFILE
    platform = 'bugcrowd'
    request_type = DiscoveryRequest
    reader_type = BugcrowdReader
    credential_metadata = staticmethod(credential_metadata)
    decode_page = staticmethod(decode_page)
    verify_receipts = staticmethod(_verify_receipts)
    recorded_event = 'bugcrowd_catalog_recorded'

    @classmethod
    def _summary(cls, row):
        return dict(super()._summary(row), researcher_access_verified=False,
            account_catalog_complete_verified=False, atomic_snapshot_verified=False,
            training_truth=False)

    @staticmethod
    def _payload(request, read, check, config):
        return collect(request, read=read, checkpoint=check,
            max_pages=config['max_requests_per_run'])
