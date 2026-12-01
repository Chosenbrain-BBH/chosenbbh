"""Private receipt-bound Intigriti catalogs; never testing grants or earnings."""
from sqlalchemy import select, insert, update, or_
from .accounts import AccessDenied, audit
from .database import (intigriti_catalogs as collections, discovery_requests as receipts,
    discovery_approvals as approvals, discovery_runs as runs, users)
from .discovery_access import (DiscoveryAccess, INTIGRITI_PROFILE, _digest, _configuration,
    _binding, _request, _now_ms)
from .intigriti_collection import collect
from .intigriti_integrity import validate_collection
from .intigriti_transport import IntigritiReader, credential_metadata
from .intigriti_discovery import DiscoveryRequest, decode_page
from .migrations import require_current


def _verify_receipts(conn, owner, run, payload):
    validate_collection(payload)
    rows = list(conn.execute(select(receipts).where(receipts.c.run_id == run)).mappings())
    if len(rows) != len(payload['pages']):
        raise AccessDenied('Catalog differs from complete request history')
    indexed = {row['request_sha256']:row for row in rows}
    for page in payload['pages']:
        request = DiscoveryRequest(offset=page['offset'], limit=page['limit'])
        metadata = _request(request)
        receipt = indexed.get(_digest(metadata))
        if (not receipt or receipt['owner_id'] != owner or receipt['state'] != 'received'
                or _digest(receipt['request']) != _digest(metadata)
                or receipt['response_sha256'] != page['response_sha256']
                or type(receipt['object_count']) is not int
                or receipt['object_count'] != page['object_count']):
            raise AccessDenied('Catalog page receipt provenance differs')


class IntigritiCatalogs:
    collections = collections
    verify_receipts = staticmethod(_verify_receipts)
    recorded_event = 'intigriti_catalog_recorded'
    profile = INTIGRITI_PROFILE
    platform = 'intigriti'
    request_type = DiscoveryRequest
    reader_type = IntigritiReader
    credential_metadata = staticmethod(credential_metadata)
    decode_page = staticmethod(decode_page)

    def __init__(self, engine):
        self.engine = engine

    def _publish(self, conn, owner, run, token, payload):
        collections = self.collections
        access = DiscoveryAccess(self.engine)
        _, approval = access._run(conn, owner, run, token, lock=True)
        if approval['configuration']['profile'] != self.profile:
            raise AccessDenied('Separate platform read consent required')
        self.verify_receipts(conn, owner, run, payload)
        access._complete(conn, owner, run, token)
        now = _now_ms(conn) // 1000
        conn.execute(insert(collections).values(run_id=run, owner_id=owner,
            approval_id=approval['id'], payload=payload, payload_sha256=_digest(payload),
            recorded_at=now, expires_at=min(approval['expires_at'],
                now + approval['configuration']['metadata_retention_seconds'])))
        audit(conn, owner, self.recorded_event, run)

    def collect(self, owner, approval_id, request_key, credential_path, *, checkpoint=None,
                publish_hook=None, page_size=100):
        request = self.request_type(limit=page_size)
        return self._collect(owner, approval_id, request_key, credential_path, request,
            checkpoint=checkpoint, publish_hook=publish_hook)

    @staticmethod
    def _payload(request, read, check, config):
        return collect(request, read=read, checkpoint=check,
            max_pages=config['max_requests_per_run'])

    def _collect(self, owner, approval_id, request_key, credential_path, request, *,
                 checkpoint=None, publish_hook=None):
        require_current(self.engine)
        access = DiscoveryAccess(self.engine)
        with self.engine.connect() as conn:
            approval = access._allowed(conn, owner, approval_id, lock=False)
        config = approval['configuration']
        if config['profile'] != self.profile:
            raise AccessDenied('Separate platform read consent required')
        if checkpoint is not None:
            checkpoint()
        actual = self.credential_metadata(credential_path)
        if any(config[name] != value for name, value in actual.items()):
            raise AccessDenied('Platform credential differs from reviewed approval')
        run, token = access.start(owner, approval_id, request_key)
        try:
            def check():
                if checkpoint is not None:
                    checkpoint()
                access.check(owner, run, token)
            reader = self.reader_type(credential_path=credential_path,
                credential_sha256=config['credential_sha256'], checkpoint=check,
                before_request=lambda selected:access.reserve(owner, run, token, selected),
                request_limit=config['max_requests_per_run'])
            def read(selected):
                body = reader.read(selected)
                result = self.decode_page(selected, body)
                result['source_authenticity_verified'] = True
                access.receive(owner, run, token, selected, result)
                return body
            payload = self._payload(request, read, check, config)
            check()
            with self.engine.begin() as conn:
                self._publish(conn, owner, run, token, payload)
                if publish_hook is not None:
                    publish_hook(conn, run)
            return run
        except Exception:
            access.fail(owner, run, token)
            raise

    def history(self, actor, limit=20):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded catalog history required')
        return [self._summary(row) for row in self._rows(actor, limit)]

    @classmethod
    def _summary(cls, row):
        payload = row['payload']
        return {**{name:row[name] for name in ('run_id', 'approval_id', 'recorded_at',
            'expires_at', 'payload_sha256')}, 'collection_sha256':payload['collection_sha256'],
            'platform':cls.platform, 'object_count':len(payload['objects']),
            'page_count':len(payload['pages']), 'transport_receipts_verified':True,
            'platform_account_identity_verified':False, 'testing_authorized':False,
            'submission_authorized':False, 'complete_policy_verified':False}

    def detail(self, actor, run_id, *, offset=0, limit=50):
        if (type(run_id) is not str or not 1 <= len(run_id) <= 36
                or type(offset) is not int or not 0 <= offset <= 10000
                or type(limit) is not int or not 1 <= limit <= 100):
            raise ValueError('Bounded catalog page required')
        rows = list(self._rows(actor, 1, run_id=run_id))
        if not rows:
            raise AccessDenied('Private platform catalog unavailable')
        row = rows[0]
        return {**self._summary(row), 'offset':offset, 'limit':limit,
            'objects':row['payload']['objects'][offset:offset+limit],
            'more_objects_available':offset+limit < len(row['payload']['objects'])}

    def _rows(self, actor, limit, *, run_id=None):
        collections = self.collections
        require_current(self.engine)
        with self.engine.connect() as conn:
            if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                    users.c.active.is_(True), users.c.role == actor['role'],
                    users.c.role.in_(['owner', 'researcher']))).first():
                raise AccessDenied('Private catalog history unavailable')
            now = _now_ms(conn) // 1000
            ids = list(conn.execute(select(collections.c.run_id).join(approvals,
                approvals.c.id == collections.c.approval_id).join(users,
                users.c.id == approvals.c.approved_by).join(runs, runs.c.id == collections.c.run_id)
                .where(collections.c.owner_id == actor['id'], approvals.c.owner_id == actor['id'],
                    runs.c.owner_id == actor['id'], runs.c.approval_id == approvals.c.id,
                    runs.c.state == 'completed', collections.c.redacted_at.is_(None),
                    collections.c.expires_at > now, approvals.c.active.is_(True), approvals.c.expires_at > now,
                    users.c.active.is_(True), users.c.role == 'owner')
                .where(True if run_id is None else collections.c.run_id == run_id)
                .order_by(collections.c.recorded_at.desc(), collections.c.run_id).limit(limit)).scalars())
            for identifier in ids:
                row = conn.execute(select(collections).where(collections.c.run_id == identifier)).mappings().one()
                approval = conn.execute(select(approvals).where(approvals.c.id == row['approval_id'])).mappings().one()
                run = conn.execute(select(runs).where(runs.c.id == row['run_id'])).mappings().one()
                try:
                    config = approval['configuration']
                    _configuration(config)
                    self.verify_receipts(conn, actor['id'], row['run_id'], row['payload'])
                    checks = {
                        'profile': config['profile'] == self.profile,
                        'recorded_time': type(row['recorded_at']) is int and 0 < row['recorded_at'] <= now,
                        'retention': row['expires_at'] == min(approval['expires_at'],
                            row['recorded_at'] + config['metadata_retention_seconds']),
                        'approval_commitment': _binding(actor['id'], approval['approved_by'], config,
                            approval['expires_at']) == approval['binding_sha256'],
                        'run_commitment': run['approval_binding_sha256'] == approval['binding_sha256'],
                        'payload_commitment': _digest(row['payload']) == row['payload_sha256'],
                    }
                except (ValueError, TypeError, KeyError):
                    raise AccessDenied('Platform source provenance differs') from None
                if not all(checks.values()):
                    reason = ', '.join(name for name, valid in checks.items() if not valid)
                    if not checks['recorded_time']:
                        reason += ' (recorded_at=' + str(row['recorded_at']) + ', observed_now=' + str(now) + ')'
                    raise AccessDenied('Platform source provenance differs: ' + reason)
                self._current_authority(conn, actor, row, approval)
                yield dict(row)

    def _current_authority(self, conn, actor, row, approval):
        collections = self.collections
        # Eligibility may change after selecting IDs or verifying a
        # manifest. Recheck current authority before returning content.
        current_owner = users.alias('catalog_current_owner')
        current_approver = users.alias('catalog_current_approver')
        current_now = _now_ms(conn) // 1000
        current = conn.execute(select(collections.c.run_id).join(approvals,
            approvals.c.id == collections.c.approval_id).join(runs,
            runs.c.id == collections.c.run_id).join(current_owner,
            current_owner.c.id == collections.c.owner_id).join(current_approver,
            current_approver.c.id == approvals.c.approved_by).where(
                collections.c.run_id == row['run_id'], collections.c.owner_id == actor['id'],
                collections.c.payload_sha256 == row['payload_sha256'],
                collections.c.expires_at == row['expires_at'], collections.c.expires_at > current_now,
                collections.c.redacted_at.is_(None), approvals.c.owner_id == actor['id'],
                approvals.c.binding_sha256 == approval['binding_sha256'],
                approvals.c.active.is_(True), approvals.c.expires_at > current_now,
                runs.c.owner_id == actor['id'], runs.c.approval_id == approval['id'],
                runs.c.state == 'completed', runs.c.approval_binding_sha256 == approval['binding_sha256'],
                current_owner.c.active.is_(True), current_owner.c.role == actor['role'],
                current_owner.c.role.in_(['owner', 'researcher']),
                current_approver.c.active.is_(True), current_approver.c.role == 'owner')).first()
        if not current:
            raise AccessDenied('Private catalog authority changed during readback')

    def expire(self, limit=100):
        collections = self.collections
        require_current(self.engine)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('Bounded catalog retention maintenance required')
        with self.engine.begin() as conn:
            now = _now_ms(conn) // 1000
            owner = users.alias('intigriti_owner')
            approver = users.alias('intigriti_approver')
            rows = list(conn.execute(select(collections.c.run_id, collections.c.owner_id)
                .join(approvals, approvals.c.id == collections.c.approval_id)
                .join(owner, owner.c.id == collections.c.owner_id)
                .join(approver, approver.c.id == approvals.c.approved_by)
                .where(collections.c.redacted_at.is_(None), or_(collections.c.expires_at <= now,
                    approvals.c.active.is_(False), approvals.c.expires_at <= now,
                    owner.c.active.is_(False), owner.c.role.notin_(['owner','researcher']),
                    approver.c.active.is_(False), approver.c.role != 'owner'))
                .order_by(collections.c.expires_at, collections.c.run_id).limit(limit)).mappings())
            changed = 0
            for row in rows:
                count = conn.execute(update(collections).where(collections.c.run_id == row['run_id'],
                    collections.c.redacted_at.is_(None)).values(payload={}, redacted_at=now)).rowcount
                if count:
                    changed += count
                    audit(conn, row['owner_id'], self.platform + '_source_collection_redacted', row['run_id'])
            return changed
