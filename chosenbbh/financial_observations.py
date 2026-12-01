"""Purpose-approved private financial observations, never a bank/payment ledger."""
import argparse
import json
import os
from pathlib import Path
from sqlalchemy import select, insert, update, or_
from .accounts import AccessDenied, audit
from .database import (financial_collections as collections, discovery_requests as receipts,
    discovery_approvals as approvals, discovery_runs as runs, users, make_engine)
from .discovery_access import DiscoveryAccess, FINANCIAL_PROFILE, _digest, _configuration, _binding, _request, _now_ms
from .financial_collection import collect
from .financial_integrity import validate_collection
from .financial_transport import FinancialReader
from .hackerone_financial import FinancialRequest, decode_page
from .hackerone_transport import credential_metadata
from .migrations import require_current


def _verify_payload(payload):
    try:
        validate_collection(payload)
    except (ValueError, TypeError, KeyError):
        raise AccessDenied('Financial collection commitment or claim boundary differs') from None


def _verify_receipts(conn, owner, run, payload):
    _verify_payload(payload)
    rows = list(conn.execute(select(receipts).where(receipts.c.run_id == run)).mappings())
    if len(rows) != len(payload['pages']):
        raise AccessDenied('Financial collection does not match complete request history')
    by_digest = {row['request_sha256']:row for row in rows}
    offset, byte_count = 0, 0
    for number, page in enumerate(payload['pages'], 1):
        request = FinancialRequest(payload['resource'], number, payload['page_size'])
        metadata = _request(request)
        receipt = by_digest.get(_digest(metadata))
        if (not receipt or receipt['owner_id'] != owner or receipt['state'] != 'received'
                or _digest(receipt['request']) != _digest(metadata) or receipt['response_sha256'] != page['response_sha256']
                or receipt['object_count'] != page['object_count'] or page['source_url'] != request.url
                or page['page_number'] != number or page['object_offset'] != offset):
            raise AccessDenied('Financial page provenance differs')
        offset += page['object_count']
        byte_count += page['response_bytes']
    if offset != len(payload['objects']) or byte_count != payload['response_bytes']:
        raise AccessDenied('Financial page bounds differ')


class FinancialObservations:
    def __init__(self, engine):
        self.engine = engine

    def _publish(self, conn, owner, run, token, payload):
        access = DiscoveryAccess(self.engine)
        _, approval = access._run(conn, owner, run, token, lock=True)
        if (approval['configuration']['profile'] != FINANCIAL_PROFILE
                or payload['resource'] != approval['configuration']['financial_resource']):
            raise AccessDenied('Separate matching financial read approval required')
        _verify_receipts(conn, owner, run, payload)
        access._complete(conn, owner, run, token)
        now = _now_ms(conn) // 1000
        conn.execute(insert(collections).values(run_id=run, owner_id=owner,
            approval_id=approval['id'], payload=payload, payload_sha256=_digest(payload),
            recorded_at=now, expires_at=min(approval['expires_at'],
                now + approval['configuration']['metadata_retention_seconds'])))
        audit(conn, owner, 'financial_source_collection_recorded', run)

    def collect(self, owner, approval_id, request_key, credential_path, *, checkpoint=None, publish_hook=None, peer_profile=None):
        require_current(self.engine)
        access = DiscoveryAccess(self.engine)
        with self.engine.connect() as conn:
            approval = access._allowed(conn, owner, approval_id, lock=False)
        config = approval['configuration']
        if config['profile'] != FINANCIAL_PROFILE:
            raise AccessDenied('Separate financial read approval required')
        if checkpoint is not None:
            checkpoint()
        actual = credential_metadata(credential_path)
        if any(config[name] != value for name, value in actual.items()):
            raise AccessDenied('Financial credential differs from reviewed approval')
        run, token = access.start(owner, approval_id, request_key)
        try:
            def check():
                if checkpoint is not None:
                    checkpoint()
                access.check(owner, run, token)
            reader = FinancialReader(peer_profile=peer_profile, credential_path=credential_path,
                credential_sha256=config['credential_sha256'], checkpoint=check,
                before_request=lambda request:access.reserve(owner, run, token, request),
                request_limit=config['max_requests_per_run'])
            def read(request):
                body = reader.read(request)
                result = decode_page(body, request)
                result.update(source_authenticity_verified=True, testing_authorized=False,
                    submission_authorized=False)
                access.receive(owner, run, token, request, result)
                return body
            payload = collect(FinancialRequest(config['financial_resource']), read=read,
                checkpoint=check, max_pages=config['max_requests_per_run'])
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
            raise ValueError('Bounded financial history required')
        summaries, references = [], []
        rows = self._rows(actor, limit)
        try:
            for row in rows:
                summaries.append(self._summary(row))
                references.append(self._publication_reference(row))
        finally:
            rows.close()
        with self.engine.connect() as conn:
            self._require_current_collections(conn, actor, references)
        return summaries

    def _summary(self, row):
        payload = row['payload']
        return {**{name:row[name] for name in ('run_id','approval_id','recorded_at','expires_at','payload_sha256')},
            **{name:payload[name] for name in ('collection_sha256','resource','response_bytes',
                'unidentified_object_count','stable_object_identities_complete', 'pagination_exhausted',
                'atomic_snapshot_verified','account_history_complete_verified', 'bank_receipt_verified',
                'earnings_total','received_payments_total','net_realized_profit','training_truth')},
            'page_count':len(payload['pages']), 'object_count':len(payload['objects']),
            'transport_receipts_verified':True, 'platform_account_identity_verified':False,
            'financial_ledger_posting_authorized':False}

    def detail(self, actor, run_id, *, offset=0, limit=50):
        if (not isinstance(run_id, str) or not 1 <= len(run_id) <= 36
                or type(offset) is not int or not 0 <= offset <= 10000
                or type(limit) is not int or not 1 <= limit <= 100):
            raise ValueError('Bounded financial observation page required')
        rows = self._rows(actor, 1, run_id=run_id)
        try:
            row = next(rows, None)
        finally:
            rows.close()
        if row is None:
            raise AccessDenied('Private financial collection unavailable')
        with self.engine.connect() as conn:
            self._require_current_collections(conn, actor, [row])
        payload = row['payload']
        return {**self._summary(row), 'offset':offset, 'limit':limit,
            'objects':payload['objects'][offset:offset+limit],
            'object_sha256s':[_digest(item) for item in payload['objects'][offset:offset+limit]],
            'pages':payload['pages'],
            'more_objects_available':offset+limit < len(payload['objects'])}

    @staticmethod
    def _publication_reference(row):
        return {name: row[name] for name in (
            'run_id', 'owner_id', 'approval_id', 'payload_sha256', 'recorded_at', 'expires_at')}

    def _require_current_collections(self, conn, actor, rows):
        """Final read fence: cached projections cannot outlive retained authority.

        Recheck only bounded metadata, not private payment objects. This is a
        publication-time observation, not a lock held across HTTP delivery.
        """
        if type(rows) not in (list, tuple) or len(rows) > 100:
            raise ValueError('Bounded financial publication references required')
        now = _now_ms(conn) // 1000
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.active.is_(True), users.c.role == actor['role'],
                users.c.role.in_(['owner', 'researcher']))).first():
            raise AccessDenied('Financial publication account unavailable')
        fields = ('owner_id', 'approval_id', 'payload_sha256', 'recorded_at', 'expires_at')
        expected = {}
        for row in rows:
            value = tuple(row[name] for name in fields)
            if row['run_id'] in expected and expected[row['run_id']] != value:
                raise AccessDenied('Financial publication commitments differ')
            expected[row['run_id']] = value
        if not expected:
            return now
        approver = users.alias('financial_publication_approver')
        owner = users.alias('financial_publication_owner')
        query = select(collections.c.run_id, *(collections.c[name] for name in fields))
        query = query.join(approvals, approvals.c.id == collections.c.approval_id)
        query = query.join(runs, runs.c.id == collections.c.run_id)
        query = query.join(approver, approver.c.id == approvals.c.approved_by)
        query = query.join(owner, owner.c.id == collections.c.owner_id).where(
            collections.c.run_id.in_(expected), collections.c.owner_id == actor['id'],
            collections.c.redacted_at.is_(None), collections.c.expires_at > now,
            approvals.c.owner_id == actor['id'], approvals.c.active.is_(True),
            approvals.c.expires_at > now, approver.c.active.is_(True), approver.c.role == 'owner',
            owner.c.active.is_(True), owner.c.role == actor['role'],
            runs.c.owner_id == actor['id'], runs.c.approval_id == approvals.c.id,
            runs.c.state == 'completed', runs.c.approval_binding_sha256 == approvals.c.binding_sha256)
        current = {row[0]: tuple(row[1:]) for row in conn.execute(query)}
        if current != expected:
            raise AccessDenied('Financial source changed, expired or was revoked before publication')
        return now

    def _rows(self, actor, limit, *, run_id=None):
        require_current(self.engine)
        with self.engine.connect() as conn:
            yield from self._retained(conn, actor, limit, run_id=run_id)

    def _retained(self, conn, actor, limit, *, run_id=None):
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.active.is_(True), users.c.role == actor['role'],
                users.c.role.in_(['owner', 'researcher']))).first():
            raise AccessDenied('Private financial history unavailable')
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
                _verify_receipts(conn, actor['id'], row['run_id'], row['payload'])
                if (config['profile'] != FINANCIAL_PROFILE
                        or config['financial_resource'] != row['payload']['resource']
                        or _binding(actor['id'], approval['approved_by'], config, approval['expires_at']) != approval['binding_sha256']
                        or run['approval_binding_sha256'] != approval['binding_sha256']
                        or _digest(row['payload']) != row['payload_sha256']):
                    raise ValueError()
            except (ValueError, TypeError, KeyError):
                raise AccessDenied('Financial source provenance differs') from None
            yield dict(row)

    def expire(self, limit=100):
        require_current(self.engine)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('Bounded financial retention maintenance required')
        with self.engine.begin() as conn:
            now = _now_ms(conn) // 1000
            owner = users.alias('financial_owner')
            approver = users.alias('financial_approver')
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
                    audit(conn, row['owner_id'], 'financial_source_collection_redacted', row['run_id'])
            return changed


def main():
    parser = argparse.ArgumentParser(description='Read only separately approved HackerOne financial observations')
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
        run = FinancialObservations(engine).collect(args.owner_id, args.approval_id, args.request_key, args.credential_file)
        print(json.dumps({'completed_financial_observation_run':run, 'financial_ledger_posting_authorized':False}))
    finally:
        engine.dispose()


if __name__ == '__main__':
    main()
