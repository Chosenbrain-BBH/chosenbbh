"""Private, evidence-bound HackerOne catalogs and historical scope snapshots.

Endpoint exhaustion is not an atomic platform snapshot, policy interpretation,
testing permission or earned money. Remote instructions remain untrusted data.
"""
import json
import uuid
from sqlalchemy import select, update

from .accounts import AccessDenied, audit
from .database import (users, discovery_requests, discovery_pages as pages,
    discovery_approvals,
    opportunity_catalogs as catalogs, opportunity_catalog_heads as heads,
    opportunity_programs as programs, opportunity_snapshots as snapshots)
from .discovery_access import DiscoveryAccess, INVENTORY_PROFILE, NAMED_PROGRAM_PROFILE, _binding, _configuration, _digest, _request, _now_ms
from .hackerone_discovery import DiscoveryRequest, _object, _identifier, _handle
from .persistence import conflict_insert
from .catalog_order import review_band

MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_INVENTORY_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_AGE_SECONDS = 86400


def _review_priority(entry):
    """Metadata collection ordering only; no scope or reward inference."""
    return review_band(entry.get('submission_state'),entry.get('offers_bounties'))


def _age_limit(value):
    if type(value) is not int or not 1 <= value <= 30 * 86400:
        raise ValueError('Bounded observational freshness window required')


def _freshness(conn, owner_id, evidence, now, maximum, *, source_pages=None):
    """Age of the oldest collected page, never age of publication or permission."""
    result = {'status':'not_observed', 'observed_at':now, 'max_age_seconds':maximum,
        'oldest_collected_at':None, 'newest_collected_at':None, 'oldest_age_seconds':None,
        'basis':'oldest_verified_source_page_collection_time', 'testing_authorized':False}
    if evidence is None:
        return result
    sources = evidence['payload']['sources']
    if not isinstance(sources, list) or not 1 <= len(sources) <= 100:
        raise AccessDenied('Bounded inventory source manifest required')
    # Reuse only this checkpoint's receipt-validated rows when supplied by
    # programme review. Never cache evidence across permission checkpoints.
    if source_pages is None:
        source_pages=list(conn.execute(select(pages).where(
            pages.c.request_id.in_([source['request_id'] for source in sources]),
            pages.c.owner_id==owner_id,pages.c.run_id==evidence['run_id']).limit(101)).mappings())
    bindings={row['request_id']:row for row in source_pages}
    if len(bindings)!=len(source_pages):
        raise AccessDenied('Inventory freshness repeats a stored page')
    times = []
    seen = set()
    for source in sources:
        identifier = source['request_id']
        if identifier in seen:
            raise AccessDenied('Inventory source manifest repeats a page')
        seen.add(identifier)
        row = bindings.get(identifier)
        if (not row or row['owner_id']!=owner_id or row['run_id']!=evidence['run_id']
                or _source(_integrity(dict(row))) != source):
            raise AccessDenied('Inventory freshness lost its source binding')
        collected = row['payload']['retrieved_at']
        if type(collected) is not int or collected <= 0:
            raise AccessDenied('Valid source collection time required')
        times.append(collected)
    oldest, newest = min(times), max(times)
    result.update(oldest_collected_at=oldest, newest_collected_at=newest)
    if newest > now:
        result['status'] = 'future_dated'
    else:
        result.update(status='recently_collected' if now - oldest <= maximum else 'stale',
            oldest_age_seconds=now - oldest)
    return result


def _bytes(value):
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode())


def _normal_object(value, resource):
    if not isinstance(value, dict):
        raise ValueError('Invalid stored discovery object')
    raw = {'id': value.get('platform_id'),
        'type': 'program' if resource in {'program', 'programs'} else 'scope-exclusion' if resource == 'scope_exclusions' else 'structured-scope',
        'attributes': {key: item for key, item in value.items() if key not in {
            'platform_id', 'testing_authorized', 'submission_authorized', 'policy_review_required', 'instructions_trusted'}}}
    if _object(raw, resource) != value:
        raise ValueError('Stored discovery object differs from fixed minimized schema')


def _payload(request, result):
    required = {'platform', 'resource', 'program_handle', 'source_url', 'response_sha256',
        'objects', 'next_request', 'scope_inventory_complete', 'testing_authorized',
        'submission_authorized', 'source_authenticity_verified', 'retrieved_at'}
    if (set(result) != required or result['platform'] != 'hackerone' or result['resource'] != request.resource
            or result['program_handle'] != request.handle or result['source_url'] != request.url
            or result['scope_inventory_complete'] is not False
            or result['testing_authorized'] is not False or result['submission_authorized'] is not False
            or result['source_authenticity_verified'] is not True
            or type(result['retrieved_at']) is not int or result['retrieved_at'] <= 0):
        raise ValueError('Exact authenticated discovery page required')
    for obj in result['objects']:
        _normal_object(obj, request.resource)
    if (len(result['objects']) > request.object_limit
            or request.resource == 'program' and (len(result['objects']) != 1 or result['objects'][0]['handle'] != request.handle)):
        raise ValueError('Stored resource cardinality or identity differs')
    next_request = result['next_request']
    if next_request is not None:
        if not result['objects'] or request.resource in {'program', 'scope_exclusions'} or next_request != DiscoveryRequest(
                request.resource, request.handle, request.page + 1, request.size) or type(next_request) is not DiscoveryRequest:
            raise ValueError('Stored pagination must advance the exact bounded resource')
    payload = dict(result, version='hackerone-discovery-page-v1', request=_request(request),
        next_request=None if next_request is None else _request(next_request))
    if _bytes(payload) > MAX_PAGE_BYTES:
        raise ValueError('Normalized discovery page exceeds storage allowance')
    return payload


def capture_page(conn, owner_id, run_id, request, result):
    """Same transaction as the actual TLS receipt; no HTTP import interface."""
    from .inventory_retention import capture
    capture(conn, owner_id)
    payload = _payload(request, result)
    receipt = conn.execute(select(discovery_requests).where(discovery_requests.c.owner_id == owner_id,
        discovery_requests.c.run_id == run_id, discovery_requests.c.request_sha256 == _digest(_request(request)),
        discovery_requests.c.state == 'received')).mappings().one()
    if receipt['request'] != payload['request'] or receipt['response_sha256'] != payload['response_sha256']:
        raise AccessDenied('Discovery receipt binding differs')
    retained = list(conn.execute(select(pages.c.payload).where(pages.c.owner_id == owner_id,
        pages.c.run_id == run_id).limit(101)).scalars())
    if len(retained) >= 100 or _bytes(payload) + sum(_bytes(value) for value in retained) > MAX_INVENTORY_BYTES:
        raise ValueError('Retained inventory pages exceed the run allowance')
    conn.execute(conflict_insert(conn, pages).values(request_id=receipt['id'], owner_id=owner_id,
        run_id=run_id, payload=payload, payload_sha256=_digest(payload), created_at_ms=_now_ms(conn))
        .on_conflict_do_nothing(index_elements=[pages.c.request_id]))


def _integrity(row, *, allow_redacted=False):
    if not isinstance(row['payload'], dict) or _digest(row['payload']) != row['payload_sha256']:
        raise AccessDenied('Stored opportunity evidence integrity differs')
    if row['payload'].get('version') == 'inventory-retention-redacted-v1' and not allow_redacted:
        raise AccessDenied('Inventory payload redacted under its approved retention policy')
    return row


def _source(row):
    payload = row['payload']
    return {'request_id': row['request_id'], 'request': payload['request'],
        'response_sha256': payload['response_sha256'], 'payload_sha256': row['payload_sha256']}


def _run_pages(conn, owner_id, run_id):
    from .inventory_retention import check
    check(conn, owner_id)
    receipts = [dict(row) for row in conn.execute(select(discovery_requests).where(
        discovery_requests.c.run_id == run_id, discovery_requests.c.owner_id == owner_id).limit(101)).mappings()]
    rows = [dict(row) for row in conn.execute(select(pages).where(
        pages.c.run_id == run_id, pages.c.owner_id == owner_id).limit(101)).mappings()]
    if not receipts or len(receipts) > 100 or len(rows) != len(receipts):
        raise AccessDenied('Every bounded inventory request needs a captured page')
    bindings = {row['id']: row for row in receipts}
    total = 0
    for row in rows:
        _integrity(row)
        payload = row['payload']
        metadata = payload['request']
        request = DiscoveryRequest(metadata['resource'], metadata['handle'], metadata['page'], metadata['size'])
        if metadata != _request(request):
            raise AccessDenied('Stored inventory request differs from fixed endpoint')
        decoded = {key: value for key, value in payload.items() if key not in {'version', 'request'}}
        next_metadata = decoded['next_request']
        if next_metadata is not None:
            next_request = DiscoveryRequest(next_metadata['resource'], next_metadata['handle'], next_metadata['page'], next_metadata['size'])
            if next_metadata != _request(next_request):
                raise AccessDenied('Stored inventory continuation differs')
            decoded['next_request'] = next_request
        if payload != _payload(request, decoded):
            raise AccessDenied('Stored discovery page differs from fixed schema')
        receipt = bindings.get(row['request_id'])
        if (not receipt or receipt['state'] != 'received' or receipt['request'] != metadata
                or receipt['request_sha256'] != _digest(metadata) or receipt['response_sha256'] != payload['response_sha256']
                or receipt['object_count'] != len(payload['objects'])):
            raise AccessDenied('Stored page lost its immutable receipt binding')
        total += _bytes(payload)
    if total > MAX_INVENTORY_BYTES:
        raise ValueError('Inventory exceeds bounded retained evidence allowance')
    return rows


def _chain(rows, resource, handle):
    ordered = sorted((row for row in rows if row['payload']['resource'] == resource
        and row['payload']['program_handle'] == handle), key=lambda row: row['payload']['request']['page'])
    if not ordered:
        raise ValueError('Inventory resource is missing')
    first = ordered[0]['payload']['request']
    objects = []
    for number, row in enumerate(ordered, 1):
        payload = row['payload']
        if payload['request'] != _request(DiscoveryRequest(resource, handle, number, first['size'])):
            raise ValueError('Inventory pagination has a gap or changed bounds')
        expected = None if number == len(ordered) else ordered[number]['payload']['request']
        if payload['next_request'] != expected:
            raise ValueError('Inventory is truncated or has unsolicited pages')
        objects.extend(payload['objects'])
    identities = [obj['platform_id'] for obj in objects]
    handles = [obj['handle'].lower() for obj in objects] if resource in {'programs', 'program'} else identities
    if len(set(identities)) != len(identities) or len(set(handles)) != len(handles):
        raise ValueError('Inventory repeats an identity across pages')
    return objects, ordered


class Opportunities:
    def __init__(self, engine):
        self.engine = engine
        self.access = DiscoveryAccess(engine)

    def _session(self, owner_id, approval_id, key, path, checkpoint=None, *, program_review=False, peer_profile=None):
        with self.engine.connect() as conn:
            approval = self.access._allowed(conn, owner_id, approval_id, lock=False)
        if approval['configuration']['profile'] != INVENTORY_PROFILE and not (
                program_review and approval['configuration']['profile'] == NAMED_PROGRAM_PROFILE):
            raise AccessDenied('Stored inventory requires a new reviewed read-and-retain profile')
        return self.access.session(owner_id, approval_id, key, path, checkpoint=checkpoint, peer_profile=peer_profile)

    def refresh_catalog(self, owner_id, approval_id, key, path, *, checkpoint=None, publish_hook=None, peer_profile=None):
        session = self._session(owner_id, approval_id, key, path, checkpoint, peer_profile=peer_profile)
        try:
            request = DiscoveryRequest(size=100)
            total = 0
            while request is not None:
                result = session.get(request)
                total += _bytes(_payload(request, result))
                if total > MAX_INVENTORY_BYTES:
                    raise ValueError('Inventory collection exceeds storage allowance')
                request = result['next_request']
            return self.publish_catalog(owner_id, session.id, session._token, publish_hook=publish_hook)
        except Exception:
            self.access.fail(owner_id, session.id, session._token)
            raise

    def publish_catalog(self, owner_id, run_id, token, *, publish_hook=None):
        with self.engine.begin() as conn:
            _, approval = self.access._run(conn, owner_id, run_id, token, lock=True)
            if approval['configuration']['profile'] != INVENTORY_PROFILE:
                raise AccessDenied('Stored inventory profile unavailable')
            rows = _run_pages(conn, owner_id, run_id)
            objects, ordered = _chain(rows, 'programs', None)
            if len(ordered) != len(rows):
                raise ValueError('Catalog run contains unrelated requests')
            identifier = str(uuid.uuid4())
            payload = {'version': 'hackerone-opportunity-catalog-v1', 'platform': 'hackerone',
                'approval_id':approval['id'], 'approval_binding_sha256':approval['binding_sha256'],
                'program_count': len(objects), 'sources': [_source(row) for row in ordered],
                'pagination_exhausted': True, 'inventory_atomic': False,
                'testing_authorized': False, 'submission_authorized': False, 'instructions_trusted': False}
            conn.execute(conflict_insert(conn, catalogs).values(id=identifier, owner_id=owner_id,
                run_id=run_id, payload=payload, payload_sha256=_digest(payload), created_at_ms=_now_ms(conn)))
            for row in ordered:
                for entry in row['payload']['objects']:
                    conn.execute(conflict_insert(conn, programs).values(owner_id=owner_id,
                        platform_id=entry['platform_id'], handle=entry['handle'], catalog_id=identifier,
                        page_id=row['request_id'], entry=entry).on_conflict_do_update(
                            index_elements=[programs.c.owner_id, programs.c.platform_id], set_={
                                'handle':entry['handle'], 'catalog_id':identifier, 'page_id':row['request_id'], 'entry':entry}))
            conn.execute(conflict_insert(conn, heads).values(owner_id=owner_id, catalog_id=identifier)
                .on_conflict_do_update(index_elements=[heads.c.owner_id], set_={'catalog_id':identifier}))
            self.access._complete(conn, owner_id, run_id, token)
            if publish_hook is not None:
                publish_hook(conn, identifier)
            audit(conn, owner_id, 'opportunity_catalog_published', identifier)
            return identifier

    def _head(self, conn, owner_id):
        from .inventory_retention import check
        check(conn, owner_id)
        row = conn.execute(select(catalogs).join(heads, heads.c.catalog_id == catalogs.c.id).where(
            heads.c.owner_id == owner_id, catalogs.c.owner_id == owner_id)).mappings().first()
        return None if row is None else _integrity(dict(row))

    def _program(self, conn, owner_id, platform_id):
        from .inventory_retention import check
        check(conn, owner_id)
        _identifier(platform_id)
        row = conn.execute(select(programs).where(programs.c.owner_id == owner_id,
            programs.c.platform_id == platform_id)).mappings().first()
        if not row:
            raise AccessDenied('Opportunity unavailable')
        source = conn.execute(select(pages).where(pages.c.request_id == row['page_id'],
            pages.c.owner_id == owner_id)).mappings().first()
        if not source or row['entry'] not in _integrity(dict(source))['payload']['objects']:
            raise AccessDenied('Opportunity catalog entry lost its source binding')
        return dict(row)

    def refresh_program(self, owner_id, approval_id, key, path, platform_id, *, checkpoint=None, publish_hook=None, peer_profile=None):
        with self.engine.connect() as conn:
            head = self._head(conn, owner_id)
            program = self._program(conn, owner_id, platform_id)
            approval = self.access._allowed(conn, owner_id, approval_id, lock=False)
            named = approval['configuration']['profile'] == NAMED_PROGRAM_PROFILE
            proposal = approval['configuration'].get('program_review_proposal', {})
            if (not head or program['catalog_id'] != head['id']
                    or named and (proposal['platform_id'] != platform_id or proposal['catalog_id'] != head['id'])
                    or not named and (head['payload']['approval_id'] != approval_id
                        or head['payload']['approval_binding_sha256'] != approval['binding_sha256'])):
                raise AccessDenied('Opportunity is not in the current observed catalog')
        session = self._session(owner_id, approval_id, key, path, checkpoint, program_review=True, peer_profile=peer_profile)
        handle = program['handle']
        try:
            current = session.get(DiscoveryRequest('program', handle))
            if current['objects'][0]['platform_id'] != platform_id:
                raise AccessDenied('Program handle now identifies a different platform object')
            total = _bytes(_payload(DiscoveryRequest('program', handle), current))
            request = DiscoveryRequest('structured_scopes', handle, size=100)
            while request is not None:
                result = session.get(request)
                total += _bytes(_payload(request, result))
                if total > MAX_INVENTORY_BYTES:
                    raise ValueError('Program snapshot exceeds collection allowance')
                request = result['next_request']
            session.get(DiscoveryRequest('scope_exclusions', handle))
            return self.publish_program(owner_id, session.id, session._token, platform_id, head['id'], publish_hook=publish_hook)
        except Exception:
            self.access.fail(owner_id, session.id, session._token)
            raise

    def publish_program(self, owner_id, run_id, token, platform_id, catalog_id, *, publish_hook=None):
        with self.engine.begin() as conn:
            _, approval = self.access._run(conn, owner_id, run_id, token, lock=True)
            profile = approval['configuration']['profile']
            if profile not in (INVENTORY_PROFILE, NAMED_PROGRAM_PROFILE):
                raise AccessDenied('Stored program inventory profile unavailable')
            head = self._head(conn, owner_id)
            program = self._program(conn, owner_id, platform_id)
            proposal = approval['configuration'].get('program_review_proposal', {})
            if (not head or head['id'] != catalog_id or program['catalog_id'] != catalog_id
                    or profile == NAMED_PROGRAM_PROFILE and (
                        proposal['platform_id'] != platform_id or proposal['catalog_id'] != catalog_id)
                    or profile == INVENTORY_PROFILE and (
                        head['payload']['approval_id'] != approval['id']
                        or head['payload']['approval_binding_sha256'] != approval['binding_sha256'])):
                raise AccessDenied('Catalog changed during program retrieval; review retained evidence')
            rows = _run_pages(conn, owner_id, run_id)
            current, program_rows = _chain(rows, 'program', program['handle'])
            scope, scope_rows = _chain(rows, 'structured_scopes', program['handle'])
            exclusions, exclusion_rows = _chain(rows, 'scope_exclusions', program['handle'])
            if len(current) != 1 or current[0]['platform_id'] != platform_id or len(rows) != len(program_rows + scope_rows + exclusion_rows):
                raise ValueError('Program snapshot contains an unrelated identity or request')
            identifier = str(uuid.uuid4())
            payload = {'version':'hackerone-program-snapshot-v1', 'platform':'hackerone',
                'approval_id':approval['id'], 'approval_binding_sha256':approval['binding_sha256'],
                'catalog_id':catalog_id, 'program':current[0], 'scope_count':len(scope), 'exclusion_count':len(exclusions),
                'sources':[_source(row) for row in program_rows + scope_rows + exclusion_rows],
                'pagination_exhausted':True, 'inventory_atomic':False, 'core_platform_exclusions_included':False,
                'policy_review_required':True, 'instructions_trusted':False,
                'testing_authorized':False, 'submission_authorized':False}
            conn.execute(conflict_insert(conn, snapshots).values(id=identifier, owner_id=owner_id,
                platform_id=platform_id, run_id=run_id, payload=payload,
                payload_sha256=_digest(payload), created_at_ms=_now_ms(conn)))
            conn.execute(update(programs).where(programs.c.owner_id == owner_id,
                programs.c.platform_id == platform_id).values(snapshot_id=identifier))
            self.access._complete(conn, owner_id, run_id, token)
            if publish_hook is not None:
                publish_hook(conn, identifier)
            audit(conn, owner_id, 'opportunity_program_snapshot_published', identifier)
            return identifier

    def _actor(self, conn, actor):
        if not conn.execute(select(users.c.id).where(users.c.id == actor['id'],
                users.c.role == actor['role'], users.c.active.is_(True), users.c.role.in_(['owner', 'researcher']))).first():
            raise AccessDenied('Private opportunity inventory unavailable')

    def list(self, actor, limit=50, *, after_handle=None, catalog_id=None, max_age_seconds=DEFAULT_MAX_AGE_SECONDS):
        _age_limit(max_age_seconds)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded opportunity list required')
        if after_handle is not None:
            _handle(after_handle)
            if not isinstance(catalog_id, str):
                raise ValueError('Continuation must pin its observed catalog')
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            head = self._head(conn, actor['id'])
            freshness = _freshness(conn, actor['id'], head, _now_ms(conn) // 1000, max_age_seconds)
            if catalog_id is not None and (not head or head['id'] != catalog_id):
                raise ValueError('Catalog changed or unavailable; restart inventory browsing')
            query = select(programs).where(programs.c.owner_id == actor['id'],
                programs.c.catalog_id == (None if head is None else head['id']))
            if after_handle is not None:
                query = query.where(programs.c.handle > after_handle)
            rows = [] if not head else [dict(row) for row in conn.execute(
                query.order_by(programs.c.handle, programs.c.platform_id).limit(limit + 1)).mappings()]
            result = []
            for row in rows[:limit]:
                checked = self._program(conn, actor['id'], row['platform_id'])
                entry = checked['entry']
                result.append({key:entry[key] for key in ('platform_id', 'handle', 'name', 'offers_bounties', 'currency', 'submission_state')})
                result[-1].update(snapshot_id=checked['snapshot_id'], policy_available=entry['policy'] is not None,
                    testing_authorized=False, submission_authorized=False)
        return {'catalog_id':None if head is None else head['id'], 'programs':result,
            'freshness':freshness,
            'next_cursor':None if len(rows) <= limit else {'catalog_id':head['id'], 'after_handle':result[-1]['handle']},
            'truncated':len(rows) > limit, 'pagination_exhausted':head is not None,
            'inventory_atomic':False, 'testing_authorized':False, 'submission_authorized':False}

    def review_candidates(self, actor, limit=20, *, max_age_seconds=DEFAULT_MAX_AGE_SECONDS):
        """Prioritize scope/policy collection, never authorize research.

        Examine the complete receipt-bound catalogue before applying the output
        limit. Advertised bounty/open status is a review signal, not an award,
        account entitlement, asset eligibility or reward probability.
        """
        _age_limit(max_age_seconds)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded review candidate limit required')
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            head = self._head(conn, actor['id'])
            now = _now_ms(conn) // 1000
            freshness = _freshness(conn, actor['id'], head, now, max_age_seconds)
            entries = []
            if head:
                rows = _run_pages(conn, actor['id'], head['run_id'])
                entries, ordered = _chain(rows, 'programs', None)
                if (len(ordered) != len(rows) or head['payload']['program_count'] != len(entries) or
                        head['payload']['sources'] != [_source(row) for row in ordered] or
                        head['payload']['pagination_exhausted'] is not True):
                    raise AccessDenied('Complete review catalogue provenance required')
                original = conn.execute(select(discovery_approvals).where(
                    discovery_approvals.c.id == head['payload']['approval_id'],
                    discovery_approvals.c.owner_id == actor['id'])).mappings().first()
                if original is None:
                    raise AccessDenied('Review catalogue account provenance unavailable')
                try:
                    _configuration(original['configuration'])
                    binding = _binding(original['owner_id'], original['approved_by'],
                        original['configuration'], original['expires_at'])
                except (KeyError, TypeError, ValueError):
                    raise AccessDenied('Review catalogue account provenance differs') from None
                if (original['configuration']['profile'] != INVENTORY_PROFILE or
                        binding != original['binding_sha256'] or binding != head['payload']['approval_binding_sha256']):
                    raise AccessDenied('Review catalogue account provenance differs')
                freshness = _freshness(conn, actor['id'], head, now, max_age_seconds, source_pages=rows)
            current = freshness['status'] == 'recently_collected'
            candidates = []
            closed = 0
            for entry in entries:
                if entry['submission_state'] != 'open':
                    closed += 1
                    continue
                bounty = entry['offers_bounties']
                band = _review_priority(entry)
                candidates.append({'platform_id': entry['platform_id'], 'handle': entry['handle'],
                    'name': entry['name'][:200], 'name_truncated': len(entry['name']) > 200,
                    'currency': entry['currency'], 'offers_bounties': bounty,
                    'priority_band': band,
                    'reason': 'open_advertised_bounty_program' if band == 0 else
                        'open_program_reward_status_unknown' if band == 1 else 'open_nonbounty_program',
                    'next_step': 'collect_scope_and_policy' if current else 'refresh_catalogue',
                    'policy_text_recorded': entry['policy'] is not None,
                    'published_reward_amount': None, 'expected_earnings': None,
                    'research_cost_estimate': None, 'testing_authorized': False,
                    'submission_authorized': False, 'account_eligibility_verified': False})
            candidates.sort(key=lambda row: (row['priority_band'], row['handle'], row['platform_id']))
            from .inventory_retention import check
            retention = check(conn, actor['id'], required=head is not None)
            self._actor(conn, actor)
            if head and conn.execute(select(heads.c.catalog_id).where(heads.c.owner_id == actor['id'])).scalar_one_or_none() != head['id']:
                raise AccessDenied('Review catalogue changed; refresh preparation')
            return {'version': 'catalogue-review-priority-v1', 'catalog_id': head['id'] if head else None,
                'observed_at_ms': _now_ms(conn), 'expires_at_ms': (retention or {}).get('expires_at_ms'),
                'status': 'review_candidates_available' if current else 'held_inventory',
                'freshness': freshness, 'catalogue_programs_examined': len(entries),
                'closed_or_unknown_submission_programs': closed, 'open_programs': len(candidates),
                'open_advertised_bounty_programs': sum(row['offers_bounties'] is True for row in candidates),
                'candidates': candidates[:limit] if current else [],
                'truncated': current and len(candidates) > limit,
                'priority_basis': 'open_submission_then_advertised_bounty_then_stable_handle_order',
                'unknown_factors': ['published_reward_amounts', 'permitted_methods', 'technologies',
                    'available_authorized_assets', 'duplicate_risk', 'investigation_complexity', 'research_costs'],
                'testing_authorized': False, 'submission_authorized': False,
                'instructions_trusted': False, 'financial_records_used': False}

    def detail(self, actor, platform_id, limit=20, *, max_age_seconds=DEFAULT_MAX_AGE_SECONDS):
        _age_limit(max_age_seconds)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded snapshot history required')
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            program = self._program(conn, actor['id'], platform_id)
            head = self._head(conn, actor['id'])
            history = [_integrity(dict(row), allow_redacted=True) for row in conn.execute(select(snapshots).where(
                snapshots.c.owner_id == actor['id'], snapshots.c.platform_id == platform_id)
                .order_by(snapshots.c.created_at_ms.desc(), snapshots.c.id).limit(limit)).mappings()]
            latest = conn.execute(select(snapshots).where(snapshots.c.id == program['snapshot_id'],
                snapshots.c.owner_id == actor['id'], snapshots.c.platform_id == platform_id)).mappings().first()
            if program['snapshot_id'] is not None and latest is None:
                raise AccessDenied('Current program snapshot unavailable')
            latest = None if latest is None else _integrity(dict(latest))
            now = _now_ms(conn) // 1000
            freshness = {'catalog':_freshness(conn, actor['id'], head, now, max_age_seconds),
                'program_snapshot':_freshness(conn, actor['id'], latest, now, max_age_seconds)}
        return {'program':program, 'currently_listed':head is not None and program['catalog_id'] == head['id'],
            'freshness':freshness,
            'latest_snapshot_catalog_matches':bool(latest and head and latest['payload']['catalog_id'] == head['id']),
            'snapshots':[dict(row, payload={key:value for key,value in row['payload'].items() if key != 'program'}) for row in history],
            'testing_authorized':False, 'submission_authorized':False,
            'latest_snapshot_matches_catalog':bool(latest and latest['payload']['program'] == program['entry'])}

    def prepare_program_review(self, actor, platform_id, *, max_requests=10,
                               retention_seconds=86400):
        """Prepare a proposal, never grant access or reactivate the catalog grant."""
        with self.engine.connect() as conn:
            return self._prepare_program_review(conn, actor, platform_id,
                max_requests=max_requests, retention_seconds=retention_seconds)

    def _prepare_program_review(self, conn, actor, platform_id, *, max_requests,
                                retention_seconds):
        if (type(max_requests) is not int or not 3 <= max_requests <= 100
                or type(retention_seconds) is not int
                or not 3600 <= retention_seconds <= DEFAULT_MAX_AGE_SECONDS):
            raise ValueError('Bounded program review requests and retention required')
        self._actor(conn, actor)
        head = self._head(conn, actor['id'])
        _identifier(platform_id)
        program=conn.execute(select(programs).where(programs.c.owner_id==actor['id'],
            programs.c.platform_id==platform_id)).mappings().first()
        if not head or not program or program['catalog_id'] != head['id']:
            raise AccessDenied('Program review requires the current owned catalog')
        # Validate every receipt and page once for this checkpoint, then use
        # those same rows for freshness and catalogue-entry membership.
        rows = _run_pages(conn, actor['id'], head['run_id'])
        freshness = _freshness(conn, actor['id'], head, _now_ms(conn) // 1000,
                               DEFAULT_MAX_AGE_SECONDS,source_pages=rows)
        if freshness['status'] != 'recently_collected':
            raise AccessDenied('Program review requires recent catalog evidence')
        objects, ordered = _chain(rows, 'programs', None)
        if (len(ordered) != len(rows) or head['payload']['sources'] != [_source(row) for row in ordered]
                or head['payload']['program_count'] != len(objects)
                or program['entry'] not in objects
                or program['handle'] != program['entry']['handle']
                or platform_id != program['entry']['platform_id']
                or not any(row['request_id'] == program['page_id']
                    and program['entry'] in row['payload']['objects'] for row in ordered)):
            raise AccessDenied('Program review catalog traversal binding differs')
        original = conn.execute(select(discovery_approvals).where(
            discovery_approvals.c.id == head['payload']['approval_id'],
            discovery_approvals.c.owner_id == actor['id'])).mappings().first()
        if original is None:
            raise AccessDenied('Catalog account and credential provenance unavailable')
        try:
            _configuration(original['configuration'])
            binding = _binding(original['owner_id'], original['approved_by'],
                original['configuration'], original['expires_at'])
        except (KeyError, TypeError, ValueError):
            raise AccessDenied('Catalog account and credential provenance differs') from None
        if (original['configuration']['profile'] != INVENTORY_PROFILE
                or binding != original['binding_sha256']
                or binding != head['payload']['approval_binding_sha256']):
            raise AccessDenied('Catalog account and credential provenance differs')
        # Historical provenance is evidence, not an active permission check:
        # a disabled catalog grant must stay disabled during proposal review.
        source_configuration = original['configuration']
        handle = program['handle']
        proposal = {
            'version':'hackerone-named-program-review-proposal-v2',
            'owner_id':actor['id'], 'platform':'hackerone',
            'catalog_id':head['id'], 'catalog_payload_sha256':head['payload_sha256'],
            'catalog_approval_id':head['payload']['approval_id'],
            'catalog_approval_binding_sha256':head['payload']['approval_binding_sha256'],
            'platform_id':platform_id, 'program_handle':handle,
            'catalog_entry_sha256':_digest(program['entry']),
            'account_reference':source_configuration['account_reference'],
            'credential_sha256':source_configuration['credential_sha256'],
            'credential_identifier_sha256':source_configuration['credential_identifier_sha256'],
            'initial_requests':[_request(DiscoveryRequest('program', handle)),
                _request(DiscoveryRequest('structured_scopes', handle, size=100)),
                _request(DiscoveryRequest('scope_exclusions', handle))],
            'max_requests':max_requests, 'retention_seconds':retention_seconds,
            'scope_pagination_must_be_exhausted':True,
            'credential_and_account_binding_required':True,
            'separate_approval_required':True, 'collection_authorized':False,
            'testing_authorized':False, 'submission_authorized':False,
            'model_sharing_authorized':False, 'instructions_trusted':False}
        return {'proposal':proposal, 'proposal_sha256':_digest(proposal),
                'catalog_freshness':freshness}

    def validate_program_review_proposal(self, actor, proposal, expected_sha256):
        """Recheck evidence against a separately retained proposal commitment.

        A match is not permission. Collectors must also validate a distinct
        active approval, account/credential commitments and request bounds.
        """
        with self.engine.connect() as conn:
            return self._validate_program_review_proposal(conn, actor, proposal, expected_sha256)

    def _validate_program_review_proposal(self, conn, actor, proposal, expected_sha256):
        from .discovery_access import _sha
        _sha(expected_sha256)
        if not isinstance(proposal, dict) or proposal.get('owner_id') != actor['id']:
            raise AccessDenied('Owned program review proposal required')
        # Reconstruct the exact schema from current receipt-bound evidence,
        # including fixed endpoints and false authority flags.
        try:
            current = self._prepare_program_review(conn, actor, proposal['platform_id'],
                max_requests=proposal['max_requests'], retention_seconds=proposal['retention_seconds'])
            digest = _digest(proposal)
        except (KeyError, TypeError, ValueError, RecursionError):
            raise AccessDenied('Program review proposal schema differs') from None
        if digest != expected_sha256 or current['proposal_sha256'] != expected_sha256:
            raise AccessDenied('Program review proposal or catalog evidence changed')
        return current

    def page(self, actor, platform_id, snapshot_id, request_id):
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            from .inventory_retention import check
            check(conn, actor['id'])
            snapshot = conn.execute(select(snapshots).where(snapshots.c.id == snapshot_id,
                snapshots.c.owner_id == actor['id'], snapshots.c.platform_id == platform_id)).mappings().first()
            if not snapshot:
                raise AccessDenied('Private snapshot unavailable')
            _integrity(dict(snapshot))
            source = next((value for value in snapshot['payload']['sources'] if value['request_id'] == request_id), None)
            row = conn.execute(select(pages).where(pages.c.request_id == request_id,
                pages.c.owner_id == actor['id'])).mappings().first()
            if not source or not row or _source(_integrity(dict(row))) != source:
                raise AccessDenied('Snapshot page unavailable or changed')
            return dict(row)
