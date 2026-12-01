"""One explicit owner review creates a context draft and a scoped delivery grant.

Preview/status are local reads, not human attestations or platform requests.
The existing configured worker alone dispatches the durable grant. Uncertain
attempts remain review items and are never requeued by this interface.
"""
import copy
from datetime import datetime, timezone
import hashlib
import json
import re
from pathlib import Path
import uuid
import unicodedata

from sqlalchemy import select
from .accounts import AccessDenied
from .controlled_reporting import ControlledReporting
from .database import (records, finding_identities, finding_observations,
    finding_reviews, report_revisions, report_delivery_approvals as approvals,
    report_delivery_attempts as attempts, system_controls, operation_controls,
    opportunity_reviews)
from .discovery_access import _digest, _key, _now_ms, _sha
from .hackerone_transport import credential_metadata
from .hackerone_discovery import _handle
from .migrations import require_current
from .report_delivery import ReportDelivery, build_request
from .report_delivery_scope import require_inventory
from .validation import validate_evidence

PREVIEW = 'phone-report-delivery-preview-v1'
STATUS = 'phone-report-delivery-status-v1'
LIFETIME = 600
CONTEXT = {
    'severity': 'low',
    'severity_rationale': 'The controlled reproduction demonstrates cross-account confidentiality loss for a synthetic private record. Broader impact and server implementation have not been tested.',
    'impact_assessment': 'One separately controlled account retrieved another controlled account\u2019s synthetic private record marker. This does not establish exposure of non-test records or broader access.',
}


def _literal(value):
    return ''.join(c if c in '\n\t' or not unicodedata.category(c).startswith('C') else ' ' for c in value)


def _request_key(value):
    _key(value)
    if re.fullmatch('[A-Za-z0-9_-]{1,180}', value) is None:
        raise ValueError('Canonical bounded phone review key required')


class DeliveryConfiguration:
    """Trusted server-only configuration; no endpoint can create or amend it.

bindings maps owner UUIDs to {credential_path, credential_sha256,
credential_identifier_sha256, expected_reporter, programs}. programs maps the
finding's program ID to explicit ReportDelivery metadata plus fixed expires_at
and program_api_submission_permitted=True. weakness_id may be None. A running
ConfiguredDelivery must separately have the same owner/credential binding.
"""
    def __init__(self, bindings):
        if type(bindings) is not dict or not 1 <= len(bindings) <= 16:
            raise ValueError('Bounded trusted delivery configuration required')
        self._bindings = copy.deepcopy(bindings)

    def current(self, owner, program):
        try:
            row = copy.deepcopy(self._bindings[owner])
            if set(row) != {'credential_path', 'credential_sha256', 'credential_identifier_sha256', 'expected_reporter', 'programs'}:
                raise ValueError()
            programs = row.pop('programs')
            if type(programs) is not dict or not 1 <= len(programs) <= 20:
                raise ValueError()
            selected = programs[program]
            if type(selected) is not dict or set(selected) != {'team_handle', 'platform_program_id', 'structured_scope_id', 'weakness_id', 'scope_asset', 'policy_reference', 'program_api_submission_permitted', 'expires_at', 'daily_submission_limit', 'controlled_fixture_rules'}:
                raise ValueError()
            row.update(selected)
            if (row['program_api_submission_permitted'] is not True
                    or type(row['expires_at']) is not int or type(row['daily_submission_limit']) is not int
                    or not 1 <= row['daily_submission_limit'] <= 10):
                raise ValueError()
            _sha(row['credential_sha256']); _sha(row['credential_identifier_sha256'])
            _handle(row['expected_reporter'])
            actual = credential_metadata(Path(row.pop('credential_path')))
            if any(actual[k] != row[k] for k in actual):
                raise ValueError()
            if hashlib.sha256(row['expected_reporter'].encode('ascii')).hexdigest() != row['credential_identifier_sha256']:
                raise ValueError()
            return row
        except (KeyError, TypeError, ValueError, AttributeError, OSError, RuntimeError):
            raise AccessDenied('Current configured delivery permission unavailable') from None


class ReportCheckpoint:
    def __init__(self, engine, configuration=None):
        if configuration is not None and type(configuration) is not DeliveryConfiguration:
            raise ValueError('Trusted delivery configuration required')
        self.engine, self.configuration = engine, configuration
        self.delivery, self.reporting = ReportDelivery(engine), ControlledReporting(engine)

    def _owner(self, conn, actor, *, lock=False):
        self.delivery._owner(conn, actor, lock=lock)
        if not lock:
            if (conn.execute(select(system_controls.c.emergency_stopped).where(system_controls.c.id == 'global')).scalar_one_or_none() is not False
                    or conn.execute(select(operation_controls.c.paused).where(operation_controls.c.owner_id == actor['id'])).scalar_one_or_none() is not False):
                raise AccessDenied('Report delivery is held')

    def _material(self, conn, actor, finding_id):
        finding = conn.execute(select(records).where(records.c.id == finding_id,
            records.c.owner_id == actor['id'], records.c.kind == 'finding')).mappings().first()
        identity = conn.execute(select(finding_identities).where(finding_identities.c.record_id == finding_id)).mappings().first()
        if not finding or not identity or finding['payload'].get('method') != 'controlled_cross_account_read':
            raise AccessDenied('Owned reproduced finding required')
        rows = conn.execute(select(finding_observations).where(
            finding_observations.c.fingerprint == identity['fingerprint'],
            finding_observations.c.investigation_id == finding['payload'].get('latest_investigation_id')).limit(2)).mappings().all()
        if len(rows) != 1:
            raise AccessDenied('Exact latest reproduced observation required')
        observation = rows[0]; evidence = observation['evidence']
        investigation = conn.execute(select(records).where(records.c.id == observation['investigation_id'],
            records.c.owner_id == actor['id'], records.c.program_id == finding['program_id'],
            records.c.kind == 'investigation')).mappings().first()
        if (not investigation or investigation['payload'] != evidence or evidence['outcome'] != 'reproduced_cross_account_read'
                or finding['payload']['fingerprint'] != identity['fingerprint']):
            raise AccessDenied('Persisted reproduced evidence required')
        plan = dict(owner_url=evidence['exact_urls'][0], peer_url=evidence['exact_urls'][1],
            owner_account_reference=evidence['controlled_accounts'][0], peer_account_reference=evidence['controlled_accounts'][1],
            expected_isolation_reference=evidence['expected_isolation_reference'])
        validate_evidence(evidence, dict(owner_id=actor['id'], program_id=finding['program_id'],
            policy_reference=evidence['policy_reference'], plan=plan), evidence['requests_used'])
        report_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'chosenbbh-controlled-report:' + identity['fingerprint']))
        latest = conn.execute(select(report_revisions).where(report_revisions.c.report_id == report_id)
            .order_by(report_revisions.c.revision.desc()).limit(1)).mappings().first()
        revision = latest['revision'] if latest else 0
        if type(revision) is not int or revision < 0:
            raise AccessDenied('Current report revision unavailable')
        return finding, observation, report_id, revision

    def _rules(self, conn, actor, payload, cfg):
        if getattr(self.engine, '_chosenbbh_isolated_fixture', False):
            text = cfg['controlled_fixture_rules']
            if type(text) is not str or not 1 <= len(text) <= 262144:
                raise AccessDenied('Owned fixture rules unavailable')
            return {'source': 'owned_controlled_fixture', 'policy': _literal(text),
                    'scope': {'asset_identifier': payload['asset'], 'instruction': None},
                    'exclusions': [], 'inventory_binding': None}, cfg['expires_at']
        if cfg['controlled_fixture_rules'] is not None:
            raise AccessDenied('Fixture rules cannot replace retained live policy')
        binding = require_inventory(conn, self.engine, actor, payload, cfg)
        from .opportunity_review import OpportunityReview
        from .inventory_retention import check
        row = conn.execute(select(opportunity_reviews).where(opportunity_reviews.c.id == binding['review_id'])).mappings().one()
        service = OpportunityReview(self.engine)
        snapshot = service._snapshot(conn, actor, payload['program_id'], row['payload']['snapshot_id'])
        context = service._context(conn, actor, payload['program_id'], snapshot)
        policy = snapshot['payload']['program']['policy']
        if type(policy) is not str or not 1 <= len(policy) <= 262144:
            raise AccessDenied('Complete bounded retained policy required')
        selected = [s for s in context['scopes'] if s['platform_id'] == str(cfg['structured_scope_id'])]
        if len(selected) != 1 or len(context['exclusions']) > 100:
            raise AccessDenied('Bounded complete scope context required')
        retention = check(conn, actor['id'], required=True)
        return {'source': 'current_retained_hackerone_inventory', 'policy': _literal(policy),
                'policy_sha256': hashlib.sha256(policy.encode()).hexdigest(),
                'scope': selected[0], 'exclusions': context['exclusions'], 'inventory_binding': binding}, min(
                    row['payload']['expires_at'], retention['expires_at_ms'] // 1000)

    def _preview(self, conn, actor, finding_id, *, previewed_at=None, expires_at=None):
        if self.configuration is None:
            raise AccessDenied('Report delivery is not configured on this server')
        finding, observation, report_id, revision = self._material(conn, actor, finding_id)
        cfg = self.configuration.current(actor['id'], finding['program_id'])
        now = _now_ms(conn) // 1000
        previewed_at = now if previewed_at is None else previewed_at
        if (type(previewed_at) is not int or not 0 <= now - previewed_at < LIFETIME
                or not now < cfg['expires_at'] <= now + 86400):
            raise AccessDenied('Original finite review window unavailable')
        # This is only an in-memory factual renderer input, never a saved human
        # assessment. The returned envelope explicitly marks it as a proposal.
        proposal = self.reporting._draft(finding, observation,
            {'id': 'pending_human_review', 'payload': CONTEXT})
        if cfg['scope_asset'] != proposal['asset'] or cfg['policy_reference'] != proposal['program_details']['policy_reference']:
            raise AccessDenied('Exact configured asset and policy required')
        request = build_request(proposal, cfg)
        rules, rules_expiry = self._rules(conn, actor, proposal, cfg)
        maximum = min(previewed_at + LIFETIME, cfg['expires_at'], rules_expiry)
        expires_at = maximum if expires_at is None else expires_at
        if type(expires_at) is not int or not now < expires_at <= maximum:
            raise AccessDenied('Original review expiry unavailable')
        public_cfg = {k: v for k, v in cfg.items() if k != 'controlled_fixture_rules'}
        result = dict(profile=PREVIEW, status='pending_human_review', owner_id=actor['id'],
            finding_id=finding_id, observation_id=observation['id'], report_id=report_id,
            base_revision=revision, proposed_revision=revision + 1,
            evidence_sha256=observation['evidence']['evidence_sha256'],
            finding_payload_sha256=_digest(finding['payload']), proposed_context=dict(CONTEXT),
            configuration_sha256=_digest(public_cfg), rules=rules,
            platform='hackerone', program_id=finding['program_id'], asset=proposal['asset'],
            policy_reference=cfg['policy_reference'],
            request={'method': request.method, 'url': request.url, 'body': json.loads(request.body)},
            request_sha256=request.sha256, previewed_at=previewed_at, expires_at=expires_at,
            delivery_permission={'program_api_submission_permitted': True,
                'daily_submission_limit': cfg['daily_submission_limit'], 'expires_at': expires_at},
            human_context_recorded=False, delivery_grant_created=False, network_requests=0,
            worker_availability='not_observed',
            controlled_fixture=bool(getattr(self.engine, '_chosenbbh_isolated_fixture', False)))
        if len(json.dumps(result).encode()) > 1024 * 1024:
            raise AccessDenied('Review exceeds bounded display size')
        return dict(result, preview_sha256=_digest(result))

    def _prior(self, conn, actor, finding_id, request_key):
        grant = conn.execute(select(approvals).where(approvals.c.owner_id == actor['id'],
            approvals.c.request_key == request_key)).mappings().first()
        if not grant:
            return None
        self.delivery._integrity(grant)
        saved = conn.execute(select(report_revisions).where(report_revisions.c.report_id == grant['report_id'],
            report_revisions.c.revision == grant['revision'], report_revisions.c.author_id == actor['id'])).mappings().first()
        if not saved or hashlib.sha256(json.dumps(saved['payload'], sort_keys=True).encode()).hexdigest() != saved['payload_sha256']:
            raise AccessDenied('Saved review content differs')
        review = conn.execute(select(finding_reviews).where(finding_reviews.c.id == saved['review_id'],
            finding_reviews.c.author_id == actor['id'])).mappings().first()
        if not review or review['finding_id'] != finding_id or review['request_key'] != 'phone-delivery:' + request_key:
            raise AccessDenied('Request key belongs to another review')
        return grant, review

    def _status(self, conn, actor, finding_id, request_key):
        if conn.execute(select(records.c.id).where(records.c.id == finding_id,
                records.c.owner_id == actor['id'], records.c.kind == 'finding')).first() is None:
            raise AccessDenied('Owned delivery finding unavailable')
        prior = self._prior(conn, actor, finding_id, request_key)
        base = dict(profile=STATUS, finding_id=finding_id, request_key=request_key,
            financial_data=None, automatic_retry=False, network_requests=0, worker_availability='not_observed')
        if prior is None:
            return dict(base, state='not_recorded', approval_id=None, attempt_id=None,
                platform_acknowledgement_verified=False, controlled_acknowledgement=False,
                platform_report_id=None)
        grant, _ = prior
        task = conn.execute(select(attempts).where(attempts.c.approval_id == grant['id'],
            attempts.c.owner_id == actor['id'])).mappings().first()
        state = task['state'] if task else ('queued' if grant['active'] and grant['expires_at'] > _now_ms(conn)//1000 else 'held')
        if state not in {'queued', 'held', 'reserved', 'acknowledged', 'uncertain', 'blocked_before_network'}:
            raise AccessDenied('Delivery state unavailable')
        ack = None
        if task:
            ack = self.delivery.history(actor, approval_id=grant['id'], _connection=conn)[0]
        return dict(base, state=state, approval_id=grant['id'], attempt_id=task['id'] if task else None,
            platform_report_id=ack['platform_report_id'] if ack else None,
            platform_acknowledgement_verified=bool(ack and ack['platform_acknowledgement_verified']),
            controlled_acknowledgement=bool(ack and ack['controlled_acknowledgement']))

    def preview(self, actor, finding_id):
        require_current(self.engine)
        with self.engine.connect() as conn:
            if conn.dialect.name == 'postgresql':
                from sqlalchemy import text
                conn.execute(text('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY'))
            self.delivery._owner(conn, actor)
            owned = conn.execute(select(finding_identities.c.fingerprint).join(records,
                records.c.id == finding_identities.c.record_id).where(records.c.id == finding_id,
                records.c.owner_id == actor['id'], records.c.kind == 'finding')).scalar_one_or_none()
            if owned is None:
                raise AccessDenied('Owned reproduced finding required')
            prior = conn.execute(select(approvals.c.request_key).where(approvals.c.owner_id == actor['id'],
                approvals.c.fingerprint == owned).order_by(approvals.c.created_at).limit(1)).scalar_one_or_none()
            if prior is not None:
                return self._status(conn, actor, finding_id, prior)
            self._owner(conn, actor)
            return self._preview(conn, actor, finding_id)

    def status(self, actor, finding_id, request_key):
        _request_key(request_key); require_current(self.engine)
        with self.engine.connect() as conn:
            self.delivery._owner(conn, actor)
            # Status survives expiry, pause and configuration removal; it does
            # not read retained source content or create a new permission.
            return self._status(conn, actor, finding_id, request_key)

    def approve(self, actor, finding_id, *, preview_sha256, previewed_at, expires_at,
                request_key, human_review_confirmed):
        if human_review_confirmed is not True:
            raise ValueError('Explicit human review of this report is required')
        _sha(preview_sha256); _request_key(request_key)
        require_current(self.engine)
        with self.engine.begin() as conn:
            self._owner(conn, actor, lock=True)
            commitment = dict(preview_sha256=preview_sha256, previewed_at=previewed_at, expires_at=expires_at)
            prior = self._prior(conn, actor, finding_id, request_key)
            if prior:
                if prior[1]['payload'].get('phone_delivery_checkpoint') != commitment:
                    raise AccessDenied('Request key cannot approve changed content')
                return self._status(conn, actor, finding_id, request_key)
            preview = self._preview(conn, actor, finding_id, previewed_at=previewed_at, expires_at=expires_at)
            if preview['preview_sha256'] != preview_sha256:
                raise AccessDenied('Evidence, revision, policy or delivery configuration changed; review again')
            result = self.reporting.approve(actor, finding_id, preview['observation_id'],
                request_key='phone-delivery:' + request_key, **CONTEXT,
                privacy_expectation_confirmed=True, program_reporting_permitted=True, duplicate_review_completed=True,
                expected_revision=preview['base_revision'] or None,
                revision_reason='Owner approved exact report and contextual assessment for delivery' if preview['base_revision'] else None,
                _connection=conn, _checkpoint=commitment)
            cfg = self.configuration.current(actor['id'], preview['program_id'])
            options = {k: cfg[k] for k in ('team_handle', 'platform_program_id', 'structured_scope_id', 'weakness_id',
                'scope_asset', 'expected_reporter', 'credential_sha256', 'credential_identifier_sha256',
                'policy_reference', 'program_api_submission_permitted', 'daily_submission_limit')}
            self.delivery.approve(actor, result['report_id'], **options,
                expires_at=datetime.fromtimestamp(expires_at, timezone.utc), request_key=request_key, _connection=conn)
            grant, _ = self._prior(conn, actor, finding_id, request_key)
            if (grant['configuration']['request_sha256'] != preview['request_sha256']
                    or grant['revision'] != preview['proposed_revision']):
                raise AccessDenied('Approved report differs from the reviewed request')
            # No inline dispatch. Commit the real human context and grant as one
            # unit; a worker can claim only after this transaction commits.
            return self._status(conn, actor, finding_id, request_key)
