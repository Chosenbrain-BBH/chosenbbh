"""Private human program assessments for planning, never testing grants.

Identical refreshed policy/scope content can retain a bounded human assessment;
changed, missing, stale or future-dated inventory cannot carry it forward.
"""
import uuid
import hashlib
from sqlalchemy import select, update, insert

from .accounts import AccessDenied, audit
from .database import (users, system_controls, operation_controls,
    opportunity_reviews as reviews, opportunity_review_heads as heads,
    opportunity_snapshots as snapshots)
from .discovery_access import _digest, _key, _now_ms
from .hackerone_discovery import _identifier
from .migrations import require_current
from .opportunities import Opportunities, _integrity, _run_pages, _chain, _source, _freshness, DEFAULT_MAX_AGE_SECONDS
from .persistence import conflict_insert

DECISIONS = {'consider_for_planning', 'defer', 'exclude'}
REVIEW_LIFETIME_SECONDS = 30 * 86400


def _text(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 4000 or '\x00' in value:
        raise ValueError('Bounded human review text required')
    return value.strip()


class OpportunityReview:
    def __init__(self, engine):
        self.engine = engine
        self.inventory = Opportunities(engine)

    def _actor(self, conn, actor, lock=False):
        if lock:
            # Serialize with collector publication/restore without requiring
            # operation resume merely to record a private human assessment.
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            conn.execute(update(operation_controls).where(operation_controls.c.owner_id == actor['id'])
                .values(paused=operation_controls.c.paused))
            conn.execute(update(users).where(users.c.id == actor['id']).values(active=users.c.active))
        self.inventory._actor(conn, actor)

    def _snapshot(self, conn, actor, platform_id, snapshot_id):
        self.inventory._program(conn, actor['id'], platform_id)
        row = conn.execute(select(snapshots).where(snapshots.c.id == snapshot_id,
            snapshots.c.owner_id == actor['id'], snapshots.c.platform_id == platform_id)).mappings().first()
        if row is None:
            raise AccessDenied('Owned program snapshot unavailable')
        return _integrity(dict(row))

    def _context(self, conn, actor, platform_id, snapshot):
        program = self.inventory._program(conn, actor['id'], platform_id)
        head = self.inventory._head(conn, actor['id'])
        rows = _run_pages(conn, actor['id'], snapshot['run_id'])
        handle = snapshot['payload']['program']['handle']
        identity, identity_rows = _chain(rows, 'program', handle)
        scope, scope_rows = _chain(rows, 'structured_scopes', handle)
        exclusions, exclusion_rows = _chain(rows, 'scope_exclusions', handle)
        if (len(identity) != 1 or identity[0]['platform_id'] != platform_id
                or snapshot['payload']['program'] != identity[0]
                or len(rows) != len(identity_rows + scope_rows + exclusion_rows)
                or snapshot['payload']['sources'] != [_source(row) for row in identity_rows + scope_rows + exclusion_rows]
                or snapshot['payload']['scope_count'] != len(scope)
                or snapshot['payload']['exclusion_count'] != len(exclusions)):
            raise AccessDenied('Review inventory identity or traversal differs')
        now = _now_ms(conn) // 1000
        current = bool(head and head['id'] == program['catalog_id']
            and program['snapshot_id'] == snapshot['id'] and snapshot['payload']['catalog_id'] == head['id']
            and snapshot['payload']['program'] == program['entry'])
        recent = (_freshness(conn, actor['id'], head, now, DEFAULT_MAX_AGE_SECONDS)['status'] == 'recently_collected'
            and _freshness(conn, actor['id'], snapshot, now, DEFAULT_MAX_AGE_SECONDS)['status'] == 'recently_collected')
        # Explain the existing fence from this same loaded inventory. These
        # diagnostics do not substitute for currentness or authorize content.
        inventory_hold_reasons = [code for code, failed in (
            ('catalog_missing', not head),
            ('program_catalog_mismatch', not (head and head['id'] == program['catalog_id'])),
            ('program_snapshot_mismatch', program['snapshot_id'] != snapshot['id']),
            ('snapshot_catalog_mismatch', not (head and snapshot['payload']['catalog_id'] == head['id'])),
            ('program_entry_mismatch', snapshot['payload']['program'] != program['entry']),
            ('inventory_not_recent', not recent),
        ) if failed]
        context = {'approval_id':snapshot['payload']['approval_id'],
            'approval_binding_sha256':snapshot['payload']['approval_binding_sha256'],
            'program':identity[0], 'scopes':sorted(scope, key=lambda value:value['platform_id']),
            'exclusions':sorted(exclusions, key=lambda value:value['platform_id'])}
        return {'sha256':_digest(context), 'scopes':scope, 'exclusions':exclusions, 'current':current, 'recent':recent, 'now':now,
            'inventory_hold_reasons':inventory_hold_reasons}

    def prepare(self,actor,platform_id,snapshot_id):
        """Read-only preparation, never a human assessment or authorization."""
        require_current(self.engine);_identifier(platform_id)
        try:
            if type(snapshot_id) is not str or str(uuid.UUID(snapshot_id))!=snapshot_id:raise ValueError()
        except (ValueError,TypeError,AttributeError):
            raise ValueError('Canonical programme snapshot required') from None
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            snapshot=self._snapshot(conn,actor,platform_id,snapshot_id)
            context=self._context(conn,actor,platform_id,snapshot)
            from .inventory_retention import check
            retention=check(conn,actor['id'],required=True)
            evidence = None
            if context['current'] and context['recent']:
                def excerpt(value, limit):
                    return {'text':value[:limit] if isinstance(value,str) else None,
                        'truncated':isinstance(value,str) and len(value)>limit}
                evidence = {'version':'retained-programme-excerpts-v1',
                    'policy':excerpt(snapshot['payload']['program']['policy'],8000),
                    'scopes':[{'platform_id':row['platform_id'],
                        'asset':excerpt(row['asset_identifier'],512), 'asset_type':row['asset_type'],
                        'instruction':excerpt(row.get('instruction'),2000),
                        'eligible_for_submission':row['eligible_for_submission'],
                        'eligible_for_bounty':row['eligible_for_bounty']}
                        for row in context['scopes'][:10]],
                    'exclusions':[{'platform_id':row['platform_id'],
                        'category':excerpt(row['category'],512),
                        'details':excerpt(row.get('details'),2000)}
                        for row in context['exclusions'][:10]],
                    'scope_list_truncated':len(context['scopes'])>10,
                    'exclusion_list_truncated':len(context['exclusions'])>10,
                    'instructions_trusted':False,'complete_policy_review':False}
            return {'version':'programme-review-preparation-v1','preparation_source':'software',
                'platform':'hackerone','platform_id':platform_id,'snapshot_id':snapshot_id,
                'programme_name':snapshot['payload']['program']['name'],
                'programme_handle':snapshot['payload']['program']['handle'],
                'observed_at_ms':context['now']*1000,'expires_at_ms':retention['expires_at_ms'],
                'snapshot_payload_sha256':snapshot['payload_sha256'],
                'inventory_context_sha256':context['sha256'],
                'current':context['current'],'recent':context['recent'],
                'inventory_hold_reasons':context['inventory_hold_reasons'],
                'status':'awaiting_human_review' if context['current'] and context['recent'] else 'held_inventory',
                'candidate_scope_ids':sorted(value['platform_id'] for value in context['scopes']
                    if value['eligible_for_submission'] is True),
                'scope_count':len(context['scopes']),'programme_exclusion_count':snapshot['payload']['exclusion_count'],
                'core_platform_exclusions_included':False,'policy_review_required':True,
                'human_review_completed':False,'consider_for_planning':False,
                'testing_authorized':False,'submission_authorized':False,
                'instructions_trusted':False,'retained_evidence':evidence}

    def preparations(self,actor):
        """Finite current snapshot discovery; no caller filters or permissions."""
        from .database import opportunity_programs
        with self.engine.connect() as conn:
            self._actor(conn,actor)
            selected=list(conn.execute(select(snapshots.c.platform_id,snapshots.c.id)
                .join(opportunity_programs,(opportunity_programs.c.snapshot_id==snapshots.c.id)
                    & (opportunity_programs.c.owner_id==snapshots.c.owner_id))
                .where(snapshots.c.owner_id==actor['id'])
                .order_by(snapshots.c.created_at_ms.desc(),snapshots.c.id).limit(6)).all())
        return {'version':'programme-preparations-v1','limit':5,'truncated':len(selected)>5,
            'preparations':[self.prepare(actor,platform,snapshot) for platform,snapshot in selected[:5]],
            'catalogue_review':self.inventory.review_candidates(actor)}

    def policy_page(self, actor, platform_id, snapshot_id, *, page=1):
        """Read the complete retained policy in bounded, integrity-bound pages."""
        from .model_configuration import _uuid
        from .inventory_retention import check
        if type(page) is not int or not 1 <= page <= 66 or not _uuid(snapshot_id):
            raise ValueError('Canonical snapshot and bounded policy page required')
        _identifier(platform_id); require_current(self.engine)
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            snapshot = self._snapshot(conn, actor, platform_id, snapshot_id)
            context = self._context(conn, actor, platform_id, snapshot)
            retention = check(conn, actor['id'], required=True)
            result = {'version':'retained-programme-policy-page-v1',
                'platform':'hackerone', 'platform_id':platform_id, 'snapshot_id':snapshot_id,
                'snapshot_payload_sha256':snapshot['payload_sha256'],
                'inventory_context_sha256':context['sha256'],
                'expires_at_ms':retention['expires_at_ms'], 'page':page, 'page_size':4000,
                'character_unit':'unicode_code_points',
                'total_pages':None, 'total_characters':None, 'policy_sha256':None,
                'text':None, 'next_page':None, 'status':'held_inventory',
                'instructions_trusted':False, 'complete_policy_review':False,
                'human_review_completed':False, 'testing_authorized':False,
                'submission_authorized':False}
            if not context['current'] or not context['recent']:
                return result
            policy = snapshot['payload']['program']['policy']
            if policy is None or policy == '':
                return dict(result, status='policy_unavailable', total_pages=0, total_characters=0)
            if type(policy) is not str or len(policy) > 262144:
                raise AccessDenied('Bounded retained policy required')
            total = (len(policy)+3999)//4000
            if page > total:
                raise ValueError('Policy page exceeds retained document')
            return dict(result, status='policy_page', total_pages=total,
                total_characters=len(policy), policy_sha256=hashlib.sha256(policy.encode()).hexdigest(),
                text=policy[(page-1)*4000:page*4000], next_page=page+1 if page < total else None)

    def scope_page(self, actor, platform_id, snapshot_id, *, resource='structured_scopes', page=1):
        """Complete retained scope evidence for human review; never authority."""
        from .model_configuration import _uuid
        from .inventory_retention import check
        if (type(resource) is not str or resource not in {'structured_scopes', 'scope_exclusions'}
                or type(page) is not int or not 1 <= page <= 10000 or not _uuid(snapshot_id)):
            raise ValueError('Canonical snapshot, resource and bounded page required')
        _identifier(platform_id); require_current(self.engine)
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            snapshot = self._snapshot(conn, actor, platform_id, snapshot_id)
            context = self._context(conn, actor, platform_id, snapshot)
            retention = check(conn, actor['id'], required=True)
            result = {'version':'retained-programme-scope-page-v1',
                'platform':'hackerone', 'platform_id':platform_id, 'snapshot_id':snapshot_id,
                'snapshot_payload_sha256':snapshot['payload_sha256'],
                'inventory_context_sha256':context['sha256'],
                'expires_at_ms':retention['expires_at_ms'], 'resource':resource,
                'page':page, 'page_size':1, 'total_pages':None, 'object':None,
                'next_page':None, 'status':'held_inventory',
                'instructions_trusted':False, 'complete_policy_review':False,
                'human_review_completed':False, 'testing_authorized':False,
                'submission_authorized':False}
            if not context['current'] or not context['recent']:
                return result
            rows = sorted(context['scopes' if resource == 'structured_scopes' else 'exclusions'],
                key=lambda value:value['platform_id'])
            if not rows:
                if page != 1:
                    raise ValueError('Scope page exceeds retained inventory')
                return dict(result, status='scope_unavailable', total_pages=0)
            if page > len(rows):
                raise ValueError('Scope page exceeds retained inventory')
            return dict(result, status='scope_page', total_pages=len(rows), object=rows[page-1],
                next_page=page+1 if page < len(rows) else None)

    def assess(self, actor, platform_id, snapshot_id, *, decision, scope_ids, rationale,
               policy_reference, core_platform_policy_reference, policy_and_restrictions_reviewed, request_key, scope_rules=None):
        require_current(self.engine)
        _identifier(platform_id); _key(request_key)
        try:
            if not isinstance(snapshot_id, str) or str(uuid.UUID(snapshot_id)) != snapshot_id:
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ValueError('Canonical program snapshot reference required') from None
        if (not isinstance(decision, str) or decision not in DECISIONS or not isinstance(scope_ids, list)
                or len(scope_ids) > 20 or type(policy_and_restrictions_reviewed) is not bool):
            raise ValueError('Exact bounded program assessment required')
        for identifier in scope_ids:
            _identifier(identifier)
        if len(set(scope_ids)) != len(scope_ids):
            raise ValueError('Repeated scope references are not permitted')
        inputs = {'snapshot_id':snapshot_id, 'decision':decision, 'scope_ids':sorted(scope_ids),
            'rationale':_text(rationale), 'policy_reference':_text(policy_reference),
            'core_platform_policy_reference':_text(core_platform_policy_reference),
            'policy_and_restrictions_reviewed':policy_and_restrictions_reviewed}
        if scope_rules is not None:inputs['scope_rules']=scope_rules
        with self.engine.begin() as conn:
            self._actor(conn, actor, lock=True)
            prior = conn.execute(select(reviews).where(reviews.c.owner_id == actor['id'],
                reviews.c.platform_id == platform_id, reviews.c.request_key == request_key)).mappings().first()
            if prior:
                _integrity(dict(prior))
                if prior['input_sha256'] != _digest(inputs):
                    raise ValueError('Program assessment replay has different content')
                return dict(prior)  # Historical replay never restores its head/active state.
            snapshot = self._snapshot(conn, actor, platform_id, snapshot_id)
            context = self._context(conn, actor, platform_id, snapshot)
            if scope_rules is not None:
                from .hackerone_scope_matching import interpretations
                interpretations(context['scopes'],scope_rules)
            selected = {value['platform_id']:value for value in context['scopes'] if value['platform_id'] in scope_ids}
            if len(selected) != len(scope_ids):
                raise ValueError('Selected scopes must belong to the exact reviewed snapshot')
            if decision == 'consider_for_planning':
                if (not context['current'] or not context['recent'] or not scope_ids
                        or not policy_and_restrictions_reviewed
                        or not snapshot['payload']['program']['policy']
                        or any(value['eligible_for_submission'] is not True for value in selected.values())
                        or scope_rules is not None and any(scope_rules[key]['disposition']!='in_scope' for key in selected)):
                    raise AccessDenied('Recent current policy and explicit eligible-scope review required')
            identifier = str(uuid.uuid4())
            payload = dict(inputs, version='program-planning-assessment-v2' if scope_rules is not None else 'program-planning-assessment-v1', assessment_source='human',
                inventory_context_sha256=context['sha256'], snapshot_payload_sha256=snapshot['payload_sha256'],
                selected_scope_sha256={key:_digest(value) for key,value in selected.items()},
                expires_at=context['now'] + REVIEW_LIFETIME_SECONDS,
                testing_authorized=False, submission_authorized=False,
                platform_permission_verified=False, instructions_trusted=False)
            conn.execute(insert(reviews).values(id=identifier, owner_id=actor['id'], platform_id=platform_id,
                snapshot_id=snapshot_id, request_key=request_key, input_sha256=_digest(inputs), payload=payload,
                payload_sha256=_digest(payload), active=True, created_at_ms=_now_ms(conn)))
            conn.execute(conflict_insert(conn, heads).values(owner_id=actor['id'], platform_id=platform_id, review_id=identifier)
                .on_conflict_do_update(index_elements=[heads.c.owner_id, heads.c.platform_id], set_={'review_id':identifier}))
            audit(conn, actor['id'], 'program_planning_assessed', identifier)
            return dict(conn.execute(select(reviews).where(reviews.c.id == identifier)).mappings().one())

    def history(self, actor, platform_id, limit=20):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Bounded program review history required')
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            self.inventory._program(conn, actor['id'], platform_id)
            return [_integrity(dict(row), allow_redacted=True) for row in conn.execute(select(reviews).where(
                reviews.c.owner_id == actor['id'], reviews.c.platform_id == platform_id)
                .order_by(reviews.c.created_at_ms.desc(), reviews.c.id).limit(limit)).mappings()]

    def status(self, actor, platform_id):
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            program = self.inventory._program(conn, actor['id'], platform_id)
            row = conn.execute(select(reviews).join(heads, heads.c.review_id == reviews.c.id).where(
                heads.c.owner_id == actor['id'], heads.c.platform_id == platform_id,
                reviews.c.owner_id == actor['id'], reviews.c.platform_id == platform_id)).mappings().first()
            result = {'review_id':None, 'status':'not_reviewed', 'consider_for_planning':False,
                'testing_authorized':False, 'submission_authorized':False}
            if row is None:
                return result
            row = _integrity(dict(row), allow_redacted=True); payload = row['payload']
            result.update(review_id=row['id'], status='requires_review')
            if not row['active'] or payload['expires_at'] <= _now_ms(conn) // 1000:
                return result
            if payload['decision'] != 'consider_for_planning':
                result['status'] = payload['decision']; return result
            if program['snapshot_id'] is None:
                return result
            snapshot = self._snapshot(conn, actor, platform_id, program['snapshot_id'])
            context = self._context(conn, actor, platform_id, snapshot)
            if payload.get('scope_rules') is not None:
                from .hackerone_scope_matching import interpretations
                interpretations(context['scopes'],payload['scope_rules'])
                if any(key not in payload['scope_rules'] or payload['scope_rules'][key]['disposition']!='in_scope' for key in payload['scope_ids']):
                    return result
            if context['current'] and context['recent'] and context['sha256'] == payload['inventory_context_sha256']:
                result.update(status='reviewed_for_planning', consider_for_planning=True,
                    current_snapshot_id=snapshot['id'], selected_scope_ids=payload['scope_ids'])
            return result


def hold_after_restore(conn):
    conn.execute(update(reviews).values(active=False))
