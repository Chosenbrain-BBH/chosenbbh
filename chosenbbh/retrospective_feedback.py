"""Evidence-bound owner annotations for retrospective review, never training truth."""
from collections import defaultdict
import hashlib
import json
import time
from sqlalchemy import select
from .database import records, finding_reviews, finding_observations, finding_identities
from .persistence import finding_fingerprint, controlled_fingerprint
from .review import DECISIONS


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


def observation_commitments(result):
    """Minimized expected observation identities from the original investigation."""
    if result.get('method') == 'controlled_cross_account_read':
        return {controlled_fingerprint(result): digest(result)}
    if result.get('scan_outcome') in {'scanned', 'unchanged'}:
        if not isinstance(result['findings'], list) or len(result['findings']) > 1000:
            raise ValueError('Bounded finding evidence required')
        return {finding_fingerprint(result, finding): digest(dict(finding,
            tool=result['tool'], tool_version=result['tool_version'],
            policy_reference=result['policy_reference'])) for finding in result['findings']}
    return {}


def feedback(conn, owner_id, program_id, commitments):
    """Only owner-authored annotations; assigned-reviewer opinions stay separate.

    Timestamps have second precision. Conflicting latest opinions in the same
    second are explicitly ambiguous, rather than sorted by random review UUID.
    """
    now = int(time.time())
    rows = []
    identifiers = sorted(commitments)
    for offset in range(0, len(identifiers), 200):
        rows.extend(conn.execute(select(finding_reviews,
            finding_observations.c.investigation_id, finding_observations.c.fingerprint,
            finding_observations.c.evidence).join(finding_observations,
                finding_reviews.c.observation_id == finding_observations.c.id).join(finding_identities,
                finding_identities.c.fingerprint == finding_observations.c.fingerprint).join(records,
                records.c.id == finding_identities.c.record_id).where(
            records.c.owner_id == owner_id, records.c.program_id == program_id,
            records.c.kind == 'finding', finding_reviews.c.author_id == owner_id,
            finding_reviews.c.finding_id == records.c.id,
            finding_observations.c.investigation_id.in_(identifiers[offset:offset + 200]))
            .order_by(finding_reviews.c.created_at.desc(), finding_reviews.c.id).limit(1001)).mappings())
        if len(rows) > 1000:
            break
    result = {'version': 'evidence-bound-owner-feedback-v1', 'sampled_reviews': min(len(rows), 1000),
        'history_truncated': len(rows) > 1000, 'excluded_reviews': 0, 'ambiguous_observations': 0,
        'assessed_observations': 0, 'decision_counts': {decision: 0 for decision in sorted(DECISIONS)},
        'sources': [], 'assessment_source': 'human_owner', 'training_truth': False,
        'verified_false_positive_rate': None, 'verified_duplicate_accuracy': None}
    grouped = defaultdict(list)
    duplicate_ids = {row['payload'].get('duplicate_finding_id') for row in rows[:1000]
        if isinstance(row['payload'], dict) and type(row['payload'].get('duplicate_finding_id')) is str}
    duplicates = set()
    duplicate_ids = sorted(duplicate_ids)
    for offset in range(0, len(duplicate_ids), 200):
        duplicates.update(conn.execute(select(records.c.id).join(finding_identities,
            finding_identities.c.record_id == records.c.id).where(
            records.c.id.in_(duplicate_ids[offset:offset + 200]), records.c.owner_id == owner_id,
            records.c.program_id == program_id, records.c.kind == 'finding')).scalars())
    for row in rows[:1000]:
        payload = row['payload']
        # Report-context approvals have a separate evidence and revision contract.
        if isinstance(payload, dict) and payload.get('decision') == 'report_context_approved':
            continue
        key = (row['investigation_id'], row['observation_id'])
        valid = False
        try:
            duplicate = payload['duplicate_finding_id']
            valid = (type(row['created_at']) is int and 0 <= row['created_at'] <= now
                and set(payload) == {'decision', 'rationale', 'duplicate_finding_id',
                    'assessment_source', 'verification_status', 'automated_validation'}
                and type(payload['decision']) is str and payload['decision'] in DECISIONS
                and type(payload['rationale']) is str and 1 <= len(payload['rationale'].strip()) <= 10000
                and payload['assessment_source'] == 'human'
                and payload['verification_status'] == 'reviewer_assessment'
                and payload['automated_validation'] is False
                and commitments[row['investigation_id']].get(row['fingerprint']) == digest(row['evidence'])
                and ((payload['decision'] == 'known_duplicate' and type(duplicate) is str
                    and duplicate != row['finding_id']) or (payload['decision'] != 'known_duplicate' and duplicate is None)))
            if valid and duplicate is not None:
                valid = duplicate in duplicates
        except (KeyError, TypeError, ValueError):
            pass
        result['excluded_reviews'] += int(not valid)
        grouped[key].append((row, valid))
    for group in grouped.values():
        # Invalid history cannot be silently replaced by an older favorable label.
        if any(not valid for _, valid in group):
            continue
        latest = max(row['created_at'] for row, _ in group)
        current = [row for row, _ in group if row['created_at'] == latest]
        # Duplicate opinions also identify the alleged original finding. Same
        # labels with different originals are conflicting relationship claims.
        if len({(row['payload']['decision'], row['payload']['duplicate_finding_id'])
                for row in current}) != 1:
            result['ambiguous_observations'] += 1
            continue
        row = current[0]
        result['assessed_observations'] += 1
        result['decision_counts'][row['payload']['decision']] += 1
        result['sources'].append({'investigation_id': row['investigation_id'],
            'finding_id': row['finding_id'], 'observation_id': row['observation_id'],
            'decision': row['payload']['decision'], 'created_at': latest,
            'evidence_sha256': digest(row['evidence']),
            'reviews': [{'review_id': item['id'], 'assessment_sha256': digest(item['payload'])}
                for item in current]})
    result['sample_integrity_complete'] = not (result['history_truncated']
        or result['excluded_reviews'] or result['ambiguous_observations'])
    return result
