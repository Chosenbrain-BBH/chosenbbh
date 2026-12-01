"""Published program observations from current reviewed retained policy data."""
from decimal import Decimal, InvalidOperation
from copy import deepcopy
import time

from .accounts import AccessDenied
from .yeswehack_policy_review import YesWeHackPolicyReview


def advertised_yeswehack_rewards(context):
    """Caller verifies receipt/access/current review; no asset payout inference."""
    program = context['program']
    currency = (program.get('business_unit') or {}).get('currency')
    if currency not in {'EUR', 'USD'}:
        currency = None

    def amount(value):
        if type(value) not in (int, float):
            return None
        try:
            number = Decimal(str(value))
            if not number.is_finite() or not 0 <= number <= 1000000000:
                return None
            return format(number, 'f')
        except InvalidOperation:
            return None

    low = amount(program.get('bounty_reward_min'))
    high = amount(program.get('bounty_reward_max'))
    if low is not None and high is not None and Decimal(low) > Decimal(high):
        low = high = None
    return {
        'version': 'published-program-reward-observations-v1',
        'platform': 'yeswehack', 'program_id': context['program_id'],
        'policy_run_id': context['run_id'],
        'policy_context_sha256': context['context_sha256'],
        'source_payload_sha256': context['source_payload_sha256'],
        'expires_at': context['expires_at'],
        'advertised_program_minimum': low,
        'advertised_program_maximum': high,
        'advertised_currency': currency,
        'advertised_bounty_flag': program.get('bounty'),
        'amount_status': 'observed' if low is not None or high is not None else 'unavailable',
        'asset_reward_applicability': 'unverified',
        'ranking_effect': 'none_without_verified_asset_reward_applicability',
        'expected_income': None, 'confirmed_award': False,
        'payment_received': False, 'permission_granted': False,
    }


def current_yeswehack_rewards(engine, actor, program_id, binding):
    """Use only the exact current human-reviewed policy bound to this grant."""
    service = YesWeHackPolicyReview(engine)
    status = service.status(actor, program_id)
    if (status.get('review_id') != binding['review_id']
            or status.get('consider_for_planning') is not True):
        raise AccessDenied('Current reward policy review required')
    context = service.policies.review_context(actor, status['current_policy_run_id'])
    if context['context_sha256'] != binding['policy_context_sha256']:
        raise AccessDenied('Reward observations differ from the bound policy')
    return advertised_yeswehack_rewards(context)



def advertised_bugcrowd_rewards(row, selected_targets, context_sha256):
    """Selected observed group amounts in source cents, without currency inference."""
    from .bugcrowd_policy_review import _inventory, _targets, TARGET_FIELDS
    from .bugcrowd_policy import _attributes
    indexed, _ = _inventory(row['payload'])
    selected = _targets(selected_targets)
    groups = {}
    for target in selected:
        key = tuple(target[field] for field in TARGET_FIELDS)
        if key not in indexed:
            raise AccessDenied('Reward target differs from reviewed policy')
        engagement, group, _ = indexed[key]
        reward = group['reward_range']
        values = {} if reward is None else _attributes('reward_range', reward['attributes'])
        group_key = (engagement['id'], group['id'])
        observation = {'engagement_id': engagement['id'], 'group_id': group['id'],
            'reward_range_id': None if reward is None else reward['id'],
            'advertised_source_cents': values}
        if group_key in groups and groups[group_key] != observation:
            raise AccessDenied('Conflicting selected reward group')
        groups[group_key] = observation
    observed = list(groups.values())
    return {'version': 'published-bugcrowd-reward-observations-v1',
        'platform': 'bugcrowd', 'program_id': row['payload']['program']['id'],
        'policy_run_id': row['run_id'], 'policy_context_sha256': context_sha256,
        'source_payload_sha256': row['payload_sha256'], 'expires_at': row['expires_at'],
        'selected_group_rewards': observed,
        'amount_status': 'observed' if any(any(v is not None for v in item['advertised_source_cents'].values()) for item in observed) else 'unavailable',
        'advertised_currency': None, 'currency_verified': False,
        'asset_reward_applicability': 'unverified',
        'ranking_effect': 'none_without_verified_currency_and_asset_reward_applicability',
        'expected_income': None, 'confirmed_award': False,
        'payment_received': False, 'permission_granted': False}


def current_bugcrowd_rewards(engine, actor, program_id, binding):
    from .bugcrowd_policy_review import BugcrowdPolicyReview
    service = BugcrowdPolicyReview(engine)
    status = service.status(actor, program_id)
    if status.get('review_id') != binding['review_id'] or status.get('consider_for_planning') is not True:
        raise AccessDenied('Current reward policy review required')
    row, freshness = service.policies._observation(actor, status['current_policy_run_id'])
    context = service._context(row)
    if context != binding['policy_context_sha256'] or freshness['status'] != 'recently_collected':
        raise AccessDenied('Reward observations differ from the bound policy')
    return advertised_bugcrowd_rewards(row, status['selected_targets'], context)


def reward_reference(observations, binding):
    """Persist only minimal provenance, never a second copy of retained prices."""
    return {key: observations[key] for key in ('platform', 'program_id',
        'policy_run_id', 'policy_context_sha256', 'source_payload_sha256')} | {
        'version': 'published-program-reward-reference-v1',
        'review_id': binding['review_id'],
        'expires_at': min(observations['expires_at'], binding['expires_at'])}


def project_reward_observations(engine, actor, row):
    """Current access-controlled projection; copied price data never persists."""
    payload = row.get('payload')
    if not isinstance(payload, dict) or not isinstance(payload.get('candidates'), list):
        return row
    result = dict(row, payload=deepcopy(payload))
    for candidate in result['payload']['candidates'][:100]:
        if not isinstance(candidate, dict):
            continue
        reference = candidate.get('published_reward_observations')
        if not isinstance(reference, dict) or reference.get('version') != 'published-program-reward-reference-v1':
            continue
        unavailable = {'version': 'published-program-reward-observations-v1',
            'platform': reference.get('platform'), 'amount_status': 'unavailable',
            'retention_status': 'source_access_unavailable'}
        candidate['published_reward_observations'] = unavailable
        try:
            if (actor['id'] != row['owner_id'] or type(reference['expires_at']) is not int
                    or reference['expires_at'] <= int(time.time())):
                continue
            platform = reference.get('platform')
            if platform not in {'yeswehack', 'bugcrowd'}:
                continue
            reader = current_yeswehack_rewards if platform == 'yeswehack' else current_bugcrowd_rewards
            observed = reader(engine, actor, reference['program_id'], reference)
            if any(observed[key] != reference[key] for key in ('platform', 'program_id',
                    'policy_run_id', 'policy_context_sha256', 'source_payload_sha256')):
                continue
            candidate['published_reward_observations'] = dict(observed,
                expires_at=reference['expires_at'], retention_status='current_source_projection')
        except (AccessDenied, KeyError, TypeError, ValueError):
            continue
    return result
