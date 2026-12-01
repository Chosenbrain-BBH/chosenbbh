"""Catalogue metadata review order; conveys no research or payout authority."""


def review_band(submission_state, offers_bounties):
    """Open advertised-bounty programmes precede unknown/non-bounty metadata."""
    if submission_state != 'open':
        return 3
    return 0 if offers_bounties is True else 1 if offers_bounties is None else 2
