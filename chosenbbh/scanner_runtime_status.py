"""Read-only, exact-owner scanner progress. Counts never imply bounty success."""
from __future__ import annotations
import time
from fastapi import Depends, HTTPException, Request, Response


_STATES = frozenset({'held', 'queued', 'collection_only', 'collected_no_verified', 'completed',
                     'error', 'unavailable'})
_COVERAGE = frozenset({'complete', 'partial', 'unavailable'})
_COUNTS = ('observed_at', 'verified_count', 'unresolved_count', 'rejected_count',
           'planned_tool_count', 'completed_tool_count')


def _label(value, allowed):
    return value if type(value) is str and value in allowed else 'unavailable'


def _public_result(value):
    if type(value) is not dict:
        return None
    if any(type(value.get(key)) is not int or value[key] < 0 for key in _COUNTS):
        return None
    # Keep epoch seconds within the iPhone client's DateTime range.
    # Invalid historical observations must not crash monitoring clients.
    if value['observed_at'] > 8640000000000:
        return None
    if value['completed_tool_count'] > value['planned_tool_count']:
        return None
    return {**{key: value[key] for key in _COUNTS},
            'state': _label(value.get('state'), _STATES),
            'coverage_status': _label(value.get('coverage_status'), _COVERAGE)}


def record_scanner_tick(state, tick, result):
    state.scanner_job_worker_last_tick = dict(tick)
    state.scanner_job_worker_last_tick_observed_at = int(time.time())
    collectors = []
    outcome = getattr(result, 'outcome', None)
    source = getattr(result, 'source_campaign_result', None)
    for item in (outcome, getattr(source, 'outcome', None)):
        if item is None:
            continue
        collector = getattr(item, 'collector_result', None)
        if type(collector) is not dict:
            return
        collectors.append(collector)
    if not collectors:
        return
    counts = {}
    for key, field in (('verified_count', 'verified_handoffs'),
                       ('unresolved_count', 'unresolved'),
                       ('rejected_count', 'rejected_audit')):
        if any(type(row.get(field)) not in (list, tuple) for row in collectors):
            return
        counts[key] = sum(len(row[field]) for row in collectors)
    state.scanner_job_worker_last_result = {
        'observed_at': int(time.time()),
        'state': tick.get('state', 'unavailable'),
        'coverage_status': tick.get('coverage_status', 'unavailable'),
        'planned_tool_count': tick.get('planned_tool_count', 0),
        'completed_tool_count': tick.get('completed_tool_count', 0),
        **counts,
    }


def record_scanner_failure(state):
    """Date a failed tick without persisting any exception or target details."""
    record_scanner_tick(state, {
        'state': 'error', 'reason': 'scanner_job_worker_tick_failed',
    }, None)


def _tick_observation(state, owner):
    observed_at = getattr(state, 'scanner_job_worker_last_tick_observed_at', None)
    now = int(time.time())
    if (owner is None or type(observed_at) is not int
            or not 0 <= observed_at <= min(now, 8640000000000)):
        return {'latest_tick_observed_at': None, 'latest_tick_age_seconds': None}
    return {'latest_tick_observed_at': observed_at,
            'latest_tick_age_seconds': now - observed_at}


def install_routes(app, actor):
    @app.get('/scanner/runtime-status')
    def runtime_status(request: Request, response: Response, user=Depends(actor)):
        state = request.app.state
        owner = getattr(state, 'scanner_job_worker_owner_id', None)
        if user.get('role') != 'owner' or owner is not None and user.get('id') != owner:
            raise HTTPException(404, 'Owned scanner runtime unavailable')
        if owner is None and getattr(state, 'scanner_job_worker_status', None) == 'configured':
            raise HTTPException(503, 'Scanner runtime owner binding unavailable')
        tick = getattr(state, 'scanner_job_worker_last_tick', None)
        last = getattr(state, 'scanner_job_worker_last_result', None)
        # Never permit a shared/private HTTP cache to retain owner observations.
        response.headers["Cache-Control"] = "no-store"
        # Return only counts and stable state labels, never targets/raw evidence.
        return {
            'profile': 'scanner_runtime_status_v1',
            **_tick_observation(state, owner),
            'worker_status': _label(getattr(state, 'scanner_job_worker_status', None),
                frozenset({'configured', 'not_configured', 'inactive'})),
            'latest_tick_state': (_label(tick.get('state'), _STATES)
                if type(tick) is dict and owner is not None else None),
            'last_result': _public_result(last) if owner is not None else None,
            'read_only': True,
            'historical_observation_only': True,
            'external_requests_performed': False,
        }
