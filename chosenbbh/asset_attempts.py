"""Indexed exact-pair admission history; never a testing grant or root-cause claim."""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import validation_asset_keys as keys, validation_asset_attempts as attempts, validation_authorizations as approvals, validation_jobs as jobs
from .discovery_access import _digest
from .persistence import conflict_insert
from .validation import METHOD
from .validation_approvals import _authorization, _binding


def pair_key(policy):
    urls = [policy['plan']['owner_url'], policy['plan']['peer_url']]
    if (any(not isinstance(url, str) or not url for url in urls)
            or _binding(_authorization(policy), policy['plan']) != policy['binding_sha256']):
        raise AccessDenied('Cannot index inconsistent validation authorization')
    return _digest({'owner_id': policy['owner_id'], 'program_id': policy['program_id'],
        'method': METHOD, 'exact_urls': sorted(urls)})


def register(conn, policy):
    expected = {'authorization_id': policy['id'], 'owner_id': policy['owner_id'],
        'program_id': policy['program_id'], 'pair_sha256': pair_key(policy)}
    conn.execute(conflict_insert(conn, keys).values(**expected).on_conflict_do_nothing(
        index_elements=[keys.c.authorization_id]))
    return registered(conn, policy)


def registered(conn, policy):
    """Admission consumes a previously approved asset identity; never creates it."""
    expected = {'authorization_id': policy['id'], 'owner_id': policy['owner_id'],
        'program_id': policy['program_id'], 'pair_sha256': pair_key(policy)}
    row = conn.execute(select(keys).where(keys.c.authorization_id == policy['id'])).mappings().first()
    if row is None:
        raise AccessDenied('Approved validation asset identity unavailable')
    row = dict(row)
    if row != expected:
        raise AccessDenied('Validation asset identity differs')
    return row['pair_sha256']


def mark(conn, policy, job):
    if job['owner_id'] != policy['owner_id'] or job['authorization_id'] != policy['id']:
        raise AccessDenied('Attempt owner or authorization differs')
    identity = registered(conn, policy)
    conn.execute(conflict_insert(conn, attempts).values(owner_id=policy['owner_id'],
        program_id=policy['program_id'], pair_sha256=identity, first_job_id=job['id'],
        created_at=job['created_at']).on_conflict_do_nothing(index_elements=[
            attempts.c.owner_id, attempts.c.program_id, attempts.c.pair_sha256]))


def backfill(conn):
    """Migration only: derive identities from existing rows, with original times.

    Stream bounded batches; malformed historical authorization aborts migration
    rather than leaving an incomplete duplicate index ready for operation.
    """
    with conn.execute(select(approvals).order_by(approvals.c.id)
            .execution_options(stream_results=True)) as result:
        for policy in result.mappings().yield_per(200):
            register(conn, policy)
    with conn.execute(select(jobs).order_by(jobs.c.created_at, jobs.c.id)
            .execution_options(stream_results=True)) as result:
        for job in result.mappings().yield_per(200):
            policy = conn.execute(select(approvals).where(approvals.c.id == job['authorization_id'])).mappings().one()
            mark(conn, policy, job)
