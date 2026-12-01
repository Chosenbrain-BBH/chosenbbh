"""Privacy maintenance for advisory model copies of retained Go evidence.

No network, spending settlement or execution authority lives here. Expiry and
restore remove advice even when research is stopped; stable hashes and funded
attempt receipts remain for audit and uncertain-spend accounting.
"""
from sqlalchemy import JSON, cast, or_, select, update
from .database import (records, source_model_approvals as approvals,
    source_model_jobs as jobs, source_analysis_jobs as analyses,
    source_update_snapshots as snapshots)
from .source_evidence_retention import (digest, _sha, _uuid, _stream,
    context as source_context, is_redacted as source_is_redacted)

VERSION = 'retained-source-model-redacted-v1'
LIMIT = 1000
IDS = {'job_id','approval_id','owner_id','source_record_id','source_analysis_id','snapshot_id'}
HASHES = {'source_sha256','manifest_sha256','request_sha256','binding_sha256','original_payload_sha256'}
FIELDS = IDS | HASHES | {'version','retention_status','observation_index',
    'expires_at','source_expires_at','redacted_at','reason'}
LIVE_STATES = ('queued','running','committing')


def is_redacted(value):
    if (type(value) is not dict or set(value)!=FIELDS or value['version']!=VERSION
            or value['retention_status']!='redacted'
            or type(value['reason']) is not str
            or value['reason'] not in {'expired','source_redacted','database_restore'}
            or not all(_uuid(value[key]) for key in IDS)
            or not all(_sha(value[key]) for key in HASHES)
            or any(type(value[key]) is not int or not 0<=value[key]<=2**53
                for key in ('expires_at','source_expires_at','redacted_at'))
            or type(value['observation_index']) is not int or not 0<=value['observation_index']<1000):
        return False
    return (value['reason']!='expired'
        or value['redacted_at']>=min(value['expires_at'],value['source_expires_at']))


def _context(conn,row):
    approval=conn.execute(select(approvals).where(approvals.c.id==row['approval_id'])).mappings().first()
    analysis=conn.execute(select(analyses).where(analyses.c.id==row['source_analysis_id'])).mappings().first()
    snapshot=conn.execute(select(snapshots).where(snapshots.c.attempt_id==row['snapshot_id'])).mappings().first()
    if (not approval or not analysis or not snapshot
            or not all(_uuid(row[key]) for key in IDS-{'job_id'}) or not _uuid(row['id'])
            or row['redacted_at'] is not None and (type(row['redacted_at']) is not int or not 0<=row['redacted_at']<=2**53)
            or row['source_record_id']!=row['source_analysis_id']
            or approval['source_analysis_id']!=analysis['id']
            or approval['snapshot_id']!=row['snapshot_id'] or analysis['snapshot_id']!=row['snapshot_id']
            or approval['owner_id']!=row['owner_id'] or analysis['owner_id']!=row['owner_id']
            or row['manifest_sha256']!=analysis['manifest_sha256']
            or row['expires_at']!=approval['expires_at']
            or any(not _sha(row[key]) for key in ('source_sha256','manifest_sha256','request_sha256','binding_sha256'))
            or type(row['observation_index']) is not int or not 0<=row['observation_index']<1000
            or any(type(value) is not int or not 0<=value<=2**53
                for value in (row['expires_at'],snapshot['expires_at']))):
        raise ValueError('Retained source model lineage differs')
    ctx=source_context(conn,analysis['id'])
    source=conn.execute(select(records).where(records.c.id==row['source_record_id'],
        records.c.kind=='investigation')).mappings().first()
    if (ctx['owner_id']!=row['owner_id'] or ctx['snapshot_id']!=row['snapshot_id']
            or not source or source['owner_id']!=row['owner_id'] or source['program_id']!=ctx['program_id']
            or type(source['payload']) is not dict):
        raise ValueError('Retained source model investigation differs')
    value=source['payload']
    if source_is_redacted(value):
        if (value['kind']!='investigation' or value['source_record_id']!=row['source_record_id']
                or value['source_snapshot_id']!=row['snapshot_id'] or value['expires_at']!=snapshot['expires_at']
                or value['asset_id']!=ctx['asset_id'] or value['original_payload_sha256']!=row['source_sha256']
                or row['observation_index']>=len(value['finding_commitments'])):
            raise ValueError('Retained source model original commitment differs')
    elif (value.get('asset_kind')!='retained_source_snapshot'
            or value.get('source_snapshot_id')!=row['snapshot_id'] or value.get('asset_id')!=ctx['asset_id']
            or type(value.get('source_manifest')) is not dict or digest(value['source_manifest'])!=row['manifest_sha256']
            or type(value.get('findings')) is not list or row['observation_index']>=len(value['findings'])
            or digest(value)!=row['source_sha256']):
        raise ValueError('Retained source model original payload differs')
    return dict(ctx,source_expires_at=snapshot['expires_at'],
        source_redacted_at=snapshot['redacted_at'],source_payload_present=snapshot['payload'] is not None)


def _check_marker(row,ctx,*,now,restoring=False):
    value=row['payload']
    expected=dict(job_id=row['id'],**{key:row[key] for key in IDS-{'job_id'}},
        **{key:row[key] for key in HASHES-{'original_payload_sha256'}},
        observation_index=row['observation_index'],expires_at=row['expires_at'],
        source_expires_at=ctx['source_expires_at'],redacted_at=row['redacted_at'])
    if (not is_redacted(value) or any(value[key]!=item for key,item in expected.items())
            or row['redacted_at'] is None or row['redacted_at']>now
            or value.get('reason')=='source_redacted' and ctx['source_redacted_at'] is None
            or value.get('reason')=='database_restore' and not restoring and ctx['source_redacted_at'] is None
            or value.get('reason')=='source_redacted' and ctx['source_redacted_at']>row['redacted_at']):
        raise ValueError('Retained source model redaction marker differs')


def _tombstone(row,ctx,now,force):
    value=dict(version=VERSION,retention_status='redacted',job_id=row['id'],
        **{key:row[key] for key in IDS-{'job_id'}},
        **{key:row[key] for key in HASHES-{'original_payload_sha256'}},
        observation_index=row['observation_index'],expires_at=row['expires_at'],
        source_expires_at=ctx['source_expires_at'],redacted_at=now,
        reason='database_restore' if force else ('expired' if min(row['expires_at'],ctx['source_expires_at'])<=now
            else 'source_redacted'),original_payload_sha256=digest(row['payload']))
    if not is_redacted(value):raise ValueError('Canonical retained source model audit required')
    return value


def redact(conn,*,now,force=False,limit=LIMIT):
    """Bounded global-lock caller batch; never release or refund spending holds."""
    if (type(now) is not int or not 0<=now<=2**53 or type(force) is not bool
            or type(limit) is not int or not 1<=limit<=LIMIT):
        raise ValueError('Bounded source model maintenance required')
    changed=0
    for stored in _stream(conn,select(jobs).order_by(jobs.c.id)):
        row=dict(stored);ctx=_context(conn,row);payload=row['payload']
        if type(payload) is dict and payload.get('version')==VERSION:
            _check_marker(row,ctx,now=now,restoring=force);continue
        if row['redacted_at'] is not None:
            raise ValueError('Retained source model redaction is incomplete')
        if not force and min(row['expires_at'],ctx['source_expires_at'])>now and ctx['source_redacted_at'] is None:
            continue
        if changed==limit:return {'redacted':changed,'pending':True}
        value=_tombstone(row,ctx,now,force)
        if conn.dialect.name=='postgresql':
            from sqlalchemy.dialects.postgresql import JSONB
            unchanged=cast(jobs.c.payload,JSONB)==(JSON.NULL if payload is None else payload)
        else:unchanged=jobs.c.payload==(JSON.NULL if payload is None else payload)
        if payload is None:unchanged=or_(jobs.c.payload.is_(None),unchanged)
        # Drivers decode SQL NULL and JSON null identically; fence both forms.
        values=dict(payload=value,redacted_at=now)
        if force or row['state'] in LIVE_STATES:
            values.update(state='held_database_restore' if force else 'held_source_expired',
                lease_token=None,lease_until=None,
                error_code='restored_database_held' if force else 'source_retention_expired')
        if conn.execute(update(jobs).where(jobs.c.id==row['id'],unchanged,
                jobs.c.redacted_at.is_(None)).values(**values)).rowcount!=1:
            raise ValueError('Retained source model changed during maintenance')
        changed+=1
    return {'redacted':changed,'pending':False}


def backup_bound(conn,*,now):
    """Independent current-snapshot bound, even after original bytes are gone."""
    if type(now) is not int or not 0<=now<=2**53:
        raise ValueError('Bounded source model backup clock required')
    deadline=None;retained=False
    for row in _stream(conn,select(jobs).order_by(jobs.c.id)):
        ctx=_context(conn,row);payload=row['payload']
        if type(payload) is dict and payload.get('version')==VERSION:
            _check_marker(row,ctx,now=now);continue
        if row['redacted_at'] is not None:
            raise ValueError('Retained source model redaction is incomplete')
        bound=min(row['expires_at'],ctx['source_expires_at'])
        if bound<=now or ctx['source_redacted_at'] is not None or not ctx['source_payload_present']:
            raise ValueError('Retained source model advice requires redaction before backup')
        if row['expires_at']>ctx['source_expires_at']:
            raise ValueError('Retained source model expiry exceeds source snapshot')
        deadline=bound if deadline is None else min(deadline,bound);retained=True
    return {'expires_at':deadline,'retained_source_tables':int(retained)}


def hold_after_restore(conn):
    """Trusted restore hold; preserve attempts, reservations and usage receipts."""
    from .discovery_access import _now_ms
    now=_now_ms(conn)//1000
    result=redact(conn,now=now,force=True)
    while result['pending']:
        if not result['redacted']:raise ValueError('Retained source model restore cleanup made no progress')
        result=redact(conn,now=now,force=True)
    count=conn.execute(update(approvals).where(approvals.c.active.is_(True)).values(active=False)).rowcount
    # Also hold already-redacted jobs without rewriting their audit payload.
    conn.execute(update(jobs).where(jobs.c.state.in_(LIVE_STATES)).values(state='held_database_restore',
        lease_token=None,lease_until=None,error_code='restored_database_held'))
    return count
