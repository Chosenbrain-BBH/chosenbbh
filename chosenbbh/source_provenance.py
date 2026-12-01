"""Read-only provenance for completed source facts; never execution authority.

Retained-source projections require the original snapshot to remain retained and
current. There is no independently approved indefinite derived-source retention.
Raw bytes are checked internally and are never returned by this module.
"""
import hashlib
import json
import re
from sqlalchemy import func, or_, select

from .database import (records, research_jobs, finding_observations, users,
    source_analysis_jobs as jobs, source_analysis_approvals as analyses,
    source_update_approvals as sources, source_update_attempts as attempts,
    source_update_snapshots as snapshots, source_update_state as watches)
from .discovery_access import _now_ms
from .source_snapshot import decode_retained_go_sources,partition_go_sources

KIND='retained_source_snapshot'


def _digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def _binding(row):
    return _digest({key:row[key] for key in ('owner_id','approved_by','configuration','expires_at')})


def legacy_source_condition():
    kind=records.c.payload['asset_kind'].as_string()
    return or_(kind.is_(None),kind!=KIND)


def _row(conn,table,condition):
    return conn.execute(select(table).where(condition)).mappings().first()


def _snapshot_batches(snapshot,attempt):
    payload=snapshot['payload']
    source=decode_retained_go_sources(payload,source_bytes=snapshot['source_bytes'])
    if _digest(payload)!=snapshot['payload_sha256']:
        raise ValueError('Retained snapshot commitment unavailable')
    batches=partition_go_sources(source)
    manifest={name:hashlib.sha256(value).hexdigest() for name,value in source.items()}
    receipt=attempt['result']
    if (type(receipt) is not dict or _digest(manifest)!=receipt['source_manifest_sha256']
            or len(manifest)!=receipt['source_files']
            or sum(map(len,source.values()))!=snapshot['source_bytes']
            or snapshot['source_bytes']!=receipt['source_bytes']):
        raise ValueError('Retained snapshot differs from collection')
    return batches


def _retained(conn,row,owner,now,cache):
    job=_row(conn,jobs,jobs.c.id==row['id'])
    if not job or job['state']!='succeeded' or job['owner_id']!=owner:
        return None
    approval=_row(conn,analyses,analyses.c.id==job['approval_id'])
    if not approval:return None
    source=_row(conn,sources,sources.c.id==approval['source_approval_id'])
    snapshot=_row(conn,snapshots,snapshots.c.attempt_id==job['snapshot_id'])
    attempt=_row(conn,attempts,attempts.c.id==job['snapshot_id'])
    if not source or not snapshot or not attempt:return None
    watch=_row(conn,watches,watches.c.approval_id==source['id'])
    if (not watch or not watch['enabled'] or not approval['active'] or not source['active']
            or approval['owner_id']!=owner or source['owner_id']!=owner
            or approval['approved_by']!=source['approved_by']
            or approval['expires_at']<=now or source['expires_at']<=now
            or approval['expires_at']>source['expires_at']
            or _binding(approval)!=approval['binding_sha256'] or _binding(source)!=source['binding_sha256']
            or snapshot['approval_id']!=source['id'] or attempt['approval_id']!=source['id']
            or attempt['state']!='succeeded' or snapshot['redacted_at'] is not None
            or snapshot['expires_at']<=now or snapshot['expires_at']>source['expires_at']
            or job['lease_token'] is not None or job['lease_until'] is not None):
        return None
    for account,roles in ((owner,('owner','researcher')),(source['approved_by'],('owner',))):
        if not conn.execute(select(users.c.id).where(users.c.id==account,
                users.c.active.is_(True),users.c.role.in_(roles))).first():return None
    configuration=source['configuration'];analysis=approval['configuration'];result=row['payload']
    from .gitlab_source_reader import _project,_revision
    _project(configuration['project']);_revision(configuration['branch'])
    commit=attempt['selected_commit'];receipt=attempt['result']
    if (analysis['source_approval_id']!=source['id']
            or analysis['source_binding_sha256']!=source['binding_sha256']
            or analysis['passive_go_analysis_approved'] is not True
            or configuration['public_source_reads_approved'] is not True
            or configuration['public_source_retention_approved'] is not True
            or type(attempt['finished_at']) is not int
            or snapshot['expires_at']>attempt['finished_at']+configuration['retention_seconds']
            or type(commit) is not str or re.fullmatch('[0-9a-f]{40}',commit) is None
            or type(attempt['branch_response_sha256']) is not str
            or re.fullmatch('[0-9a-f]{64}',attempt['branch_response_sha256']) is None
            or type(receipt) is not dict or receipt.get('commit')!=commit
            or receipt.get('changed') is not True or receipt.get('https_origin_verified') is not True
            or any(receipt.get(flag) is not False for flag in ('source_code_executed','target_testing','commit_signature_verified'))
            or type(result) is not dict or result.get('owner_id')!=owner
            or row['owner_id']!=owner or row['program_id']!=configuration['program_id']
            or result.get('program_id')!=row['program_id']
            or result.get('policy_reference')!=analysis['policy_reference']
            or result.get('source_snapshot_id')!=snapshot['attempt_id']
            or result.get('asset_kind')!=KIND or result.get('source_language')!='go'
            or result.get('asset_id')!=_digest(['gitlab-public-source',configuration['project'],configuration['branch']])):
        return None
    if snapshot['attempt_id'] not in cache:
        cache[snapshot['attempt_id']]=_snapshot_batches(snapshot,attempt)
    batches=cache[snapshot['attempt_id']]
    if type(job['batch_index']) is not int or not 0<=job['batch_index']<len(batches):return None
    manifest={name:hashlib.sha256(value).hexdigest() for name,value in batches[job['batch_index']].items()}
    if result.get('source_manifest')!=manifest or _digest(manifest)!=job['manifest_sha256']:return None
    from .go_observation_history import occurrences
    occurrences(result)
    if min(snapshot['expires_at'],approval['expires_at'],source['expires_at'])<=_now_ms(conn)//1000:
        return None
    return dict(row,_retained_source={'source_record_id':row['id'],
        'source_snapshot_id':snapshot['attempt_id'],'source_commit':commit,
        'source_manifest_sha256':job['manifest_sha256'],'observation_count':len(result['findings']),
        'retained_until':min(snapshot['expires_at'],approval['expires_at'],source['expires_at'])})


def retained_sources(conn,owner,*,identifiers=None,asset_id=None,limit=6):
    """Bounded current facts, without resuming grants, jobs, models or controls."""
    if type(limit) is not int or not 1<=limit<=20:raise ValueError('Bounded source projection required')
    observed=select(func.max(finding_observations.c.observed_at)).where(
        finding_observations.c.investigation_id==records.c.id).scalar_subquery()
    query=select(records,observed.label('_observed_at')).join(jobs,jobs.c.id==records.c.id).where(
        records.c.owner_id==owner,jobs.c.owner_id==owner,jobs.c.state=='succeeded',
        records.c.kind=='investigation',records.c.payload['asset_kind'].as_string()==KIND)
    if identifiers is not None:
        if len(identifiers)>20:raise ValueError('Bounded source identifiers required')
        query=query.where(records.c.id.in_(identifiers))
    if asset_id is not None:query=query.where(records.c.payload['asset_id'].as_string()==asset_id)
    candidates=conn.execute(query.order_by(records.c.created_at.desc(),observed.desc().nulls_last(),
        records.c.id.desc()).limit(20)).mappings()
    output=[];cache={};now=_now_ms(conn)//1000
    for row in candidates:
        try:checked=_retained(conn,row,owner,now,cache)
        except (ValueError,TypeError,KeyError,IndexError,AttributeError):continue
        if checked is not None:output.append(checked)
        if len(output)==limit:break
    return output


def completed_source(conn,owner,identifier,*,program_id=None,strict_legacy_identity=False,allow_retained=True):
    query=select(records).join(research_jobs,research_jobs.c.result_record_id==records.c.id).where(
        records.c.id==identifier,records.c.owner_id==owner,records.c.kind=='investigation',
        research_jobs.c.owner_id==owner,research_jobs.c.state=='succeeded',legacy_source_condition())
    if strict_legacy_identity:query=query.where(records.c.id==research_jobs.c.id)
    if program_id is not None:query=query.where(records.c.program_id==program_id)
    row=conn.execute(query).mappings().first()
    if row is not None or not allow_retained:return row
    rows=retained_sources(conn,owner,identifiers=[identifier],limit=1)
    return rows[0] if rows and (program_id is None or rows[0]['program_id']==program_id) else None


def passive_history(rows):
    return {'basis':'owned_completed_retained_source_facts_not_model_advice',
        'investigations':[row['_retained_source'] for row in rows[:6]],
        'model_advice_available':False,'validation_performed':False,
        'report_eligible':False,'execution_authority_verified':False,
        'model_transfer_authorized':False,'target_testing_authorized':False,'submission_authorized':False,
        'automatic_execution_authorized':False}
