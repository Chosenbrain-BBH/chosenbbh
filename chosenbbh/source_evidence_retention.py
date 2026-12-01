"""Retained-source evidence expires with its snapshot; history becomes hash-only.

This module grants no execution authority. Cleanup also runs while research is
paused or restored. References and audit commitments survive; source-derived
syntax, paths, symbols, plans and free-form reviewer text do not.
"""
import hashlib
import json
import re
import uuid
from sqlalchemy import Integer, cast, case, exists, func, or_, select, update
from .database import (records, finding_identities, finding_observations, finding_reviews,
    source_analysis_jobs as jobs, source_analysis_approvals as analyses,
    source_update_approvals as sources, source_update_snapshots as snapshots,
    source_update_state as watches)

KIND = 'retained_source_snapshot'
VERSION = 'retained-source-evidence-redacted-v1'
LIMIT = 1000
KINDS = frozenset({'investigation','finding','action','evolution','observation','review'})
RULES = frozenset({'GO-TLS-VERIFY','GO-EXEC-CONTROL'})
COMMON = {'version','asset_kind','retention_status','kind','source_record_id',
    'source_snapshot_id','expires_at','redacted_at','reason','original_payload_sha256'}
EXTRA = {
    'investigation': {'asset_id','finding_commitments'},
    'finding': {'asset_id','fingerprint','first_investigation_id','latest_investigation_id',
        'component_sha256','rule_id','root_cause_sha256','source_sha256'},
    'action': {'finding_id','first_investigation_id','latest_investigation_id'},
    'evolution': set(),
    'observation': {'fingerprint','component_sha256','rule_id','root_cause_sha256','source_sha256'},
    'review': {'finding_id','observation_id','decision','duplicate_finding_id','rationale_sha256'},
}


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=True,
        separators=(',',':'),allow_nan=False).encode()).hexdigest()


def _sha(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def _uuid(value):
    try:return type(value) is str and str(uuid.UUID(value))==value
    except (ValueError,AttributeError):return False


def commitment(result,finding):
    fields=[result['owner_id'],result['program_id'],result['asset_id'],
        finding['component'],finding['rule_id'],finding['root_cause_sha256']]
    return {'fingerprint':hashlib.sha256(json.dumps(fields,ensure_ascii=True).encode()).hexdigest(),
        'component_sha256':hashlib.sha256(finding['component'].encode()).hexdigest(),
        'rule_id':finding['rule_id'],'root_cause_sha256':finding['root_cause_sha256'],
        'source_sha256':finding['source_sha256']}


def _commitment(value):
    return (type(value) is dict and set(value)=={'fingerprint','component_sha256',
        'rule_id','root_cause_sha256','source_sha256'} and type(value['rule_id']) is str and value['rule_id'] in RULES
        and all(_sha(value[key]) for key in value if key!='rule_id'))


def is_redacted(value):
    if type(value) is not dict or type(value.get('kind')) is not str or value['kind'] not in KINDS:return False
    kind=value['kind']
    if (set(value)!=COMMON|EXTRA[kind] or value['version']!=VERSION
            or value['asset_kind']!=KIND or value['retention_status']!='redacted'
            or type(value['reason']) is not str or value['reason'] not in {'expired','database_restore','source_redacted'}
            or not all(_uuid(value[key]) for key in ('source_record_id','source_snapshot_id'))
            or not _sha(value['original_payload_sha256'])
            or any(type(value[key]) is not int or not 0<=value[key]<=2**53
                for key in ('expires_at','redacted_at'))
            or value['reason']=='expired' and value['redacted_at']<value['expires_at']):return False
    for key in EXTRA[kind]:
        if key in {'first_investigation_id','latest_investigation_id','finding_id','observation_id','duplicate_finding_id'}:
            if not (key=='duplicate_finding_id' and value[key] is None) and not _uuid(value[key]):return False
        if key.endswith('_sha256') or key in {'asset_id','fingerprint'}:
            if not _sha(value[key]):return False
    if kind=='investigation':
        entries=value['finding_commitments']
        return (type(entries) is list and len(entries)<=1000 and all(_commitment(item) for item in entries)
            and len({item['fingerprint'] for item in entries})==len(entries))
    if kind in {'finding','observation'} and (type(value['rule_id']) is not str or value['rule_id'] not in RULES):return False
    if kind=='review' and (type(value['decision']) is not str
            or value['decision'] not in {'false_positive','insufficient_evidence','needs_validation','known_duplicate'}
            or (value['decision']=='known_duplicate') != (value['duplicate_finding_id'] is not None)):
        return False
    return True


def _reference(table):
    return case((table.c.kind=='investigation',table.c.id),
        (table.c.kind=='evolution',table.c.payload['investigation_id'].as_string()),
        else_=table.c.payload['latest_investigation_id'].as_string())


def _related(reference):
    origin=records.alias()
    return or_(exists(select(jobs.c.id).where(jobs.c.id==reference)),
        exists(select(origin.c.id).where(origin.c.id==reference,
            origin.c.payload['asset_kind'].as_string()==KIND)))


def _retained_finding(identifier):
    finding=records.alias('retained_parent_finding')
    return exists(select(finding.c.id).where(finding.c.id==identifier,finding.c.kind=='finding',
        or_(finding.c.payload['asset_kind'].as_string()==KIND,
            _related(finding.c.payload['first_investigation_id'].as_string()),
            _related(finding.c.payload['latest_investigation_id'].as_string()))))


def record_family_condition():
    return or_(records.c.payload['asset_kind'].as_string()==KIND,_related(_reference(records)),
        _related(records.c.payload['first_investigation_id'].as_string()),
        _retained_finding(records.c.payload['finding_id'].as_string()))


def observation_family_condition(table=finding_observations):
    identity=finding_identities.alias('retained_observation_identity')
    return or_(_related(table.c.investigation_id),exists(select(identity.c.fingerprint).where(
        identity.c.fingerprint==table.c.fingerprint,_retained_finding(identity.c.record_id))))


def _current(reference,dialect_name,*,owner=None,program=None,asset=None):
    now=(cast(func.floor(func.extract('epoch',func.clock_timestamp())),Integer)
        if dialect_name=='postgresql' else cast(func.strftime('%s','now'),Integer))
    origin=records.alias('current_retained_investigation')
    boundary=[origin.c.kind=='investigation',origin.c.owner_id==jobs.c.owner_id,
        origin.c.program_id==sources.c.configuration['program_id'].as_string(),
        origin.c.payload['asset_kind'].as_string()==KIND,
        origin.c.payload['source_snapshot_id'].as_string()==jobs.c.snapshot_id]
    if asset is not None:boundary.append(origin.c.payload['asset_id'].as_string()==asset)
    if owner is not None:boundary.append(jobs.c.owner_id==owner)
    if program is not None:boundary.append(sources.c.configuration['program_id'].as_string()==program)
    return exists(select(jobs.c.id).join(analyses,analyses.c.id==jobs.c.approval_id)
        .join(sources,sources.c.id==analyses.c.source_approval_id)
        .join(snapshots,snapshots.c.attempt_id==jobs.c.snapshot_id)
        .join(watches,watches.c.approval_id==sources.c.id).join(origin,origin.c.id==jobs.c.id).where(jobs.c.id==reference,
            jobs.c.state=='succeeded',jobs.c.owner_id==analyses.c.owner_id,
            analyses.c.owner_id==sources.c.owner_id,snapshots.c.approval_id==sources.c.id,
            analyses.c.active.is_(True),sources.c.active.is_(True),watches.c.enabled.is_(True),
            analyses.c.expires_at>now,sources.c.expires_at>now,
            snapshots.c.expires_at>now,snapshots.c.redacted_at.is_(None),*boundary))


def record_condition(dialect_name):
    """SQL fence before compact/full record payloads leave the database."""
    related=func.coalesce(record_family_condition(),False)
    return or_(~related,_current(_reference(records),dialect_name,owner=records.c.owner_id,program=records.c.program_id))


def observation_condition(dialect_name):
    reference=finding_observations.c.investigation_id
    parent=records.alias('current_observation_parent')
    identity=finding_identities.alias('current_observation_identity')
    def parent_value(column):
        return select(column).select_from(parent.join(identity,identity.c.record_id==parent.c.id)).where(
            identity.c.fingerprint==finding_observations.c.fingerprint).correlate(finding_observations).scalar_subquery()
    return or_(~func.coalesce(observation_family_condition(),False),_current(reference,dialect_name,
        owner=parent_value(parent.c.owner_id),program=parent_value(parent.c.program_id),
        asset=parent_value(parent.c.payload['asset_id'].as_string())))


def context(conn,identifier):
    row=conn.execute(select(jobs.c.id,jobs.c.owner_id,jobs.c.snapshot_id,
        snapshots.c.expires_at,snapshots.c.redacted_at,
        snapshots.c.approval_id.label('snapshot_approval'),
        analyses.c.owner_id.label('analysis_owner'),sources.c.owner_id.label('source_owner'),
        sources.c.id.label('source_approval'),sources.c.configuration)
        .join(analyses,analyses.c.id==jobs.c.approval_id)
        .join(sources,sources.c.id==analyses.c.source_approval_id)
        .join(snapshots,snapshots.c.attempt_id==jobs.c.snapshot_id)
        .where(jobs.c.id==identifier)).mappings().first()
    if (not row or row['owner_id']!=row['analysis_owner'] or row['owner_id']!=row['source_owner']
            or row['snapshot_approval']!=row['source_approval']):
        raise ValueError('Retained evidence provenance unavailable')
    config=row['configuration']
    return dict(row,program_id=config['program_id'],asset_id=digest([
        'gitlab-public-source',config['project'],config['branch']]))


def _source_payload(conn,ctx):
    row=conn.execute(select(records).where(records.c.id==ctx['id'],records.c.kind=='investigation',
        records.c.owner_id==ctx['owner_id'],records.c.program_id==ctx['program_id'])).mappings().first()
    if not row or type(row['payload']) is not dict:raise ValueError('Retained source investigation unavailable')
    return row['payload']


def _matches_source(source,ctx,evidence,*,observation=False):
    try:candidate=commitment(ctx,evidence)
    except (KeyError,TypeError,AttributeError):return False
    if is_redacted(source):
        _check_tombstone(source,ctx)
        return source['kind']=='investigation' and candidate in source['finding_commitments']
    if (source.get('asset_kind')!=KIND or source.get('source_snapshot_id')!=ctx['snapshot_id']
            or type(source.get('source_manifest')) is not dict
            or source['source_manifest'].get(evidence.get('component'))!=evidence.get('source_sha256')
            or type(source.get('findings')) is not list or len(source['findings'])>1000):return False
    return any(evidence==(dict(item,tool=source.get('tool'),tool_version=source.get('tool_version'),
        policy_reference=source.get('policy_reference')) if observation else item)
        for item in source['findings'] if type(item) is dict)


def _record_context(conn,row):
    payload=row['payload']
    if type(payload) is not dict:raise ValueError('Retained evidence payload unavailable')
    if payload.get('version')==VERSION and (not is_redacted(payload) or payload.get('kind')!=row['kind']):
        raise ValueError('Retained evidence audit marker differs')
    reference=(row['id'] if row['kind']=='investigation' else
        payload.get('investigation_id') if row['kind']=='evolution' else payload.get('latest_investigation_id'))
    if is_redacted(payload):reference=payload['source_record_id']
    if row['kind'] not in {'investigation','finding','action','evolution'}:
        raise ValueError('Unreviewed retained evidence derivative')
    ctx=context(conn,reference)
    if row['owner_id']!=ctx['owner_id'] or row['program_id']!=ctx['program_id']:
        raise ValueError('Retained evidence ownership differs')
    if row['kind']=='action':
        parent=conn.execute(select(records).where(records.c.id==payload.get('finding_id'),
            records.c.kind=='finding')).mappings().first()
        if (not parent or parent['owner_id']!=row['owner_id'] or parent['program_id']!=row['program_id']
                or type(parent['payload']) is not dict
                or any(parent['payload'].get(key)!=payload.get(key) for key in
                    ('first_investigation_id','latest_investigation_id'))):
            raise ValueError('Retained review action lineage differs')
        _record_context(conn,parent)
    if row['kind'] in {'investigation','finding'} and payload.get('asset_id')!=ctx['asset_id']:
        raise ValueError('Retained evidence origin differs')
    if row['kind']=='finding' and not is_redacted(payload):
        evidence={key:value for key,value in payload.items() if key not in
            {'fingerprint','asset_id','asset_kind','first_investigation_id','latest_investigation_id'}}
        if not _matches_source(_source_payload(conn,ctx),ctx,evidence):
            raise ValueError('Retained finding differs from its claimed source')
    if row['kind']=='investigation' and not is_redacted(payload) and payload.get('source_snapshot_id')!=ctx['snapshot_id']:
        raise ValueError('Retained evidence snapshot differs')
    return ctx


def _base(kind,payload,ctx,now,force):
    return dict(version=VERSION,asset_kind=KIND,retention_status='redacted',kind=kind,
        source_record_id=ctx['id'],source_snapshot_id=ctx['snapshot_id'],
        expires_at=ctx['expires_at'],redacted_at=now,
        reason='database_restore' if force else ('expired' if ctx['expires_at']<=now else 'source_redacted'),
        original_payload_sha256=digest(payload))


def _record_tombstone(row,ctx,now,force):
    old=row['payload'];kind=row['kind'];value=_base(kind,old,ctx,now,force)
    if kind=='investigation':
        value.update(asset_id=old['asset_id'],finding_commitments=sorted(
            [commitment(old,item) for item in old['findings']],key=lambda item:item['fingerprint']))
    elif kind=='finding':
        item=commitment(dict(owner_id=row['owner_id'],program_id=row['program_id'],asset_id=old['asset_id']),old)
        if item['fingerprint']!=old['fingerprint']:raise ValueError('Retained finding identity differs')
        value.update(item,asset_id=old['asset_id'],first_investigation_id=old['first_investigation_id'],
            latest_investigation_id=old['latest_investigation_id'])
    elif kind=='action':
        value.update({key:old[key] for key in EXTRA[kind]})
    if not is_redacted(value):raise ValueError('Canonical retained evidence audit required')
    return value


def original_matches(conn,first,result,finding):
    """Refresh a stable identity from an expired hash-only original baseline."""
    old=first['payload']
    if not is_redacted(old) or old['kind']!='investigation':return False
    ctx=_record_context(conn,first)
    _check_tombstone(old,ctx)
    if (ctx['id']!=first['id'] or result.get('asset_kind')!=KIND or ctx['redacted_at'] is None
            or first['owner_id']!=result['owner_id'] or first['program_id']!=result['program_id']
            or ctx['asset_id']!=result['asset_id'] or old['expires_at']!=ctx['expires_at']):return False
    candidate=commitment(result,finding)
    return any(all(entry[key]==candidate[key] for key in
        ('fingerprint','component_sha256','rule_id','root_cause_sha256')) for entry in old['finding_commitments'])


def _check_tombstone(payload,ctx):
    if (not is_redacted(payload) or payload['source_record_id']!=ctx['id']
            or payload['source_snapshot_id']!=ctx['snapshot_id'] or payload['expires_at']!=ctx['expires_at']):
        raise ValueError('Retained evidence audit marker differs')


def _observation_context(conn,row):
    ctx=context(conn,row['investigation_id'])
    finding=conn.execute(select(records.c.id,records.c.owner_id,records.c.program_id,records.c.payload)
        .join(finding_identities,finding_identities.c.record_id==records.c.id).where(
            finding_identities.c.fingerprint==row['fingerprint'],records.c.kind=='finding')).mappings().first()
    if (not finding or finding['owner_id']!=ctx['owner_id'] or finding['program_id']!=ctx['program_id']
            or type(finding['payload']) is not dict or finding['payload'].get('asset_id')!=ctx['asset_id']):
        raise ValueError('Retained observation ownership differs')
    payload=row['evidence']
    if type(payload) is not dict:raise ValueError('Retained observation evidence unavailable')
    if payload.get('version')==VERSION:
        if payload.get('kind')!='observation' or payload.get('fingerprint')!=row['fingerprint']:
            raise ValueError('Retained observation audit identity differs')
    elif (commitment(ctx,payload)['fingerprint']!=row['fingerprint']
            or not _matches_source(_source_payload(conn,ctx),ctx,payload,observation=True)):
        raise ValueError('Retained observation differs from its claimed source')
    return ctx,finding['id']


def readable_record(conn,row):
    """Current immutable source binding before an API or memory payload is used."""
    try:
        if row['kind']=='evolution' and row['payload'].get('type')=='investigation_retrospective':
            expected=str(uuid.uuid5(uuid.NAMESPACE_URL,'investigation-evidence-retrospective-v1:'+row['payload']['investigation_id']))
            if row['id']!=expected:return False
        if not conn.execute(select(records.c.id).where(records.c.id==row['id'],record_family_condition())).first():return True
        ctx=_record_context(conn,row)
        from .source_provenance import completed_source
        return completed_source(conn,ctx['owner_id'],ctx['id'],program_id=ctx['program_id']) is not None
    except (ValueError,TypeError,KeyError,AttributeError):return False


def readable_observation(conn,row):
    try:
        if not conn.execute(select(finding_observations.c.id).where(finding_observations.c.id==row['id'],
                observation_family_condition())).first():return True
        ctx,_=_observation_context(conn,row)
        from .source_provenance import completed_source
        return completed_source(conn,ctx['owner_id'],ctx['id'],program_id=ctx['program_id']) is not None
    except (ValueError,TypeError,KeyError,AttributeError):return False


def _stream(conn,query):
    # Per-statement server-side cursor: default psycopg buffering could otherwise
    # retain every source payload before the first cleanup write.
    with conn.execute(query.execution_options(stream_results=True,yield_per=1,max_row_buffer=1)) as result:
        yield from result.mappings()


def _check_retrospective_identifiers(conn):
    # The fixed retrospective carries only audit hashes/counts, but a corrupt
    # pointer must not silently opt a published source derivative out of expiry.
    version='investigation-evidence-retrospective-v1'
    for row in _stream(conn,select(records.c.id,records.c.payload['investigation_id'].as_string().label('origin'))
            .where(records.c.kind=='evolution',records.c.payload['type'].as_string()=='investigation_retrospective')):
        if (not _uuid(row['origin']) or row['id']!=str(uuid.uuid5(uuid.NAMESPACE_URL,version+':'+row['origin']))):
            raise ValueError('Retrospective audit identity differs')


def _copies(conn):
    """Stream a single source payload per fetch; never cache the full history."""
    for row in _stream(conn,select(records).where(record_family_condition())
            .order_by(records.c.id)):
        yield records,dict(row),'payload',_record_context(conn,row)
    for row in _stream(conn,select(finding_observations).where(
            observation_family_condition()).order_by(finding_observations.c.id)):
        ctx,_=_observation_context(conn,row)
        yield finding_observations,dict(row),'evidence',ctx
    observation=finding_observations.alias()
    for row in _stream(conn,select(finding_reviews,observation.c.investigation_id,
            observation.c.fingerprint,observation.c.evidence)
            .join(observation,observation.c.id==finding_reviews.c.observation_id).where(
                observation_family_condition(observation)).order_by(finding_reviews.c.id)):
        ctx,finding_id=_observation_context(conn,row)
        if row['finding_id']!=finding_id:raise ValueError('Retained review finding differs')
        if type(row['payload']) is not dict:raise ValueError('Retained review payload unavailable')
        yield finding_reviews,dict(row),'payload',ctx


def redact(conn,*,now,force=False,limit=LIMIT):
    """At most limit writes per locked caller transaction; return pending work."""
    if type(now) is not int or now<0 or type(force) is not bool or type(limit) is not int or not 1<=limit<=LIMIT:
        raise ValueError('Bounded source evidence maintenance required')
    changed=0
    _check_retrospective_identifiers(conn)
    for table,row,column,ctx in _copies(conn):
        old=row[column]
        if type(old) is dict and old.get('version')==VERSION:
            _check_tombstone(old,ctx);continue
        if not force and ctx['expires_at']>now and ctx['redacted_at'] is None:continue
        if changed==limit:return {'redacted':changed,'pending':True}
        if table is records:value=_record_tombstone(row,ctx,now,force)
        elif table is finding_observations:
            value=_base('observation',old,ctx,now,force)
            value.update(fingerprint=row['fingerprint'],component_sha256=hashlib.sha256(old['component'].encode()).hexdigest(),
                **{key:old[key] for key in ('rule_id','root_cause_sha256','source_sha256')})
        else:
            value=_base('review',old,ctx,now,force)
            value.update(finding_id=row['finding_id'],observation_id=row['observation_id'],
                decision=old['decision'],duplicate_finding_id=old['duplicate_finding_id'],
                rationale_sha256=hashlib.sha256(old['rationale'].encode()).hexdigest())
        if not is_redacted(value):raise ValueError('Canonical retained evidence audit required')
        # The global-first caller lock serializes cleanup with publication.
        # Compare the captured payload as well so a refreshed latest row is never cleared.
        if conn.dialect.name=='postgresql':
            from sqlalchemy.dialects.postgresql import JSONB
            unchanged=cast(table.c[column],JSONB)==old
        else:unchanged=table.c[column]==old
        if conn.execute(update(table).where(table.c.id==row['id'],unchanged)
                .values(**{column:value})).rowcount!=1:
            raise ValueError('Retained evidence changed during maintenance')
        changed+=1
    return {'redacted':changed,'pending':False}


def backup_bound(conn,*,now):
    """Independent same-snapshot check, including copies after raw redaction."""
    deadline=None;tables=set()
    _check_retrospective_identifiers(conn)
    # A marker alone never certifies that raw bytes were actually removed.
    for row in _stream(conn,select(snapshots.c.payload).where(snapshots.c.redacted_at.is_not(None))):
        if row['payload'] is not None:raise ValueError('Retained snapshot redaction is incomplete')
    for table,row,column,ctx in _copies(conn):
        payload=row[column]
        if type(payload) is dict and payload.get('version')==VERSION:
            _check_tombstone(payload,ctx);continue
        if ctx['expires_at']<=now or ctx['redacted_at'] is not None:
            raise ValueError('Retained source derived evidence requires redaction before backup')
        deadline=ctx['expires_at'] if deadline is None else min(deadline,ctx['expires_at'])
        tables.add(table.name)
    return {'expires_at':deadline,'retained_source_tables':len(tables)}
