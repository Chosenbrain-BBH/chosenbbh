"""Separately approved minimized retention of a durably received public source."""
from datetime import datetime, timezone
import re
import uuid
from sqlalchemy import select, update
from .accounts import AccessDenied, audit
from .advisory_metadata import digest
from .advisory_collection import AdvisoryCollection, _identity, _binding as collection_binding, _text
from .advisory_snapshots import binding, _project
from .dependency_advisories import _validated
from .database import (users, security_advisory_snapshots as snapshots,
    advisory_collection_requests as requests, advisory_collection_approvals as approvals,
    advisory_snapshot_sources as sources)
from .discovery_access import _now_ms
from .persistence import conflict_insert


def _source_binding(snapshot, request, approval):
    return digest({'snapshot_id':snapshot['id'], 'snapshot_binding_sha256':snapshot['binding_sha256'],
        'collection_request_id':request['id'], 'collection_approval_id':approval['id'],
        'collection_binding_sha256':approval['binding_sha256'], 'response_sha256':request['response_sha256'],
        'payload_sha256':request['payload_sha256'], 'retrieved_at':request['retrieved_at'],
        'advisory_id_sha256':request['advisory_id_sha256']})


def project_source(conn, snapshot):
    link = conn.execute(select(sources).where(sources.c.snapshot_id==snapshot['id'])).mappings().first()
    if not link: return dict(snapshot, retrieval_source=None)
    request = conn.execute(select(requests).where(requests.c.id==link['collection_request_id'])).mappings().first()
    approval = conn.execute(select(approvals).where(approvals.c.id==request['approval_id'])).mappings().first() if request else None
    if (not request or not approval or request['state']!='received'
            or request['owner_id']!=snapshot['owner_id'] or approval['owner_id']!=snapshot['owner_id']
            or not isinstance(approval['configuration'], dict)
            or approval['configuration'].get('program_id')!=snapshot['program_id']
            or collection_binding(approval)!=approval['binding_sha256']
            or request['response_sha256']!=snapshot['input_sha256']
            or request['payload_sha256']!=snapshot['payload_sha256']
            or not isinstance(request['retrieved_at'],str)
            or _source_binding(snapshot,request,approval)!=link['source_binding_sha256']):
        raise AccessDenied('Retained advisory source integrity unavailable')
    return dict(snapshot, retrieval_source={
        'version':'received-osv-public-id-source-v1', 'collection_request_id':request['id'],
        'collection_approval_id':approval['id'], 'response_sha256':request['response_sha256'],
        'retrieved_at':request['retrieved_at'], 'source_binding_sha256':link['source_binding_sha256'],
        'https_origin_verified':True, 'record_signature_verified':False,
        'source_freshness':'not_verified', 'collection_authority_granted_by_receipt':False})


def retain_received(engine, approver_id, *, owner_id, program_id, request_id, payload,
        request_key, policy_reference, expires_at, public_source_retention_approved, guard=None):
    service = AdvisoryCollection(engine)
    if (public_source_retention_approved is not True
            or not all(_text(value,maximum) for value,maximum in ((approver_id,36),(owner_id,36),
                (program_id,200),(request_id,36),(request_key,200),(policy_reference,2000)))
            or not isinstance(expires_at,datetime) or expires_at.tzinfo is None or expires_at.utcoffset() is None):
        raise ValueError('Separate reviewed received-source retention required')
    records = _validated(payload)
    if len(records)!=1: raise ValueError('One exact received advisory required')
    payload_hash = digest(payload)
    expires = int(expires_at.astimezone(timezone.utc).timestamp())
    with engine.begin() as conn:
        request = conn.execute(select(requests).where(requests.c.id==request_id,
            requests.c.owner_id==owner_id)).mappings().first()
        if not request: raise AccessDenied('Owned received source unavailable')
        approval = service._allowed(conn,owner_id,request['approval_id'],lock=True)
        if guard is not None: guard(conn)
        if not conn.execute(select(users.c.id).where(users.c.id==approver_id,
                users.c.role=='owner',users.c.active.is_(True)).with_for_update()).first():
            raise AccessDenied('Active retention approving owner required')
        conn.execute(update(requests).where(requests.c.id==request_id).values(state=requests.c.state))
        request = conn.execute(select(requests).where(requests.c.id==request_id)).mappings().one()
        now = _now_ms(conn)//1000
        if (request['state']!='received' or approval['configuration']['program_id']!=program_id.strip()
                or request['payload_sha256']!=payload_hash
                or request['advisory_id_sha256']!=_identity(records[0]['id'])
                or not isinstance(request['response_sha256'],str)
                or re.fullmatch('[0-9a-f]{64}',request['response_sha256']) is None
                or not isinstance(request['retrieved_at'],str)):
            raise AccessDenied('Exact received source commitments required')
        if not now < expires <= now+30*86400: raise ValueError('Bounded source retention deadline required')
        row = dict(id=str(uuid.uuid4()),owner_id=owner_id,approved_by=approver_id,
            program_id=program_id.strip(),request_key=request_key,policy_reference=policy_reference.strip(),
            input_sha256=request['response_sha256'],payload_sha256=payload_hash,payload=payload,
            active=True,created_at=now,expires_at=expires,redacted_at=None)
        row['binding_sha256']=binding(row)
        created = conn.execute(conflict_insert(conn,snapshots).values(**row)
            .on_conflict_do_nothing(index_elements=[snapshots.c.owner_id,snapshots.c.request_key])
            .returning(snapshots.c.id)).scalar_one_or_none()
        stored = conn.execute(select(snapshots).where(snapshots.c.owner_id==owner_id,
            snapshots.c.request_key==request_key)).mappings().one()
        if stored['binding_sha256']!=row['binding_sha256']: raise ValueError('Retention key changed')
        _project(stored)
        source_hash = _source_binding(stored,request,approval)
        conn.execute(conflict_insert(conn,sources).values(snapshot_id=stored['id'],
            collection_request_id=request_id,source_binding_sha256=source_hash)
            .on_conflict_do_nothing())
        link = conn.execute(select(sources).where(sources.c.snapshot_id==stored['id'])).mappings().first()
        if not link or link['collection_request_id']!=request_id or link['source_binding_sha256']!=source_hash:
            raise AccessDenied('Received source already bound or incompatible')
        project_source(conn,_project(stored))
        if created: audit(conn,approver_id,'received_advisory_snapshot_retained',stored['id'])
        return stored['id']
