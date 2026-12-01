"""Explicit internal owner setup requests; no credentials or platform authority."""
import time
import uuid
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from .accounts import AccessDenied, audit
from .database import records, users

PLATFORMS = {'hackerone': 'HackerOne', 'intigriti': 'Intigriti', 'bugcrowd': 'Bugcrowd', 'yeswehack': 'YesWeHack'}


def request_setup(engine, owner_id, platform):
    if platform not in PLATFORMS:
        raise ValueError('Implemented platform reader required')
    identifier = str(uuid.uuid5(uuid.NAMESPACE_URL, 'chosenbbh-platform-setup-v1:'+owner_id+':'+platform))
    label = PLATFORMS[platform]
    payload = {'action_type': 'platform_setup', 'status': 'open', 'platform': platform,
        'title': label + ' account setup',
        'required_action': 'Create or sign in to your '+label+' account, then tell the person helping with setup that you are signed in. Keep your password and access tokens private.',
        'why': 'Your account is needed to connect the programs you are allowed to access.',
        'how_to_proceed': 'Open '+label+' in Safari and complete any account steps there. After sign-in, we will arrange a protected connection and ask you to approve reading program information. Signing in does not start research.',
        'cost': 'Local setup has no charge; no paid service is activated.',
        'blocker': 'Live account discovery remains unavailable until setup and explicit read approval are verified.',
        'continuation': 'Local research, report review and app development can continue.',
        'activation_performed': False}
    with engine.begin() as conn:
        conn.execute(update(users).where(users.c.id == owner_id).values(active=users.c.active))
        owner = conn.execute(select(users.c.id).where(users.c.id == owner_id,
            users.c.role == 'owner', users.c.active.is_(True))).first()
        if owner is None:
            raise AccessDenied('Active owner required for platform setup')
        insert = pg_insert if engine.dialect.name == 'postgresql' else sqlite_insert
        added = conn.execute(insert(records).values(id=identifier, owner_id=owner_id,
            program_id='platform-setup:'+platform, kind='action', payload=payload,
            created_at=int(time.time())).on_conflict_do_nothing(index_elements=[records.c.id])
            .returning(records.c.id)).scalar_one_or_none()
        if added is not None:
            audit(conn, owner_id, 'platform_setup_requested', identifier)
    return identifier


def set_setup_status(engine, actor, identifier, status):
    """Owner inbox preference only; never grants platform access."""
    if status not in ('open', 'deferred'):
        raise ValueError('Setup may only be resumed or deferred')
    if actor.get('role') != 'owner':
        raise AccessDenied('Owned setup request required')
    with engine.begin() as conn:
        owner_id = actor.get('id')
        conn.execute(update(users).where(users.c.id == owner_id).values(active=users.c.active))
        if not conn.execute(select(users.c.id).where(users.c.id == owner_id,
                users.c.active.is_(True), users.c.role == 'owner')).first():
            raise AccessDenied('Active owner required')
        conn.execute(update(records).where(records.c.id == identifier,
            records.c.owner_id == owner_id).values(created_at=records.c.created_at))
        row = conn.execute(select(records).where(records.c.id == identifier,
            records.c.owner_id == owner_id, records.c.kind == 'action')).mappings().first()
        if (not row or type(row['payload']) is not dict
                or row['payload'].get('action_type') != 'platform_setup'
                or row['payload'].get('platform') not in PLATFORMS
                or row['program_id'] != 'platform-setup:'+row['payload']['platform']
                or row['payload'].get('status') not in ('open', 'deferred')):
            raise AccessDenied('Owned setup request unavailable')
        payload = dict(row['payload'])
        if payload['status'] != status:
            payload.update(status=status, status_changed_at=int(time.time()))
            conn.execute(update(records).where(records.c.id == identifier).values(payload=payload))
            audit(conn, owner_id, 'platform_setup_'+status, identifier)
    return {'id': identifier, 'status': status, 'activation_performed': False}
