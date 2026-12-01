"""Operator-signed historical runtime observations, never release permission."""
import hashlib
import uuid
from sqlalchemy import insert, select
from .accounts import AccessDenied, audit
from .database import records, users
from .discovery_access import _now_ms
from .release_attestations import canonical
from .software_baseline import verify

KIND = 'runtime_observation'


def projection(document, public_key, *, now):
    """Verify at observation time, preserving history after freshness expires.

    The pinned key is supplied by trusted configuration, never by the document.
    This does not establish that the observed container is still running.
    """
    try:
        payload = document['payload']
        issued = payload['issued_at']
        if type(now) is not int or type(issued) is not int or not 0 <= issued <= now:
            raise ValueError()
        manifest = verify(document, public_key, image=payload['image'],
            revision=payload['source_manifest']['revision'], now=issued)
    except (KeyError, TypeError, ValueError):
        raise ValueError('Authenticated historical runtime observation required') from None
    return {'observation_sha256': hashlib.sha256(canonical(document)).hexdigest(),
        'observed_at': issued, 'image': payload['image'], 'revision': manifest['revision'],
        'origin': 'operator_runtime_observer', 'current_runtime_verified': False,
        'ai_improvement_verified': False, 'deployment_authorized': False}


class RuntimeObservationHistory:
    def __init__(self, engine, public_key):
        if type(public_key) is not bytes or len(public_key) != 32:
            raise ValueError('Pinned runtime observer public key required')
        self.engine, self.public_key = engine, public_key

    def _actor(self, conn, actor, *, lock=False):
        query = select(users.c.id).where(users.c.id == actor['id'],
            users.c.active.is_(True), users.c.role == 'owner', actor['role'] == 'owner')
        if lock:
            query = query.with_for_update()
        if not conn.execute(query).first():
            raise AccessDenied('Active owner runtime history required')

    def record(self, actor, document):
        with self.engine.begin() as conn:
            self._actor(conn, actor, lock=True)
            now = _now_ms(conn) // 1000
            view = projection(document, self.public_key, now=now)
            # Publication requires a fresh observer receipt; reads preserve history.
            if now >= document['payload']['expires_at']:
                raise ValueError('Fresh runtime observation required for publication')
            reference = view['observation_sha256']
            prior = conn.execute(select(records).where(records.c.owner_id == actor['id'],
                records.c.kind == KIND, records.c.program_id == reference)).mappings().first()
            if prior:
                if canonical(prior['payload']) != canonical(document):
                    raise ValueError('Runtime observation replay differs')
                return dict(view, record_id=prior['id'])
            record_id = str(uuid.uuid4())
            conn.execute(insert(records).values(id=record_id, owner_id=actor['id'],
                program_id=reference, kind=KIND, payload=document, created_at=now))
            audit(conn, actor['id'], 'operator_runtime_observation_recorded', record_id)
            return dict(view, record_id=record_id)

    def history(self, actor):
        with self.engine.connect() as conn:
            self._actor(conn, actor)
            now = _now_ms(conn) // 1000
            rows = list(conn.execute(select(records).where(records.c.owner_id == actor['id'],
                records.c.kind == KIND).order_by(records.c.created_at.desc(), records.c.id.desc())
                .limit(11)).mappings())
            items, held = [], 0
            for row in rows[:10]:
                try:
                    view = projection(row['payload'], self.public_key, now=now)
                    if (view['observation_sha256'] != row['program_id']
                            or not view['observed_at'] <= row['created_at'] < row['payload']['payload']['expires_at']):
                        raise ValueError()
                    items.append(dict(view, record_id=row['id']))
                except (ValueError, KeyError, TypeError):
                    held += 1
            return {'status': 'authenticated_history', 'observations': items,
                'held_observations': held, 'truncated': len(rows) > 10}
