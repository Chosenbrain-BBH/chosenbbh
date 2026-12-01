"""Durable selected-public-ID authority and conservative acquisition accounting."""
from datetime import datetime, timezone
import hashlib
import re
import uuid
from sqlalchemy import select, update, insert
from .accounts import AccessDenied, audit
from .advisory_metadata import ID, digest
from .advisory_transport import AdvisoryReader
from .database import (users, operation_controls, system_controls,
    advisory_collection_approvals as approvals, advisory_collection_limits as limits,
    advisory_collection_requests as requests)
from .discovery_access import _now_ms
from .migrations import require_current
from .persistence import conflict_insert


def _text(value, maximum):
    return isinstance(value, str) and 1 <= len(value.strip()) <= maximum and '\x00' not in value


def _identity(identifier):
    if not isinstance(identifier, str) or re.fullmatch(ID, identifier) is None:
        raise ValueError('Exact supported public advisory ID required')
    return hashlib.sha256(identifier.encode()).hexdigest()


def _binding(row):
    return digest({key: row[key] for key in ('owner_id', 'approved_by', 'configuration', 'expires_at')})


class AdvisoryCollection:
    def __init__(self, engine):
        self.engine = engine
        require_current(engine)

    def approve(self, approver_id, *, owner_id, program_id, identifiers, policy_reference,
            expires_at, daily_request_limit, audit_metadata_retention_approved, request_key, include_npm=False):
        if type(include_npm) is not bool:
            raise ValueError('Explicit npm metadata choice required')
        if (not all(_text(value, size) for value, size in ((owner_id,36),(approver_id,36),
                (program_id,200),(policy_reference,2000),(request_key,200)))
                or not isinstance(identifiers, list) or not 1 <= len(identifiers) <= 100
                or type(daily_request_limit) is not int or not 1 <= daily_request_limit <= 100
                or audit_metadata_retention_approved is not True or not isinstance(expires_at, datetime)
                or expires_at.tzinfo is None or expires_at.utcoffset() is None):
            raise ValueError('Exact reviewed advisory collection approval required')
        hashes = sorted(_identity(value) for value in identifiers)
        if len(set(hashes)) != len(hashes): raise ValueError('Unique public advisory IDs required')
        expires = int(expires_at.astimezone(timezone.utc).timestamp())
        row = dict(id=str(uuid.uuid4()), owner_id=owner_id, approved_by=approver_id,
            request_key=request_key, expires_at=expires, active=True, configuration={
                'version':1, 'program_id':program_id.strip(), 'policy_reference':policy_reference.strip(),
                'advisory_id_sha256':hashes, 'daily_request_limit':daily_request_limit,
                'audit_metadata_retention_approved':True})
        row['binding_sha256'] = _binding(row)
        if include_npm:
            row['configuration'].update(version=2,include_npm=True)
            row['binding_sha256'] = _binding(row)
        with self.engine.begin() as conn:
            conn.execute(update(system_controls).where(system_controls.c.id=='global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            now = _now_ms(conn)//1000
            if not now < expires <= now+30*86400: raise ValueError('Bounded approval deadline required')
            self._accounts(conn, row, lock=True)
            conn.execute(conflict_insert(conn, operation_controls).values(owner_id=owner_id,
                paused=False, daily_run_limit=10).on_conflict_do_nothing(index_elements=[operation_controls.c.owner_id]))
            created = conn.execute(conflict_insert(conn, approvals).values(**row)
                .on_conflict_do_nothing(index_elements=[approvals.c.owner_id, approvals.c.request_key])
                .returning(approvals.c.id)).scalar_one_or_none()
            stored = conn.execute(select(approvals).where(approvals.c.owner_id==owner_id,
                approvals.c.request_key==request_key)).mappings().one()
            if stored['binding_sha256'] != row['binding_sha256']: raise ValueError('Approval key changed')
            if _binding(stored) != stored['binding_sha256']: raise AccessDenied('Approval integrity unavailable')
            if created: audit(conn, approver_id, 'advisory_collection_approved', stored['id'])
            return stored['id']

    @staticmethod
    def _accounts(conn, row, *, lock):
        for identifier, roles in sorted({row['owner_id']:('owner','researcher'), row['approved_by']:('owner',)}.items()):
            query = select(users.c.id).where(users.c.id==identifier, users.c.active.is_(True), users.c.role.in_(roles))
            if lock: query = query.with_for_update()
            if not conn.execute(query).first(): raise AccessDenied('Active approving and research accounts required')

    @classmethod
    def _allowed(cls, conn, owner_id, approval_id, *, lock=False):
        if lock:
            stopped = conn.execute(update(system_controls).where(system_controls.c.id=='global',
                system_controls.c.emergency_stopped.is_(False)).values(emergency_stopped=False)).rowcount != 1
            paused = conn.execute(update(operation_controls).where(operation_controls.c.owner_id==owner_id,
                operation_controls.c.paused.is_(False)).values(paused=False)).rowcount != 1
        else:
            stopped = not conn.execute(select(system_controls.c.id).where(system_controls.c.id=='global',
                system_controls.c.emergency_stopped.is_(False))).first()
            paused = not conn.execute(select(operation_controls.c.owner_id).where(operation_controls.c.owner_id==owner_id,
                operation_controls.c.paused.is_(False))).first()
        if stopped or paused: raise AccessDenied('Advisory collection is stopped or paused')
        query = select(approvals).where(approvals.c.id==approval_id, approvals.c.owner_id==owner_id)
        row = conn.execute(query).mappings().first()
        if not row: raise AccessDenied('Private collection approval unavailable')
        cls._accounts(conn, row, lock=lock)
        if lock:
            conn.execute(update(approvals).where(approvals.c.id==approval_id).values(active=approvals.c.active))
            row = conn.execute(query).mappings().one()
        if not row['active'] or row['expires_at'] <= _now_ms(conn)//1000 or _binding(row)!=row['binding_sha256']:
            raise AccessDenied('Current collection approval unavailable')
        config=row['configuration']
        if (not isinstance(config,dict) or type(config.get('version')) is not int or config['version'] not in (1,2)
                or ('include_npm' in config if config['version']==1 else config.get('include_npm') is not True)):
            raise AccessDenied('Advisory ecosystem scope unavailable')
        return row

    def reserve(self, owner_id, approval_id, identifier, request_key, *, guard=None):
        identity = _identity(identifier)
        if not _text(request_key,200): raise ValueError('Bounded collection request key required')
        with self.engine.begin() as conn:
            row = self._allowed(conn, owner_id, approval_id, lock=True)
            if guard is not None: guard(conn)
            if identity not in row['configuration']['advisory_id_sha256']: raise AccessDenied('Public ID not approved')
            now = _now_ms(conn)
            conn.execute(conflict_insert(conn, limits).values(owner_id=owner_id, day=now//86400000,
                used=0, next_at=0).on_conflict_do_nothing(index_elements=[limits.c.owner_id]))
            state = conn.execute(select(limits).where(limits.c.owner_id==owner_id)).mappings().one()
            if (type(state['used']) is not int or not 0 <= state['used'] <= 100
                    or type(state['next_at']) is not int or state['next_at'] < 0
                    or state['day'] > now//86400000):
                raise AccessDenied('Advisory request accounting unavailable')
            used = state['used'] if state['day']==now//86400000 else 0
            if now < state['next_at'] or used >= row['configuration']['daily_request_limit']:
                raise AccessDenied('Advisory account request limit reached')
            if conn.execute(select(requests.c.id).where(requests.c.owner_id==owner_id,
                    requests.c.request_key==request_key)).first(): raise AccessDenied('Request already reserved')
            identifier = str(uuid.uuid4())
            conn.execute(insert(requests).values(id=identifier, owner_id=owner_id, approval_id=approval_id,
                request_key=request_key, advisory_id_sha256=identity, created_at=now//1000, state='reserved'))
            conn.execute(update(limits).where(limits.c.owner_id==owner_id)
                .values(day=now//86400000, used=used+1, next_at=now+2000))
            return identifier

    def collect_once(self, owner_id, approval_id, identifier, request_key, *, guard=None):
        with self.engine.connect() as conn:
            policy=self._allowed(conn,owner_id,approval_id)
            include_npm=policy['configuration'].get('include_npm',False)
        reserved = []
        def check():
            with self.engine.connect() as conn:
                self._allowed(conn, owner_id, approval_id)
                if guard is not None: guard(conn)
        def reserve(request):
            reserved.append(self.reserve(owner_id, approval_id, request.identifier, request_key, guard=guard))
        try:
            result = AdvisoryReader(checkpoint=check, before_request=reserve, request_limit=1,include_npm=include_npm).get(identifier)
            with self.engine.begin() as conn:
                self._allowed(conn, owner_id, approval_id, lock=True)
                if guard is not None: guard(conn)
                if conn.execute(update(requests).where(requests.c.id==reserved[0], requests.c.state=='reserved')
                        .values(state='received', response_sha256=result['receipt']['response_sha256'],
                            retrieved_at=result['receipt']['retrieved_at'],
                            payload_sha256=digest(result['payload']))).rowcount != 1:
                    raise AccessDenied('Collection receipt unavailable')
            return dict(result, collection_request_id=reserved[0], collection_approval_id=approval_id)
        except BaseException:
            if reserved:
                with self.engine.begin() as conn:
                    conn.execute(update(requests).where(requests.c.id==reserved[0], requests.c.state=='reserved')
                        .values(state='incomplete'))
            raise

    def revoke(self, approver_id, identifier):
        with self.engine.begin() as conn:
            row = conn.execute(select(approvals).where(approvals.c.id==identifier,
                approvals.c.approved_by==approver_id)).mappings().first()
            if not row: raise AccessDenied('Private collection approval unavailable')
            if not conn.execute(select(users.c.id).where(users.c.id==approver_id,
                    users.c.active.is_(True),users.c.role=='owner').with_for_update()).first():
                raise AccessDenied('Active original approving owner required')
            conn.execute(update(approvals).where(approvals.c.id==identifier).values(active=False))
            audit(conn, approver_id, 'advisory_collection_revoked', identifier)


def hold_after_restore(conn):
    conn.execute(update(approvals).values(active=False))
    conn.execute(update(requests).where(requests.c.state=='reserved').values(state='incomplete'))
