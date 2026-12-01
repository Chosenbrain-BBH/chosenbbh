"""Owner-scoped imported-source reconciliation reviews, never verified income."""
import json
import uuid
from sqlalchemy import select, insert, update, or_
from .accounts import AccessDenied, audit
from .database import financial_reconciliations as rows, users
from .discovery_access import _digest, _key, _now_ms
from .financial_reconciliation import reconcile, bounded_totals
from .migrations import require_current

BINDING=('id','owner_id','request_key','input_sha256','payload_sha256','created_at','expires_at')


def review_term_issues(*,request_key,retention_seconds,retention_approved):
    """Shared value-free validation of local import terms, not authorization."""
    issues=[]
    try:_key(request_key)
    except ValueError:issues.append({'field':'request_key','code':'valid_request_key_required'})
    if type(retention_seconds) is not int or not 60<=retention_seconds<=86400:
        issues.append({'field':'retention_seconds','code':'bounded_retention_required'})
    if retention_approved is not True:
        issues.append({'field':'retention_approved','code':'retention_review_required'})
    return issues


def prepare_review(*,request_key,payouts,statement_credits,expenses,
        expense_coverage_complete=False,retention_seconds=3600,
        retention_approved=False):
    """Validate a proposed import without database access or owner authorization."""
    if review_term_issues(request_key=request_key,retention_seconds=retention_seconds,
            retention_approved=retention_approved):
        raise ValueError('Explicit bounded reconciliation retention required')
    inputs=dict(payouts=payouts,statement_credits=statement_credits,expenses=expenses,
        expense_coverage_complete=expense_coverage_complete)
    payload=reconcile(**inputs)
    if len(json.dumps(payload,separators=(',',':')).encode())>524288:
        raise ValueError('Reconciliation projection exceeds storage bound')
    input_hash=_digest(dict(inputs,retention_seconds=retention_seconds,retention_approved=True))
    return input_hash,payload


def hold_after_restore(conn):
    """Discard copied financial projections inside the global restore transaction."""
    now=_now_ms(conn)//1000
    return conn.execute(update(rows).where(rows.c.redacted_at.is_(None))
        .values(payload={},redacted_at=now)).rowcount


class ReconciliationStore:
    def __init__(self,engine):self.engine=engine

    def _actor(self,conn,actor,lock=False):
        query=select(users.c.id).where(users.c.id==actor['id'],users.c.active.is_(True),
            users.c.role==actor['role'],users.c.role=='owner')
        if lock:query=query.with_for_update()
        if not conn.execute(query).first():raise AccessDenied('Owned financial reconciliation required')

    def _view(self,row,now):
        if (_digest({key:row[key] for key in BINDING})!=row['binding_sha256']
                or (row['redacted_at'] is None and _digest(row['payload'])!=row['payload_sha256'])
                or (row['redacted_at'] is not None and row['payload']!={})):
            raise AccessDenied('Reconciliation commitment differs')
        available=row['redacted_at'] is None and row['expires_at']>now
        return {'id':row['id'],'created_at':row['created_at'],'expires_at':row['expires_at'],
            'input_sha256':row['input_sha256'],'payload_sha256':row['payload_sha256'],
            'review_available':available,'review':row['payload'] if available else {},
            'verified_receipts':None,'net_realized_profit':None}

    def record(self,actor,*,request_key,payouts,statement_credits,expenses,
            expense_coverage_complete=False,retention_seconds=3600,
            retention_approved=False):
        require_current(self.engine)
        input_hash,payload=prepare_review(request_key=request_key,payouts=payouts,
            statement_credits=statement_credits,expenses=expenses,
            expense_coverage_complete=expense_coverage_complete,
            retention_seconds=retention_seconds,retention_approved=retention_approved)
        with self.engine.begin() as conn:
            self._actor(conn,actor,lock=True);now=_now_ms(conn)//1000
            prior=conn.execute(select(rows).where(rows.c.owner_id==actor['id'],
                rows.c.request_key==request_key)).mappings().first()
            if prior:
                result=self._view(prior,now)
                if prior['input_sha256']!=input_hash:raise ValueError('Reconciliation replay changed')
                return result
            row=dict(id=str(uuid.uuid4()),owner_id=actor['id'],request_key=request_key,
                input_sha256=input_hash,payload=payload,payload_sha256=_digest(payload),
                created_at=now,expires_at=now+retention_seconds,redacted_at=None)
            row['binding_sha256']=_digest({key:row[key] for key in BINDING})
            conn.execute(insert(rows).values(**row))
            audit(conn,actor['id'],'imported_financial_reconciliation_recorded',row['id'])
            return self._view(row,now)

    def history(self,actor,limit=20,*,summary_only=False):
        require_current(self.engine)
        if (type(limit) is not int or not 1<=limit<=100 or type(summary_only) is not bool):
            raise ValueError('Bounded review history required')
        with self.engine.connect() as conn:
            self._actor(conn,actor);now=_now_ms(conn)//1000
            result=[self._view(row,now) for row in conn.execute(select(rows).where(
                rows.c.owner_id==actor['id']).order_by(rows.c.created_at.desc(),rows.c.id).limit(limit)).mappings()]
            self._actor(conn,actor)
            if summary_only:
                for item in result:
                    review=item['review']
                    if review:
                        item['review']={key:value for key,value in review.items() if key!='matches'}
                        item['review']['matched_transfer_count']=len(review['matches'])
                        item['review']['currency_totals']=bounded_totals(review['currency_totals'])
            return result

    def expire(self,limit=100,*,owner_ids=None):
        require_current(self.engine)
        if type(limit) is not int or not 1<=limit<=1000:raise ValueError('Bounded cleanup required')
        if owner_ids is not None and (type(owner_ids) not in (list,tuple) or not 1<=len(owner_ids)<=100
                or any(type(v) is not str or str(uuid.UUID(v))!=v for v in owner_ids)
                or len(set(owner_ids))!=len(owner_ids)):
            raise ValueError('Bounded canonical cleanup owners required')
        with self.engine.begin() as conn:
            now=_now_ms(conn)//1000
            active=select(users.c.id).where(users.c.active.is_(True),users.c.role=='owner')
            ids=list(conn.execute(select(rows.c.id).where(rows.c.redacted_at.is_(None),
                True if owner_ids is None else rows.c.owner_id.in_(owner_ids),
                or_(rows.c.expires_at<=now,rows.c.owner_id.not_in(active)))
                .order_by(rows.c.expires_at,rows.c.id).limit(limit)).scalars())
            if ids:conn.execute(update(rows).where(rows.c.id.in_(ids)).values(payload={},redacted_at=now))
            return len(ids)
