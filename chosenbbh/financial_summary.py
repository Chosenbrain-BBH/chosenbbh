"""Retained source summaries; never bank receipts, reconciled income or profit."""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import users, discovery_approvals as approvals
from .discovery_access import _digest, _now_ms
from .financial_observations import FinancialObservations


def summarize(engine, actor):
    sources=FinancialObservations(engine)
    selected={}
    retained=[]
    with engine.connect() as conn:
        scanned=0
        for row in sources._retained(conn,actor,101):
            scanned+=1
            if scanned>100:
                break
            retained.append(sources._publication_reference(row))
            approval=conn.execute(select(approvals).where(approvals.c.id==row['approval_id'])).mappings().one()
            config=approval['configuration']
            scope=_digest({'owner_id':actor['id'],'platform':'hackerone',
                'account_reference':config['account_reference'],
                'credential_identifier_sha256':config['credential_identifier_sha256']})
            resource=row['payload']['resource'];key=(scope,resource)
            if key in selected:
                existing=selected[key]
                if row['recorded_at']==existing['recorded_at'] and row['payload_sha256']!=existing['source_payload_sha256']:
                    existing['latest_collection_ambiguous']=True
                    existing['observed_sent_payout_usd_microunits']=None
                    existing['object_count']=None
                    existing['observed_sent_payout_count']=None
                    existing['unclassified_payout_count']=None
                    existing['unknown_currency_earning_count']=None
                continue
            objects=row['payload']['objects']
            sent=[o for o in objects if resource=='payouts' and o['platform_status']=='sent']
            usable=(row['payload']['stable_object_identities_complete'] is True
                and all(type(o['amount_microunits']) is int and o['amount_microunits']>=0 for o in sent))
            total=sum(o['amount_microunits'] for o in sent) if resource=='payouts' and usable else None
            if total is not None and total>10**18:total=None
            selected[key]={'platform':'hackerone','account_scope_reference':scope,
                'resource':resource,'run_id':row['run_id'],'recorded_at':row['recorded_at'],
                'expires_at':row['expires_at'],'object_count':len(objects),
                'stable_identities_complete':row['payload']['stable_object_identities_complete'],
                'observed_sent_payout_count':len(sent) if resource=='payouts' else None,
                'observed_sent_payout_usd_microunits':total,
                'unclassified_payout_count':len(objects)-len(sent) if resource=='payouts' else None,
                'unknown_currency_earning_count':len(objects) if resource=='earnings' else None,
                'transport_receipts_verified':True,'account_history_complete_verified':False,
                'account_identity_independently_verified':False,'bank_receipt_verified':False,
                'approval_id':row['approval_id'],'source_payload_sha256':row['payload_sha256'],
                'latest_collection_ambiguous':False}
        now=_now_ms(conn)//1000
        if not conn.execute(select(users.c.id).where(users.c.id==actor['id'],users.c.role==actor['role'],
                users.c.active.is_(True),users.c.role.in_(['owner','researcher']))).first():
            raise AccessDenied('Financial summary account unavailable')
        identifiers={r['approval_id'] for r in selected.values()}
        current=list(conn.execute(select(approvals.c.id).join(users,users.c.id==approvals.c.approved_by).where(
            approvals.c.id.in_(identifiers),approvals.c.owner_id==actor['id'],approvals.c.active.is_(True),
            approvals.c.expires_at>now,users.c.active.is_(True),users.c.role=='owner')).scalars())
        if set(current)!=identifiers or any(r['expires_at']<=now for r in selected.values()):
            raise AccessDenied('Financial summary source expired or revoked')
        now=sources._require_current_collections(conn,actor,retained)
    rows=[]
    for key,row in sorted(selected.items()):
        # The unseen tail can contain a conflicting latest-timestamp collection.
        # A bounded source sample cannot establish even a per-source amount then.
        if scanned>100:
            row['observed_sent_payout_usd_microunits']=None
        rows.append({k:v for k,v in row.items() if k!='approval_id'})
    return {'version':'retained-financial-source-summary-v1','observed_at':now,
        'sources':rows,'selection':'latest_retained_collection_per_account_scope_and_resource',
        'source_history_truncated':scanned>100,'currency_conversion_performed':False,
        'confirmed_awards':None,'pending_payments':None,'verified_receipts':None,
        'net_realized_profit':None,'financial_ledger_posting_authorized':False,
        'scope':'retained_source_observations_not_complete_account_history',
        'external_requests_performed':False}
