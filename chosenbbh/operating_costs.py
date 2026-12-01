"""Bounded program ledger observations, not invoices, full operating costs or profit."""
import time
from sqlalchemy import select
from .database import spending_budgets as budgets,spending_reservations as reservations


def snapshot(conn,owner_id,program_id,limit=200):
    if type(limit) is not int or not 1<=limit<=200:
        raise ValueError('Bounded cost projection required')
    rows=conn.execute(select(reservations.c.state,reservations.c.maximum_microunits,
        reservations.c.actual_microunits,reservations.c.receipt_reference,
        reservations.c.created_at,budgets.c.currency).join(budgets,
        budgets.c.id==reservations.c.budget_id).where(budgets.c.owner_id==owner_id,
        budgets.c.program_id==program_id).order_by(reservations.c.created_at.desc(),
        reservations.c.id).limit(limit+1)).mappings().all()
    now=int(time.time());counts={key:0 for key in ('reserved','started','settled','cancelled')}
    total=reserved=started=overruns=excluded=0
    for row in rows[:limit]:
        state=row['state'];maximum=row['maximum_microunits'];actual=row['actual_microunits'];receipt=row['receipt_reference']
        valid=(row['currency']=='USD' and state in counts and type(maximum) is int and 1<=maximum<=10**12
            and type(row['created_at']) is int and 0<=row['created_at']<=now)
        if state=='settled':
            valid=valid and type(actual) is int and 0<=actual<=10**12 and type(receipt) is str and 1<=len(receipt.strip())<=2000
        else:
            valid=valid and actual is None and receipt is None
        if not valid:excluded+=1;continue
        counts[state]+=1
        if state=='settled':total+=actual;overruns+=int(actual>maximum)
        elif state=='reserved':reserved+=maximum
        elif state=='started':started+=maximum
    complete=len(rows)<=limit and excluded==0
    return {'version':'program-spending-observations-v1','unit':'USD_microunits',
        'scope':'owned_program_reservation_ledger_not_all_operating_expenses',
        'sampled_reservations':min(len(rows),limit),'history_truncated':len(rows)>limit,
        'integrity_exclusions':excluded,'state_counts':counts,'projection_complete':complete,
        'recorded_settled_microunits':total if complete else None,
        'reserved_unstarted_maximum_microunits':reserved if complete else None,
        'started_unsettled_maximum_microunits':started if complete else None,
        'recorded_overrun_count':overruns if complete else None,
        'cost_verification':'provider_reported_or_usage_rated_not_invoice_reconciled',
        'invoice_reconciled_operating_costs':None,'total_operating_costs':None,
        'verified_receipts':None,'net_realized_profit':None,'atomic_snapshot_verified':False,
        'external_requests_performed':False}
