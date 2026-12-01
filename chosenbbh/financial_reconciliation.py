"""Exact reconciliation of bounded normalized inputs; no source-authenticity claim.

References are opaque SHA256 identities from private source adapters. Matching
imported statement rows does not independently authenticate a bank statement.
"""
import re
import hashlib
from collections import defaultdict



# Matches the native app's exact supported integer range, below signed64 overflow.
MAX_TOTAL_AMOUNT = 9 * 10**18


def _paid_expense_validation(invoice):
    """One validator for normalization and value-free check diagnostics."""
    fields = ('provider', 'invoice_id', 'account_sha256', 'evidence_sha256',
        'status', 'currency', 'currency_verified', 'paid_total_decimal',
        'project_allocation_decimal', 'allocation_reviewed')
    issues = []
    def issue(field, code):
        issues.append({'field': field, 'code': code})
    if type(invoice) is not dict:
        return [{'field': '', 'code': 'invoice_object_required'}], {}
    for field in fields:
        if field not in invoice:
            issue(field, 'required')
    if set(invoice) - set(fields):
        issue('', 'unexpected_fields')
    if 'status' in invoice and invoice['status'] != 'paid':
        issue('status', 'paid_status_required')
    for key in ('currency_verified', 'allocation_reviewed'):
        if key in invoice and invoice[key] is not True:
            issue(key, 'review_required')
    for key in ('provider', 'invoice_id'):
        if key not in invoice:
            continue
        value = invoice[key]
        if (type(value) is not str or not 1 <= len(value) <= 128
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]*', value)):
            issue(key, 'canonical_identifier_required')
        elif key == 'provider' and value != value.lower():
            issue(key, 'lowercase_provider_required')
    for key in ('account_sha256', 'evidence_sha256'):
        if key in invoice and (type(invoice[key]) is not str
                or not re.fullmatch('[0-9a-f]{64}', invoice[key])):
            issue(key, 'private_commitment_required')
    if 'currency' in invoice and (type(invoice['currency']) is not str
            or not re.fullmatch('[A-Z]{3}', invoice['currency'])):
        issue('currency', 'explicit_currency_required')
    amounts = {}
    for key in ('paid_total_decimal', 'project_allocation_decimal'):
        if key not in invoice:
            continue
        value = invoice[key]
        if type(value) is not str or not re.fullmatch(r'(0|[1-9][0-9]{0,12})(\.[0-9]{1,6})?', value):
            issue(key, 'exact_bounded_decimal_required')
            continue
        whole, _, fraction = value.partition('.')
        amount = int(whole) * 1_000_000 + int(fraction.ljust(6, '0'))
        if amount > 10**18:
            issue(key, 'amount_bound_exceeded')
        else:
            amounts[key] = amount
    if len(amounts) == 2 and amounts['project_allocation_decimal'] > amounts['paid_total_decimal']:
        issue('project_allocation_decimal', 'allocation_exceeds_paid_total')
    return issues, amounts


def paid_expense_issues(invoice):
    """Return only fixed field names/codes; never echo private values or keys."""
    return _paid_expense_validation(invoice)[0]


def normalize_paid_expense(invoice):
    """Normalize reviewed input without authenticating its source or allocation.

    Identity depends on account/provider/invoice, never amount or evidence;
    conflicting revisions therefore remain detectable by reconciliation.
    """
    issues, amounts = _paid_expense_validation(invoice)
    if issues:
        raise ValueError('Exact reviewed paid invoice required')
    identity = '\0'.join(('paid-expense-v1', invoice['provider'], invoice['invoice_id']))
    return {'identity_sha256': hashlib.sha256(identity.encode('ascii')).hexdigest(),
        'account_sha256': invoice['account_sha256'], 'currency': invoice['currency'],
        'amount_microunits': amounts['project_allocation_decimal'], 'evidence_sha256': invoice['evidence_sha256']}


def bounded_totals(totals):
    """Presentation-only holds; never mutate authenticated historical payloads."""
    result = []
    keys = ('statement_matched_microunits', 'recorded_expense_microunits',
        'review_balance_microunits')
    for total in totals:
        row = dict(total)
        values = [row[key] for key in keys]
        if any(value is not None and type(value) is not int for value in values):
            raise ValueError('Exact reconciliation integer totals required')
        overflow = any(value is not None and abs(value) > MAX_TOTAL_AMOUNT for value in values)
        if overflow:
            row.update({key: None for key in keys})
        row['amount_bound_exceeded'] = overflow or row.get('amount_bound_exceeded') is True
        result.append(row)
    return result


def _rows(rows, kind):
    if type(rows) is not list or len(rows)>1000:
        raise ValueError('Bounded reconciliation rows required')
    unique={};conflicts=set();duplicates=0
    keys={'identity_sha256','account_sha256','currency','amount_microunits','evidence_sha256'}
    if kind!='expense':keys.add('transfer_sha256')
    for row in rows:
        if type(row) is not dict or set(row)!=keys:
            raise ValueError('Exact normalized reconciliation row required')
        for key in keys-{'currency','amount_microunits'}:
            if type(row[key]) is not str or not re.fullmatch('[0-9a-f]{64}',row[key]):
                raise ValueError('Private source commitments required')
        if (type(row['currency']) is not str or not re.fullmatch('[A-Z]{3}',row['currency'])
                or type(row['amount_microunits']) is not int or not 0<=row['amount_microunits']<=10**18):
            raise ValueError('Exact nonnegative currency amount required')
        key=(row['account_sha256'],row['identity_sha256'])
        if key in unique:
            duplicates+=1
            if unique[key]!=row:conflicts.add(key)
        else:unique[key]=dict(row)
    return [row for key,row in unique.items() if key not in conflicts],len(conflicts),duplicates


def reconcile(*, payouts, statement_credits, expenses, expense_coverage_complete=False):
    if type(expense_coverage_complete) is not bool:
        raise ValueError('Explicit expense coverage required')
    payouts,pc,pd=_rows(payouts,'payout')
    credits,bc,bd=_rows(statement_credits,'credit')
    expenses,ec,ed=_rows(expenses,'expense')
    grouped_p=defaultdict(list);grouped_b=defaultdict(list)
    for row in payouts:grouped_p[(row['account_sha256'],row['transfer_sha256'])].append(row)
    for row in credits:grouped_b[(row['account_sha256'],row['transfer_sha256'])].append(row)
    matched=defaultdict(int);costs=defaultdict(int);matches=[];held=0;used=set()
    for key,rows in sorted(grouped_p.items()):
        bank=grouped_b.get(key,[])
        if len(rows)!=1 or len(bank)!=1:
            held+=len(rows);continue
        p,b=rows[0],bank[0]
        if (p['currency'],p['amount_microunits'])!=(b['currency'],b['amount_microunits']):
            held+=1;continue
        used.add(key);matched[p['currency']]+=p['amount_microunits']
        matches.append({'payout_identity_sha256':p['identity_sha256'],
            'credit_identity_sha256':b['identity_sha256'],
            'payout_evidence_sha256':p['evidence_sha256'],
            'credit_evidence_sha256':b['evidence_sha256'],
            'currency':p['currency'],'amount_microunits':p['amount_microunits']})
    for row in expenses:costs[row['currency']]+=row['amount_microunits']
    integrity=pc+bc+ec==0
    currencies=sorted(set(matched)|set(costs))
    totals=[{'currency':c,'statement_matched_microunits':matched[c] if integrity else None,
        'recorded_expense_microunits':costs[c] if integrity else None,
        'review_balance_microunits':matched[c]-costs[c]
            if integrity and expense_coverage_complete and held==0 else None} for c in currencies]
    return {'version':'statement-reconciliation-v1','matches':matches,
        'currency_totals':bounded_totals(totals),'held_payout_count':held,
        'unmatched_credit_count':sum(len(rows) for key,rows in grouped_b.items() if key not in used),
        'conflicting_identity_count':pc+bc+ec,'duplicate_row_count':pd+bd+ed,
        'expense_coverage_asserted_by_caller':expense_coverage_complete,
        'verification_basis':'normalized_imported_sources_not_independently_authenticated',
        'verified_receipts':None,'net_realized_profit':None,
        'currency_conversion_performed':False,'external_requests_performed':False,
        'financial_ledger_posting_authorized':False}
