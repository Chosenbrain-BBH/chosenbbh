"""Validate retained minimized observations without inventing source or receipt proof."""
from decimal import Decimal
import hashlib
import json
import re
from .hackerone_discovery import MAX_BYTES, MAX_PAGES
from .hackerone_financial import FinancialRequest, earning, payout

EARNING_FIELDS = {'platform_id','earning_type','amount_microunits','amount_currency',
    'currency_basis','created_at','program_platform_id','program_handle','bounty','receipt_verified'}
BOUNTY_FIELDS = {'platform_id','usd_amount_microunits','usd_bonus_microunits',
    'awarded_amount_microunits','awarded_bonus_microunits','awarded_currency',
    'created_at','report_platform_id','recipient_share_verified'}
PAYOUT_FIELDS = {'amount_microunits','amount_currency','currency_basis','paid_out_at',
    'reference_sha256','identity_basis','payout_provider','platform_status',
    'receipt_verified','report_allocation_verified'}
FALSE_FIELDS = {'atomic_snapshot_verified','account_history_complete_verified',
    'source_authenticity_verified','platform_account_identity_verified',
    'financial_ledger_posting_authorized','bank_receipt_verified','training_truth'}
NULL_FIELDS = {'earnings_total','received_payments_total','net_realized_profit'}
PAGE_FIELDS = {'page_number','source_url','response_sha256','response_bytes','object_offset','object_count'}
COLLECTION_FIELDS = FALSE_FIELDS | NULL_FIELDS | {'version','resource','page_size','pages','objects',
    'response_bytes','pagination_exhausted','unidentified_object_count',
    'stable_object_identities_complete','collection_sha256'}


def shape(value, fields):
    if type(value) is not dict or set(value) != fields:
        raise ValueError('Exact minimized financial shape required')


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('Bounded exact financial integer required')
    return value


def sha(value):
    if not isinstance(value,str) or not re.fullmatch('[0-9a-f]{64}',value):
        raise ValueError('Financial commitment required')
    return value


def decimal_units(value):
    if value is None:
        return None
    integer(value,-10**18,10**18)
    return Decimal((int(value<0),tuple(int(c) for c in str(abs(value))),-6))


def observation(row, resource):
    """Round-trip through the wire codec's minimizer; exact JSON avoids bool/int equality."""
    if resource == 'earnings':
        shape(row,EARNING_FIELDS)
        if (row['amount_currency'] is not None or row['currency_basis'] != 'not_specified_by_earning_contract'
                or row['receipt_verified'] is not False):
            raise ValueError('Earning currency or receipt claim differs')
        source = {'id':row['platform_id'],'type':row['earning_type'],
            'attributes':{'amount':decimal_units(row['amount_microunits']),'created_at':row['created_at']},
            'relationships':{}}
        if row['program_platform_id'] is not None:
            program={'id':row['program_platform_id'],'type':'program'}
            if row['program_handle'] is not None:
                program['attributes']={'handle':row['program_handle']}
            source['relationships']['program']={'data':program}
        if row['bounty'] is not None:
            bounty=row['bounty'];shape(bounty,BOUNTY_FIELDS)
            if bounty['recipient_share_verified'] is not False:
                raise ValueError('Unverified bounty share required')
            attributes={'awarded_currency':bounty['awarded_currency'],'created_at':bounty['created_at']}
            for target,key in (('amount','usd_amount_microunits'),('bonus_amount','usd_bonus_microunits'),
                               ('awarded_amount','awarded_amount_microunits'),('awarded_bonus_amount','awarded_bonus_microunits')):
                value=decimal_units(bounty[key])
                attributes[target]=None if value is None else format(value,'f')
            value={'id':bounty['platform_id'],'type':'bounty','attributes':attributes,'relationships':{}}
            if bounty['report_platform_id'] is not None:
                value['relationships']['report']={'data':{'id':bounty['report_platform_id'],'type':'report'}}
            source['relationships']['bounty']={'data':value}
        expected=earning(source)
        identity=expected['platform_id']
    else:
        shape(row,PAYOUT_FIELDS)
        if (row['amount_currency'] != 'USD' or row['currency_basis'] != 'documented_payout_amount_usd'
                or row['receipt_verified'] is not False or row['report_allocation_verified'] is not False):
            raise ValueError('Payout currency or receipt claim differs')
        expected=payout({'amount':decimal_units(row['amount_microunits']), 'paid_out_at':row['paid_out_at'],
            'payout_provider':row['payout_provider'],'status':row['platform_status']})
        identity=row['reference_sha256']
        if identity is not None:
            sha(identity)
            expected.update(reference_sha256=identity,identity_basis='hashed_platform_reference')
        if row['identity_basis'] != expected['identity_basis']:
            raise ValueError('Payout identity basis differs')
    if json.dumps(row,sort_keys=True,allow_nan=False) != json.dumps(expected,sort_keys=True,allow_nan=False):
        raise ValueError('Financial observation differs from minimized contract')
    return identity


def validate_collection(payload):
    # Import lazily to share limits/version without a collector import cycle.
    from .financial_collection import VERSION, MAX_COLLECTION_BYTES, MAX_OBJECTS
    try:
        shape(payload,COLLECTION_FIELDS)
        request=FinancialRequest(payload['resource'],1,payload['page_size'])
        pages,objects=payload['pages'],payload['objects']
        if (payload['version'] != VERSION or payload['pagination_exhausted'] is not True
                or type(pages) is not list or not 1 <= len(pages) <= MAX_PAGES
                or type(objects) is not list or len(objects)>MAX_OBJECTS
                or any(payload[key] is not False for key in FALSE_FIELDS)
                or any(payload[key] is not None for key in NULL_FIELDS)):
            raise ValueError('Financial collection claim boundary differs')
        offset,total=0,0
        for number,page in enumerate(pages,1):
            shape(page,PAGE_FIELDS)
            expected=FinancialRequest(request.resource,number,request.size)
            if (integer(page['page_number'],1,MAX_PAGES)!=number or page['source_url']!=expected.url
                    or integer(page['object_offset'],0,MAX_OBJECTS)!=offset):
                raise ValueError('Financial page sequence differs')
            sha(page['response_sha256'])
            count=integer(page['object_count'],0,request.size)
            if count==0 and number<len(pages):
                raise ValueError('Empty intermediate financial page')
            offset+=count
            total+=integer(page['response_bytes'],1,MAX_BYTES)
        if (offset!=len(objects) or integer(payload['response_bytes'],1,MAX_COLLECTION_BYTES)!=total):
            raise ValueError('Financial collection bounds differ')
        identities,missing=set(),0
        for row in objects:
            identity=observation(row,request.resource)
            if identity is None:
                missing+=1
            elif identity in identities:
                raise ValueError('Repeated retained financial identity')
            else:
                identities.add(identity)
        if (integer(payload['unidentified_object_count'],0,len(objects))!=missing
                or payload['stable_object_identities_complete'] is not (missing==0)):
            raise ValueError('Financial identity coverage differs')
        copy=dict(payload);commitment=sha(copy.pop('collection_sha256'))
        if hashlib.sha256(json.dumps(copy,sort_keys=True,separators=(',',':'),
                ensure_ascii=False,allow_nan=False).encode()).hexdigest()!=commitment:
            raise ValueError('Financial collection commitment differs')
    except (KeyError,TypeError,AttributeError,UnicodeError,RecursionError,ArithmeticError):
        raise ValueError('Invalid retained financial collection') from None
