"""Minimized financial wire observations; no network, ledger posting or receipt claim."""
from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit
from .hackerone_discovery import ORIGIN, MAX_BYTES, MAX_PAGES, _pairs, _handle
from .hackerone_reports import report_id, timestamp

VERSION = 'hackerone-financial-observations-v1'
EARNING_TYPES = {'earning-bounty-earned', 'earning-retest-completed', 'earning-pentest-completed'}


@dataclass(frozen=True)
class FinancialRequest:
    resource: str = 'earnings'
    page: int = 1
    size: int = 25

    def __post_init__(self):
        if (not isinstance(self.resource, str) or self.resource not in {'earnings', 'payouts'}
                or type(self.page) is not int or not 1 <= self.page <= MAX_PAGES
                or type(self.size) is not int or not 1 <= self.size <= 100):
            raise ValueError('Bounded financial request required')

    @property
    def path(self):
        return '/v1/hackers/payments/' + self.resource

    @property
    def url(self):
        return ORIGIN + self.path + '?' + urlencode({'page[number]':self.page, 'page[size]':self.size})


def amount(value, *, string=False):
    if value is None:
        return None
    if string:
        if not isinstance(value, str) or not re.fullmatch(r'-?[0-9]{1,13}(?:\.[0-9]{1,24})?', value):
            raise ValueError('Bounded decimal amount string required')
        value = Decimal(value)
    elif type(value) not in {int, Decimal}:
        raise ValueError('JSON numeric amount required')
    value = Decimal(value)
    if not value.is_finite():
        raise ValueError('Finite amount required')
    sign, digits, exponent = value.as_tuple()
    if len(digits) > 37 or not -24 <= exponent <= 12:
        raise ValueError('Amount precision or exponent exceeds bounds')
    coefficient = int(''.join(map(str, digits)))
    scale = exponent + 6
    if scale < 0:
        denominator = 10 ** -scale
        if coefficient % denominator:
            raise ValueError('Amount cannot be represented exactly at six decimals')
        units = coefficient // denominator
    else:
        units = coefficient * 10 ** scale
    if units > 10 ** 18:
        raise ValueError('Amount exceeds bound')
    return -units if sign else units


def identity(value):
    return report_id(str(value) if type(value) is int else value)


def text(value, bound=200):
    if value is None:
        return None
    if not isinstance(value, str) or not 1 <= len(value) <= bound or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Bounded financial metadata required')
    return value


def relation(relationships, name, kind):
    if name not in relationships:
        return None
    data = relationships[name]['data']
    if data is None:
        return None
    if not isinstance(data, dict) or data['type'] != kind:
        raise ValueError('Financial relationship type differs')
    identity(data['id'])
    return data


def earning(data):
    if data['type'] not in EARNING_TYPES:
        raise ValueError('Unsupported earning type')
    attributes = data['attributes']
    if attributes['amount'] is None:
        raise ValueError('Earning amount required')
    relationships = data.get('relationships', {})
    if not isinstance(relationships, dict):
        raise ValueError('Financial relationship object required')
    program = relation(relationships, 'program', 'program')
    team = relation(relationships, 'team', 'program')
    if program and team and identity(program['id']) != identity(team['id']):
        raise ValueError('Ambiguous earning program')
    program = program or team
    bounty = relation(relationships, 'bounty', 'bounty')
    if bounty is not None and data['type'] != 'earning-bounty-earned':
        raise ValueError('Bounty relationship differs from earning type')
    row = {'platform_id':identity(data['id']), 'earning_type':data['type'],
        'amount_microunits':amount(attributes['amount']), 'amount_currency':None,
        'currency_basis':'not_specified_by_earning_contract',
        'created_at':timestamp(attributes.get('created_at')),
        'program_platform_id':identity(program['id']) if program else None,
        'program_handle':_handle(program['attributes']['handle']) if program and 'attributes' in program else None,
        'bounty':None, 'receipt_verified':False}
    if bounty is not None:
        a = bounty['attributes']
        currency = a.get('awarded_currency')
        if currency is not None and (not isinstance(currency, str) or not re.fullmatch(r'[A-Z]{3}', currency)):
            raise ValueError('Explicit awarded currency code required')
        report = relation(bounty.get('relationships', {}), 'report', 'report')
        row['bounty'] = {'platform_id':identity(bounty['id']),
            'usd_amount_microunits':amount(a.get('amount'), string=True),
            'usd_bonus_microunits':amount(a.get('bonus_amount'), string=True),
            'awarded_amount_microunits':amount(a.get('awarded_amount'), string=True),
            'awarded_bonus_microunits':amount(a.get('awarded_bonus_amount'), string=True),
            'awarded_currency':currency, 'created_at':timestamp(a.get('created_at'), required=True),
            'report_platform_id':identity(report['id']) if report else None,
            'recipient_share_verified':False}
    return row


def payout(data):
    reference = text(data.get('reference'), 500)
    return {'amount_microunits':amount(data.get('amount')), 'amount_currency':'USD',
        'currency_basis':'documented_payout_amount_usd',
        'paid_out_at':timestamp(data.get('paid_out_at')),
        'reference_sha256':hashlib.sha256(reference.encode()).hexdigest() if reference else None,
        'identity_basis':'hashed_platform_reference' if reference else 'unavailable',
        'payout_provider':text(data.get('payout_provider')), 'platform_status':text(data.get('status')),
        'receipt_verified':False, 'report_allocation_verified':False}


def next_request(request, links):
    if not isinstance(links, dict):
        raise ValueError('Pagination metadata required')
    value = links.get('next')
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 2000:
        raise ValueError('Bounded next link required')
    url = urlsplit(value)
    if url.scheme != 'https' or url.netloc != 'api.hackerone.com' or url.path != request.path or url.fragment:
        raise ValueError('Financial pagination leaves fixed resource')
    pairs = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True)
    query = dict(pairs)
    if (len(query) != len(pairs) or set(query) != {'page[number]', 'page[size]'}
            or any(not re.fullmatch(r'[1-9][0-9]{0,2}', v) for v in query.values())
            or int(query['page[number]']) != request.page + 1 or int(query['page[size]']) != request.size):
        raise ValueError('Financial pagination repeats, skips or changes bounds')
    return FinancialRequest(request.resource, request.page + 1, request.size)


def decode_page(body, request):
    if type(request) is not FinancialRequest or not isinstance(body, bytes) or not 1 <= len(body) <= MAX_BYTES:
        raise ValueError('Exact bounded financial response required')
    request = FinancialRequest(request.resource, request.page, request.size)
    def integer(value):
        if len(value) > 30:
            raise ValueError('Integer response value exceeds bounds')
        return int(value)
    try:
        wire = json.loads(body.decode('utf-8'), object_pairs_hook=_pairs, parse_float=Decimal, parse_int=integer,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite amount')))
        if not isinstance(wire, dict) or 'errors' in wire or not isinstance(wire.get('data'), list) or len(wire['data']) > request.size:
            raise ValueError('Bounded financial collection required')
        rows = [(earning(v) if request.resource == 'earnings' else payout(v)) for v in wire['data']]
        ids = [r['platform_id'] for r in rows] if request.resource == 'earnings' else [r['reference_sha256'] for r in rows if r['reference_sha256']]
        if len(set(ids)) != len(ids):
            raise ValueError('Duplicate financial source identity')
        next_page = next_request(request, wire.get('links', {}))
        if next_page is not None and not rows:
            raise ValueError('Empty nonterminal financial page')
    except (KeyError, TypeError, AttributeError, UnicodeError, RecursionError, ArithmeticError) as exc:
        raise ValueError('Invalid minimized financial response') from None
    return {'version':VERSION, 'resource':request.resource, 'source_url':request.url,
        'response_sha256':hashlib.sha256(body).hexdigest(), 'objects':rows, 'next_request':next_page,
        'source_authenticity_verified':False, 'platform_account_identity_verified':False,
        'financial_ledger_posting_authorized':False, 'bank_receipt_verified':False,
        'collection_complete':False, 'earnings_total':None, 'received_payments_total':None,
        'net_realized_profit':None, 'training_truth':False}
