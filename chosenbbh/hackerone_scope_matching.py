"""Reviewed HackerOne HTTP scope interpretations; exclusions veto inclusion."""
import ipaddress
from urllib.parse import urlsplit
from .accounts import AccessDenied
from .intigriti_scope_matching import RULE_FIELDS, validate_rules, winner_ids

NON_HTTP_TYPES = {'IOS_APP','ANDROID_APP','WINDOWS_APP','SOURCE_CODE','HARDWARE','SMART_CONTRACT','EXECUTABLE','DOWNLOADABLE_EXECUTABLE'}


def _ip_hosts(scopes):
    result = set()
    for scope in scopes:
        if scope['asset_type'] != 'IP_ADDRESS':
            continue
        value = scope['asset_identifier']
        try:
            address = ipaddress.ip_address(value)
        except (ValueError, TypeError):
            raise AccessDenied('IP asset requires a canonical literal address, not a range') from None
        if type(value) is not str or str(address) != value or getattr(address, 'scope_id', None):
            raise AccessDenied('IP asset requires a canonical literal address, not a range')
        result.add(value)
    return frozenset(result)


def interpretations(scopes, rules):
    if type(scopes) is not list or not 1 <= len(scopes) <= 1000:
        raise AccessDenied('Complete bounded HackerOne scope inventory required')
    observed = {s['platform_id']:s for s in scopes}
    if len(observed) != len(scopes) or type(rules) is not dict or set(rules) != set(observed):
        raise AccessDenied('Every advertised scope needs an explicit interpretation')
    ip_hosts = _ip_hosts(scopes)
    normalized = {}
    for identifier, scope in observed.items():
        rule = rules[identifier]
        if (type(rule) is not dict or set(rule) != RULE_FIELDS
                or rule['endpoint'] != scope['asset_identifier']):
            raise AccessDenied('Reviewed interpretation differs from advertised asset')
        kind = rule['kind']; asset_type = scope['asset_type']
        if type(kind) is not str or type(rule['disposition']) is not str:
            raise AccessDenied('Typed scope interpretation required')
        if kind == 'not_http_asset':
            if asset_type not in NON_HTTP_TYPES:
                raise AccessDenied('Unknown or HTTP assets cannot be ignored')
        elif asset_type == 'WILDCARD':
            if kind not in {'https_subdomains','https_domain_tree'}:
                raise AccessDenied('Wildcard asset requires explicit subdomain interpretation')
        elif asset_type == 'IP_ADDRESS':
            if kind != 'https_host':
                raise AccessDenied('IP asset requires an exact reviewed HTTPS host and port')
        elif asset_type == 'API':
            if kind not in {'exact_url', 'https_path_prefix'}:
                raise AccessDenied('API asset requires exact HTTPS URL or path interpretation')
        elif asset_type == 'URL':
            if kind not in {'exact_url','https_host','https_path_prefix'}:
                raise AccessDenied('URL asset requires an explicit HTTPS interpretation')
        else:
            raise AccessDenied('Asset type has no supported HTTP interpretation')
        if scope['eligible_for_submission'] is not True and rule['disposition'] == 'in_scope':
            raise AccessDenied('Advertised submission exclusion cannot become inclusion')
        value = dict(rule)
        if kind == 'https_domain_tree':value['kind']='https_subdomains'
        if kind == 'https_path_prefix' and value['endpoint'].endswith('/*'):
            value['endpoint'] = value['endpoint'][:-1]
        normalized[identifier] = value
    validate_rules(normalized, ip_hosts=ip_hosts)
    return normalized


def require_asset(url, identifier, scopes, rules, selected):
    normalized = interpretations(scopes, rules)
    ip_hosts = _ip_hosts(scopes)
    host = urlsplit(url).hostname
    # Apex inclusion requires the explicit domain-tree interpretation.
    applicable = {k:r for k,r in normalized.items() if not (
        r['kind'] == 'https_subdomains' and rules[k]['kind'] != 'https_domain_tree' and host == r['endpoint'][2:])}
    # An excluded asset remains excluded even beneath a more specific inclusion.
    for rule in applicable.values():
        if rule['kind'] == 'not_http_asset' or rule['disposition'] != 'out_of_scope':
            continue
        try:
            winner_ids(url, {'excluded':dict(rule,disposition='in_scope')}, ip_hosts=ip_hosts)
        except AccessDenied:
            continue
        raise AccessDenied('Reviewed exclusion overlaps the exact URL')
    if identifier not in selected or identifier not in winner_ids(url, applicable, ip_hosts=ip_hosts):
        raise AccessDenied('URL must match a selected most-specific eligible scope')


def require_mapping(plan, mapping, scopes, rules, selected):
    if type(mapping) is not dict or set(mapping) != {plan['owner_url'],plan['peer_url']}:
        raise AccessDenied('Both controlled URLs require explicit scope mappings')
    for url, identifier in mapping.items():
        require_asset(url, identifier, scopes, rules, selected)
