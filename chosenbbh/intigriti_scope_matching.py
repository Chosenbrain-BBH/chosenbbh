"""Explicitly reviewed HTTPS asset interpretations, with most-specific precedence."""
import re
import ipaddress
from urllib.parse import urlsplit
from .accounts import AccessDenied
from .policy import canonical_origin

RULE_FIELDS = {'endpoint', 'kind', 'port', 'disposition'}
KINDS = {'exact_url', 'https_host', 'https_subdomains', 'https_path_prefix', 'not_http_asset'}


def _host(value, *, ip_hosts=frozenset()):
    # Only a caller's separately reviewed literal-IP assets can opt in. DNS
    # rules, including all other platforms, retain their original default.
    if type(value) is str and value in ip_hosts:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise AccessDenied('Canonical literal IP scope required') from None
        if str(address) != value:
            raise AccessDenied('Canonical literal IP scope required')
        return value
    if (type(value) is not str or len(value) > 253 or value != value.lower()
            or '.' not in value or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                for label in value.split('.'))):
        raise AccessDenied('Canonical ASCII DNS scope required')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise AccessDenied('DNS scope cannot be an IP literal')


def _url(value, *, ip_hosts=frozenset()):
    if (type(value) is not str or not 1 <= len(value) <= 2048 or any(ord(c) <= 32 or ord(c) >= 127 for c in value)
            or '%' in value or '\\' in value):
        raise AccessDenied('Unambiguous HTTPS scope URL required')
    parsed = urlsplit(value)
    if (parsed.scheme != 'https' or parsed.query or parsed.fragment or parsed.username or parsed.password
            or not parsed.hostname or '//' in parsed.path or ';' in parsed.path
            or any(part in {'.', '..'} for part in parsed.path.split('/'))):
        raise AccessDenied('Unambiguous HTTPS scope URL required')
    _host(parsed.hostname, ip_hosts=ip_hosts)
    return parsed, canonical_origin(value)


def _scope_url(rule, *, ip_hosts=frozenset()):
    endpoint = rule['endpoint']
    if not endpoint.startswith('https://'):
        parsed, _ = _url('https://'+endpoint, ip_hosts=ip_hosts)
        # Bare assets carry no scheme/port. The reviewed HTTPS interpretation
        # supplies a port; an explicitly written port must still agree.
        if parsed.port is None and rule['port'] != 443:
            endpoint = parsed._replace(netloc=parsed.hostname+':'+str(rule['port'])).geturl()
        else:
            endpoint = 'https://'+endpoint
    parsed, origin = _url(endpoint, ip_hosts=ip_hosts)
    if (parsed.port or 443) != rule['port']:
        raise AccessDenied('Reviewed URL port differs')
    return parsed, origin


def validate_rules(rules, *, ip_hosts=frozenset()):
    if type(rules) is not dict or not 1 <= len(rules) <= 1000:
        raise AccessDenied('Complete bounded reviewed asset rules required')
    for identifier, rule in rules.items():
        if (type(identifier) is not str or type(rule) is not dict or set(rule) != RULE_FIELDS
                or type(rule['kind']) is not str or type(rule['disposition']) is not str
                or rule['kind'] not in KINDS or rule['disposition'] not in {'in_scope', 'out_of_scope', 'not_applicable'}
                or type(rule['endpoint']) is not str or not 1 <= len(rule['endpoint']) <= 2000):
            raise AccessDenied('Exact reviewed asset rule required')
        if rule['kind'] == 'not_http_asset':
            if rule['port'] is not None or rule['disposition'] != 'not_applicable':
                raise AccessDenied('Non-HTTP asset must be explicitly not applicable')
            continue
        if type(rule['port']) is not int or not 1 <= rule['port'] <= 65535 or rule['disposition'] == 'not_applicable':
            raise AccessDenied('Explicit HTTPS port and scope disposition required')
        if rule['kind'] in {'https_host', 'https_subdomains'}:
            endpoint = rule['endpoint']
            if rule['kind'] == 'https_subdomains':
                if not endpoint.startswith('*.'): raise AccessDenied('Leading domain wildcard required')
                endpoint = endpoint[2:]
            _host(endpoint, ip_hosts=ip_hosts if rule['kind'] == 'https_host' else frozenset())
        else:
            _scope_url(rule, ip_hosts=ip_hosts)


def winner_ids(url, rules, *, ip_hosts=frozenset()):
    validate_rules(rules, ip_hosts=ip_hosts)
    parsed, origin = _url(url, ip_hosts=ip_hosts)
    host, port = parsed.hostname, parsed.port or 443
    matches = []
    for identifier, rule in rules.items():
        kind, endpoint = rule['kind'], rule['endpoint']
        if kind == 'not_http_asset' or port != rule['port']: continue
        path_specificity = 0
        if kind in {'https_host', 'https_subdomains'}:
            base = endpoint[2:] if kind == 'https_subdomains' else endpoint
            if not (host == base or kind == 'https_subdomains' and host.endswith('.'+base)): continue
            rank = (len(base.split('.')), int(kind == 'https_host'), path_specificity, 0)
        else:
            scope, scope_origin = _scope_url(rule, ip_hosts=ip_hosts)
            if scope_origin != origin: continue
            if kind == 'exact_url':
                if parsed.path != scope.path: continue
            else:
                prefix = scope.path.rstrip('/')
                if not (parsed.path == prefix or parsed.path.startswith(prefix+'/')): continue
            rank = (len(host.split('.')), 1, len(scope.path.rstrip('/')), int(kind == 'exact_url'))
        matches.append((rank, identifier, rule['disposition']))
    if not matches: raise AccessDenied('Controlled URL has no reviewed matching scope')
    strongest = max(item[0] for item in matches)
    winners = [item for item in matches if item[0] == strongest]
    if any(item[2] != 'in_scope' for item in winners):
        raise AccessDenied('Most-specific scope excludes controlled URL')
    return {item[1] for item in winners}


def require_mapping(plan, mapping, rules, selected_ids):
    if set(mapping) != {plan['owner_url'], plan['peer_url']}:
        raise AccessDenied('Both exact controlled URLs require reviewed mappings')
    for url, identifier in mapping.items():
        if type(identifier) is not str or identifier not in selected_ids or identifier not in winner_ids(url, rules):
            raise AccessDenied('Mapped asset must be a selected most-specific in-scope rule')
