"""Human-reviewed Bugcrowd target interpretations; exclusions always veto."""
from urllib.parse import urlsplit
from .accounts import AccessDenied
from .bugcrowd_policy_review import TARGET_FIELDS, _targets, _inventory
from .intigriti_scope_matching import RULE_FIELDS, validate_rules, winner_ids


def target_key(reference):
    checked=_targets([reference])[0]
    return '/'.join(checked[field] for field in TARGET_FIELDS)


def interpretations(payload, engagement_id, rules):
    indexed,_=_inventory(payload)
    observed={'/'.join(key):value for key,value in indexed.items() if key[0]==engagement_id}
    if (type(rules) is not dict or not observed or len(observed)>1000 or set(rules)!=set(observed)):
        raise AccessDenied('Every target in the selected engagement requires a bounded interpretation')
    normalized={}
    for key,(_,group,target) in observed.items():
        rule=rules[key]
        attrs=target['attributes']
        if (type(rule) is not dict or set(rule)!=RULE_FIELDS|{'category'}
                or rule['endpoint']!=attrs['name'] or rule['category']!=attrs['category']
                or group['attributes']['in_scope'] is False and rule['disposition']=='in_scope'):
            raise AccessDenied('Interpretation differs from observed target or exclusion')
        result={field:rule[field] for field in RULE_FIELDS}
        name=rule['endpoint']
        # Explicitly chosen path-prefix interpretation accepts a terminal /*,
        # not arbitrary wildcard placement or an inferred remote pattern.
        if rule['kind']=='https_path_prefix' and name.endswith('/*'):
            result['endpoint']=name[:-1]
        if rule['kind']=='not_http_asset':
            if (group['attributes']['in_scope'] is False
                    and any(marker in name for marker in ('.','/',':','*'))):
                raise AccessDenied('URL-shaped or ambiguous exclusions cannot be ignored as non-HTTP')
        elif '*' in result['endpoint'] and not (rule['kind']=='https_subdomains'
                and result['endpoint'].startswith('*.') and '*' not in result['endpoint'][2:]):
            raise AccessDenied('Unsupported target wildcard requires further policy review')
        normalized[key]=result
    validate_rules(normalized)
    return normalized


def require_mapping(plan, mapping, payload, engagement_id, rules, selected):
    normalized=interpretations(payload,engagement_id,rules)
    if type(mapping) is not dict or set(mapping)!={plan['owner_url'],plan['peer_url']}:
        raise AccessDenied('Both exact controlled URLs require explicit target references')
    selected_keys={target_key(reference) for reference in selected}
    indexed,_=_inventory(payload)
    for url,reference in mapping.items():
        key=target_key(reference)
        host=urlsplit(url).hostname
        applicable={k:rule for k,rule in normalized.items() if not (
            rule['kind']=='https_subdomains' and host==rule['endpoint'][2:])}
        # Exclusion matches veto even a more-specific positive entry. Changing
        # disposition below is only a pure match query; stored rules stay intact.
        for excluded,rule in applicable.items():
            if indexed[tuple(excluded.split('/'))][1]['attributes']['in_scope'] is not False:
                continue
            if rule['kind']=='not_http_asset':continue
            try:
                winner_ids(url,{excluded:dict(rule,disposition='in_scope')})
            except AccessDenied:
                continue
            raise AccessDenied('Observed exclusion overlaps the exact controlled URL')
        if key not in selected_keys or key not in winner_ids(url,applicable):
            raise AccessDenied('URL must map to a selected most-specific reviewed target')
