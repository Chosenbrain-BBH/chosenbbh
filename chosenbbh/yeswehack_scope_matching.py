"""Explicit interpretations of retained assets/exclusions; never scan grants."""
from .accounts import AccessDenied
from .discovery_access import _digest
from .intigriti_scope_matching import validate_rules, require_mapping as match_mapping
from urllib.parse import urlsplit

def exclusion_observations(program):
    """Stable references to every retained textual exclusion, including repeats."""
    return [{'observation_id':_digest({'kind':'exclusion','position':index,'text':text}),
        'position':index,'text':text} for index,text in enumerate(program['out_of_scope'] or [])]

def require_mapping(plan, mapping, context, rules, selected_ids):
    """All retained assets and exclusions need explicit owner interpretations."""
    if context['scope_list_available'] is not True or type(context['program']['out_of_scope']) is not list:
        raise AccessDenied('Observed scope list required')
    observed={s['observation_id']:s['scope'] for s in context['scope_observations']}
    excluded={s['observation_id']:s['text'] for s in exclusion_observations(context['program'])}
    if not observed or set(observed)&set(excluded):
        raise AccessDenied('Distinct retained asset observations required')
    validate_rules(rules)
    if set(rules)!=set(observed)|set(excluded):
        raise AccessDenied('Every observed asset and exclusion requires review')
    for identifier,endpoint in {**observed,**excluded}.items():
        rule=rules[identifier]
        if type(endpoint) is not str or rule['endpoint']!=endpoint:
            raise AccessDenied('Reviewed interpretation differs from retained text')
        if identifier in excluded and rule['disposition']=='in_scope':
            raise AccessDenied('Retained exclusions cannot become in-scope rules')
    if type(selected_ids) is not list or not set(selected_ids)<=set(observed):
        raise AccessDenied('Only retained selected asset observations may bind URLs')
    match_mapping(plan,mapping,rules,selected_ids)
    for url,identifier in mapping.items():
        rule=rules[identifier]
        if rule['kind']=='https_subdomains' and urlsplit(url).hostname==rule['endpoint'][2:]:
            raise AccessDenied('A subdomain wildcard does not authorize the bare domain')
