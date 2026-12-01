"""Redacted review of explicit Compose JSON bytes; no loading or execution.

This is a parser adapter for separately approved configuration capture. It does
not read files, follow include/extends/env files, resolve interpolation, invoke
Compose, install images, start containers, grant permission or validate impact.
"""
import hashlib
import json
import re
from pathlib import PurePosixPath

PROFILE = 'literal-compose-json-review-v1'
MAX_BYTES = 2_000_000
MAX_SERVICES = 100
MAX_NODES = 20000
RULES = {
    'CFG-COMPOSE-PRIVILEGED': 'Service explicitly declares privileged container execution',
    'CFG-COMPOSE-HOST-NETWORK': 'Service explicitly declares host network mode',
    'CFG-COMPOSE-DOCKER-SOCKET': 'Service explicitly declares a bind of a known Docker daemon socket path',
}


def validate_paths(paths):
    if (type(paths) is not tuple or not 1 <= len(paths) <= 10 or len(set(paths)) != len(paths)
            or any(type(path) is not str or not re.fullmatch(r'[A-Za-z0-9_./-]{1,500}',path)
                or str(PurePosixPath(path)) != path or PurePosixPath(path).is_absolute()
                or any(part in ('.','..','.git') for part in path.split('/'))
                or len(path.split('/')) > 32
                or not re.fullmatch(r'(?:docker-)?compose(?:\.[A-Za-z0-9_-]+)?\.json',PurePosixPath(path).name)
                for path in paths)):
        raise ValueError('Exact bounded Compose JSON paths required')
    return tuple(sorted(paths))


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('Duplicate configuration key')
        result[key]=value
    return result


def review(data, component, *, cancellation_check=None):
    validate_paths((component,))
    if type(data) is not bytes or not 1 <= len(data) <= MAX_BYTES:
        raise ValueError('Bounded captured configuration bytes required')
    try:
        document=json.loads(data.decode('utf-8-sig'),object_pairs_hook=_unique,
            parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Nonfinite configuration value')))
    except (UnicodeError,json.JSONDecodeError,RecursionError) as error:
        raise ValueError('Unambiguous bounded JSON configuration required') from error
    stack=[(document,0)];nodes=0
    while stack:
        value,depth=stack.pop();nodes+=1
        if depth>32 or nodes>MAX_NODES:raise ValueError('Configuration structure bound exceeded')
        if cancellation_check and nodes%128==0:cancellation_check()
        if type(value) is dict:stack.extend((child,depth+1) for child in value.values())
        elif type(value) is list:stack.extend((child,depth+1) for child in value)
    if cancellation_check:cancellation_check()
    services=document.get('services') if type(document) is dict else None
    if type(services) is not dict or not 1 <= len(services) <= MAX_SERVICES:
        raise ValueError('Bounded services mapping required')
    sha=hashlib.sha256(data).hexdigest();findings=[];omissions=0
    unresolved_references='include' in document
    def observation(rule,service,field,index=None):
        if len(findings)>=1000:raise ValueError('Configuration observation allowance exceeded')
        service_sha=hashlib.sha256(service.encode()).hexdigest()
        anchor=hashlib.sha256(json.dumps([PROFILE,rule,service_sha,field],separators=(',',':')).encode()).hexdigest()
        findings.append({'component':component,'source_sha256':sha,'service_sha256':service_sha,
            'field':field,'entry_index':index,'rule_id':rule,'root_cause_sha256':anchor,
            'observation':RULES[rule],'status':'suspected','severity':'not_established',
            'runtime_validation_performed':False,'report_eligible':False,
            'automatic_execution_authorized':False})
    for name,service in services.items():
        if cancellation_check:cancellation_check()
        if type(name) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,200}',name) or type(service) is not dict:
            raise ValueError('Bounded literal service definitions required')
        unresolved_references=unresolved_references or 'extends' in service
        if 'privileged' in service:
            if service['privileged'] is True:observation('CFG-COMPOSE-PRIVILEGED',name,'privileged')
            elif type(service['privileged']) is not bool:omissions+=1
        if 'network_mode' in service:
            mode=service['network_mode']
            if mode=='host':observation('CFG-COMPOSE-HOST-NETWORK',name,'network_mode')
            elif type(mode) is not str or '$' in mode:omissions+=1
        volumes=service.get('volumes',[])
        if type(volumes) is not list or len(volumes)>100:raise ValueError('Bounded volume declarations required')
        for index,mount in enumerate(volumes):
            source=None
            if type(mount) is str:
                parts=mount.split(':')
                if '$' in mount or not 1<=len(parts)<=3:omissions+=1;continue
                if len(parts)>=2 and parts[0].startswith('/'):
                    if not parts[1].startswith('/'):omissions+=1;continue
                    source=parts[0]
            elif type(mount) is dict:
                if mount.get('type')=='bind' and type(mount.get('source')) is str and '$' not in mount['source']:
                    if type(mount.get('target')) is not str or not mount['target'].startswith('/') or '$' in mount['target']:
                        omissions+=1;continue
                    source=mount['source']
                elif mount.get('type')!='volume':omissions+=1
            else:omissions+=1
            if source in {'/var/run/docker.sock','/run/docker.sock'}:
                observation('CFG-COMPOSE-DOCKER-SOCKET',name,'volumes',index)
    return {'profile':PROFILE,'component':component,'source_sha256':sha,'service_count':len(services),
        'findings':findings,'omitted_review_fields':omissions,'external_references_unresolved':unresolved_references,
        'coverage':'direct_literal_privilege_host_network_and_known_socket_bind_declarations_only',
        'effective_configuration_resolved':False,'runtime_validation_performed':False,
        'project_code_executed':False,'network_requests':0,'secret_values_retained':False,
        'referenced_files_read':False,'configuration_commands_executed':False,
        'report_eligible':False,'automatic_execution_authorized':False}
