"""Exact minimized configuration publication contract; no validation authority."""
import hashlib,json,re
from .compose_configuration_review import PROFILE,RULES

ROOT_KEYS={'profile','owner_id','program_id','policy_reference','asset_kind','asset_id',
    'source_manifest','files','findings','raw_configuration_retained','runtime_validation_performed',
    'report_eligible','automatic_execution_authorized'}
FILE_KEYS={'profile','component','source_sha256','service_count','findings','omitted_review_fields',
    'external_references_unresolved','coverage','effective_configuration_resolved','runtime_validation_performed',
    'project_code_executed','network_requests','secret_values_retained','referenced_files_read',
    'configuration_commands_executed','report_eligible','automatic_execution_authorized'}
FINDING_KEYS={'component','source_sha256','service_sha256','field','entry_index','rule_id','root_cause_sha256',
    'observation','status','severity','runtime_validation_performed','report_eligible','automatic_execution_authorized'}


def validate(result,grant):
    sha=lambda value:type(value) is str and re.fullmatch(r'[0-9a-f]{64}',value) is not None
    if (type(result) is not dict or set(result)!=ROOT_KEYS
            or result['profile']!='approved-compose-configuration-review-v1'
            or (result['owner_id'],result['program_id'],result['policy_reference'])!=(grant.owner_id,grant.program_id,grant.policy_reference)
            or result['asset_kind']!='local_configuration'
            or result['asset_id']!=hashlib.sha256(str(grant.root).encode()).hexdigest()
            or any(result[flag] is not False for flag in ('raw_configuration_retained','runtime_validation_performed','report_eligible','automatic_execution_authorized'))
            or type(result['source_manifest']) is not dict or set(result['source_manifest'])!=set(grant.paths)
            or any(not sha(value) for value in result['source_manifest'].values())
            or type(result['files']) is not list or len(result['files'])!=len(grant.paths)):
        raise ValueError('Exact redacted configuration result required')
    seen=set();all_findings=[]
    for file in result['files']:
        if (type(file) is not dict or set(file)!=FILE_KEYS or file['profile']!=PROFILE
                or type(file['component']) is not str or file['component'] in seen
                or file['component'] not in result['source_manifest']
                or file['source_sha256']!=result['source_manifest'][file['component']]
                or type(file['service_count']) is not int or not 1<=file['service_count']<=100
                or type(file['omitted_review_fields']) is not int or not 0<=file['omitted_review_fields']<=10200
                or type(file['external_references_unresolved']) is not bool
                or file['coverage']!='direct_literal_privilege_host_network_and_known_socket_bind_declarations_only'
                or any(file[flag] is not False for flag in ('effective_configuration_resolved','runtime_validation_performed','project_code_executed',
                    'secret_values_retained','referenced_files_read','configuration_commands_executed','report_eligible','automatic_execution_authorized'))
                or type(file['network_requests']) is not int or file['network_requests']!=0
                or type(file['findings']) is not list or len(file['findings'])>1000):
            raise ValueError('Exact bounded configuration file receipt required')
        seen.add(file['component'])
        for finding in file['findings']:
            if type(finding) is not dict or set(finding)!=FINDING_KEYS:raise ValueError('Exact configuration observation required')
            rule=finding['rule_id'];field={'CFG-COMPOSE-PRIVILEGED':'privileged','CFG-COMPOSE-HOST-NETWORK':'network_mode','CFG-COMPOSE-DOCKER-SOCKET':'volumes'}.get(rule)
            if (field is None or finding['field']!=field or finding['component']!=file['component']
                    or finding['source_sha256']!=file['source_sha256'] or not sha(finding['service_sha256'])
                    or finding['observation']!=RULES[rule] or finding['status']!='suspected' or finding['severity']!='not_established'
                    or any(finding[flag] is not False for flag in ('runtime_validation_performed','report_eligible','automatic_execution_authorized'))
                    or (field=='volumes' and (type(finding['entry_index']) is not int or not 0<=finding['entry_index']<100))
                    or (field!='volumes' and finding['entry_index'] is not None)):
                raise ValueError('Bounded unvalidated configuration observation required')
            anchor=hashlib.sha256(json.dumps([PROFILE,rule,finding['service_sha256'],field],separators=(',',':')).encode()).hexdigest()
            if finding['root_cause_sha256']!=anchor:raise ValueError('Configuration occurrence identity differs')
        all_findings.extend(file['findings'])
    if len(all_findings)>1000 or result['findings']!=all_findings or len(json.dumps(result,allow_nan=False).encode())>2_000_000:
        raise ValueError('Configuration publication bound exceeded')
    return result
