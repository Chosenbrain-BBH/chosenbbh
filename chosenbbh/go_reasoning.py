"""Separate minimized Go advisory input; no provider dispatch or authorization."""
import hashlib
import json
import re

from .reasoning import AdvisoryReasoner, ModelRequest, SYSTEM_INSTRUCTION, _digest, _bounded_text
from .research_requirements import requirements
from .go_source_context import VERSION as CONTEXT_VERSION

VERSION = 'go-static-advisory-v1'
INSTRUCTION = SYSTEM_INSTRUCTION + '\nGo context is redacted lexical syntax. Boolean identifiers, import aliases, custom verification, callers and runtime effects are not semantically resolved.\n'
TOKEN = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_]*|<redacted_(?:interpreted_string_literal|raw_string_literal|rune_literal|int_literal|float_literal|imaginary_literal)>|<unavailable_identifier>|[{}()\[\].,:;]|:=|==|!=|<=|>=|&&|\|\||<<|>>|&\^|\+\+|--|<-|\.\.\.|[+*/%&|^!<>~=-])', re.ASCII)
SUPPORTED_RULES = ('GO-TLS-VERIFY', 'GO-EXEC-CONTROL')


def profile_sha256():
    # Expanded rule disclosure requires a newly matching funded profile. Existing
    # TLS-only price/egress bindings cannot silently authorize the broader input.
    return _digest([VERSION, INSTRUCTION, 'bounded_redacted_go_context', 12000, 30, 20000, 2000, SUPPORTED_RULES])


def build_request(result, finding):
    digest = finding.get('source_sha256')
    component = _bounded_text(finding.get('component'), 500)
    line = finding.get('line')
    if (not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)
            or result.get('source_language') != 'go'
            or result.get('source_manifest', {}).get(component) != digest
            or finding.get('rule_id') not in SUPPORTED_RULES or finding.get('status') != 'suspected'
            or type(line) is not int or not 1 <= line <= 1000000
            or finding.get('runtime_validation_performed') is not False
            or finding.get('report_eligible') is not False):
        raise ValueError('Matching unvalidated Go observation required')
    rule = finding['rule_id']
    expected = list(requirements(rule))
    validation = finding.get('validation', {})
    if (validation.get('validation_performed') is not False
            or validation.get('vulnerability_status') != 'insufficient_evidence'
            or validation.get('missing_evidence') != expected):
        raise ValueError('Go advisory cannot replace validation')
    context = finding.get('source_context', {})
    text = context.get('redacted_syntax')
    if (context.get('version') != CONTEXT_VERSION or context.get('status') != 'captured'
            or context.get('reason') is not None or context.get('source_sha256') != digest
            or context.get('statement_line') != line
            or context.get('scope_kind') not in {'function_declaration', 'method_declaration', 'func_literal', 'composite_literal'}
            or context.get('literal_values_removed') is not True
            or any(context.get(key) is not False for key in ('runtime_validation_performed', 'data_flow_analysis_performed', 'callers_resolved'))
            or type(text) is not str or not 1 <= len(text) <= 8000
            or text != ' '.join(text.split(' ')) or any(not TOKEN.fullmatch(t) for t in text.split(' '))
            or context.get('redacted_syntax_sha256') != hashlib.sha256(text.encode()).hexdigest()):
        raise ValueError('Complete bounded redacted Go context required')
    start, end = context.get('start_line'), context.get('end_line')
    if type(start) is not int or type(end) is not int or not 1 <= start <= line <= end <= 1000000:
        raise ValueError('Go context location differs')
    evidence_id = _digest([component, digest, rule, line])
    evidence = {'version': VERSION, 'evidence_id': evidence_id, 'method': 'local_static_analysis',
        'rule_id': rule, 'source_sha256': digest, 'line': line,
        'context': {key: context[key] for key in ('version', 'scope_kind', 'start_line', 'end_line',
            'redacted_syntax', 'redacted_syntax_sha256')},
        'literal_values_removed': True, 'runtime_validation_performed': False,
        'type_resolution_performed': False, 'demonstrated_impact': None,
        'required_evidence': expected, 'duplicate_evidence_available': False}
    # Bind the exact stored authority text, including permitted whitespace;
    # normalization would disagree with durable admission's original grant.
    owner, program, policy = (result.get(key) for key in ('owner_id','program_id','policy_reference'))
    for value, limit in ((owner,100),(program,200),(policy,6000)):
        _bounded_text(value,limit)
        if len(value)>limit:raise ValueError('Bounded exact Go authority required')
    binding = _digest([owner, program, policy, evidence])
    encoded = json.dumps(evidence, sort_keys=True, ensure_ascii=True, allow_nan=False)
    request = ModelRequest(INSTRUCTION, encoded, _digest([VERSION, INSTRUCTION, encoded, binding]))
    return request, evidence_id, binding


def verify_request(request, result, finding):
    expected, evidence_id, binding = build_request(result, finding)
    if type(request) is not ModelRequest or request != expected:
        raise ValueError('Go advisory request or limits differ from fixed profile')
    return evidence_id, binding


def validate_request(request, owner, program, policy_reference):
    """Recheck the exact minimized wire format at durable egress admission."""
    if type(request) is not ModelRequest or type(request.evidence_json) is not str or len(request.evidence_json.encode()) > 16000:
        raise ValueError('Bounded Go advisory request required')
    evidence = json.loads(request.evidence_json)
    if not isinstance(evidence, dict):
        raise ValueError('Go advisory evidence object required')
    context = evidence.get('context')
    if not isinstance(context, dict):
        raise ValueError('Go advisory context required')
    synthetic = {'source_language':'go', 'owner_id':owner, 'program_id':program,
        'policy_reference':policy_reference, 'source_manifest':{'scope-check':evidence.get('source_sha256')}}
    finding = {'component':'scope-check', 'source_sha256':evidence.get('source_sha256'),
        'line':evidence.get('line'), 'rule_id':evidence.get('rule_id'), 'status':'suspected',
        'report_eligible':False, 'runtime_validation_performed':False,
        'validation':{'validation_performed':False, 'vulnerability_status':'insufficient_evidence',
            'missing_evidence':evidence.get('required_evidence')},
        'source_context':dict(context, status='captured', reason=None,
            source_sha256=evidence.get('source_sha256'), statement_line=evidence.get('line'),
            literal_values_removed=True, runtime_validation_performed=False,
            data_flow_analysis_performed=False, callers_resolved=False)}
    template = json.loads(build_request(synthetic, finding)[0].evidence_json)
    identifier = evidence.get('evidence_id')
    if type(identifier) is not str or not re.fullmatch(r'[0-9a-f]{64}', identifier):
        raise ValueError('Go evidence identity required')
    template['evidence_id'] = identifier
    encoded = json.dumps(template, sort_keys=True, ensure_ascii=True, allow_nan=False)
    binding = _digest([owner, program, policy_reference, template])
    expected = ModelRequest(INSTRUCTION, encoded, _digest([VERSION, INSTRUCTION, encoded, binding]))
    if request != expected:
        raise ValueError('Go advisory wire scope, fields or limits differ')
    return len(encoded.encode())


class GoAdvisoryReasoner(AdvisoryReasoner):
    """Use the same bounded, checkpointed hypothesis processing as Python.

    Production dispatch still needs its independently bound Go authorization;
    this class does not select providers, issue permissions or change queues.
    """
    version = VERSION

    def prepare(self, result, finding):
        return build_request(result, finding)
