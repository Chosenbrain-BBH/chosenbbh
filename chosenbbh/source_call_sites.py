"""Candidate same-file call syntax, deliberately not a resolved call graph."""
import ast
import copy
import hashlib
from .source_context import RedactedLiterals
from .source_bindings import build as binding_index, assess as assess_binding

VERSION = 'redacted-name-call-sites-v1'
MAX_CANDIDATES = 25
MAX_NODES = 2000
MAX_CALL_CHARACTERS = 2000
MAX_FINDING_CHARACTERS = 8000
MAX_SCAN_CHARACTERS = 64000
MAX_NAME_CHARACTERS = 200


def index(nodes, *, cancellation_check=None):
    functions, calls = [], {}
    for number, node in enumerate(nodes):
        if number % 128 == 0 and cancellation_check:
            cancellation_check()
        if number >= 50000:
            raise ValueError('Call syntax index limit exceeded')
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append(node)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            calls.setdefault(node.func.id, []).append(node)
    return functions, calls, binding_index(nodes, cancellation_check=cancellation_check)


def capture(syntax_index, statement, source_sha256, *, remaining_characters, cancellation_check=None):
    if cancellation_check:
        cancellation_check()
    functions, calls, bindings = syntax_index
    scopes = [node for node in functions
        if node.lineno <= statement.lineno <= getattr(node, 'end_lineno', node.lineno)]
    value = {'version': VERSION, 'status': 'unavailable', 'reason': 'no_enclosing_function',
        'source_sha256': source_sha256, 'target_function_name': None,
        'target_start_line': None, 'target_end_line': None,
        'candidate_count': None, 'captured_candidates': 0, 'candidates': [],
        'literal_values_removed': True, 'callers_resolved': False,
        'runtime_validation_performed': False, 'data_flow_analysis_performed': False,
        'coverage': 'same_file_bare_name_call_syntax_not_resolved_call_graph',
        'attribute_calls_included': False, 'other_files_included': False,
        'binding_shadowing_resolved': False}
    if not scopes:
        return value
    scope = min(scopes, key=lambda node: (node.end_lineno - node.lineno, -node.col_offset))
    if len(scope.name) > MAX_NAME_CHARACTERS:
        return dict(value, reason='target_name_limit', target_start_line=scope.lineno,
            target_end_line=scope.end_lineno)
    matches = sorted(calls.get(scope.name, []), key=lambda node: (node.lineno, node.col_offset))
    value.update(target_function_name=scope.name, target_start_line=scope.lineno,
        target_end_line=scope.end_lineno, candidate_count=len(matches), reason=None, status='captured')
    candidates, used = [], 0
    if len(matches) > MAX_CANDIDATES:
        value.update(status='partial', reason='candidate_limit')
    for call in matches[:MAX_CANDIDATES]:
        if cancellation_check:
            cancellation_check()
        row = {'line': call.lineno, 'end_line': call.end_lineno, 'column': call.col_offset,
            'status': 'unavailable', 'reason': None, 'redacted_call': None, 'redacted_call_sha256': None}
        row['lexical_name_binding'] = assess_binding(bindings, call, scope)
        for number, _ in enumerate(ast.walk(call)):
            if number % 128 == 0 and cancellation_check:
                cancellation_check()
            if number >= MAX_NODES:
                row['reason'] = 'call_node_limit'
                break
        if row['reason'] is None:
            try:
                text = ast.unparse(RedactedLiterals().visit(copy.deepcopy(call)))
            except RecursionError:
                row['reason'] = 'call_representation_unavailable'
            else:
                if len(text) > MAX_CALL_CHARACTERS:
                    row['reason'] = 'call_character_limit'
                elif used + len(text) > MAX_FINDING_CHARACTERS:
                    row['reason'] = 'finding_character_limit'
                elif used + len(text) > remaining_characters:
                    row['reason'] = 'scan_character_limit'
                else:
                    used += len(text)
                    row.update(status='captured', redacted_call=text,
                        redacted_call_sha256=hashlib.sha256(text.encode()).hexdigest())
        if row['status'] != 'captured':
            value.update(status='partial', reason=value['reason'] or row['reason'])
        candidates.append(row)
    if cancellation_check:
        cancellation_check()
    return dict(value, candidates=candidates,
        captured_candidates=sum(row['status'] == 'captured' for row in candidates))
