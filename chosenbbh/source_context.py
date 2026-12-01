"""Bounded lexical context from captured ASTs; no runtime/data-flow claims."""
import ast
import copy
import hashlib

VERSION = 'redacted-lexical-context-v1'
MAX_NODES = 2000
MAX_CHARACTERS = 8000
MAX_SCAN_CHARACTERS = 64000


class RedactedLiterals(ast.NodeTransformer):
    def visit_Constant(self, node):
        if node.value is not None and not isinstance(node.value, bool):
            return ast.copy_location(ast.Constant(value='<redacted ' + type(node.value).__name__ + ' literal>'), node)
        return node


def capture(nodes, statement, source_sha256, *, remaining_characters, cancellation_check=None):
    """Select the innermost lexical function, otherwise the flagged statement.

    Decorators, defaults and nested definitions are syntax only. Other files,
    caller resolution, runtime imports, values and reachability are not inferred.
    Omit oversized scopes rather than returning a misleading partial function.
    """
    scopes = [node for node in nodes if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= statement.lineno <= getattr(node, 'end_lineno', node.lineno)]
    scope = min(scopes, key=lambda node: (node.end_lineno - node.lineno, -node.col_offset)) if scopes else statement
    value = {'version': VERSION, 'status': 'unavailable', 'reason': None,
        'source_sha256': source_sha256, 'scope_kind': 'function' if scopes else 'statement',
        'start_line': scope.lineno, 'end_line': scope.end_lineno,
        'statement_line': statement.lineno, 'redacted_ast': None, 'redacted_ast_sha256': None,
        'literal_values_removed': True, 'runtime_validation_performed': False,
        'data_flow_analysis_performed': False, 'callers_resolved': False,
        'coverage': 'innermost_lexical_function_or_statement_not_complete_execution_context'}
    for index, _ in enumerate(ast.walk(scope)):
        if index % 128 == 0 and cancellation_check:
            cancellation_check()
        if index >= MAX_NODES:
            return dict(value, reason='scope_node_limit')
    if remaining_characters <= 0:
        return dict(value, reason='scan_context_limit')
    try:
        text = ast.unparse(RedactedLiterals().visit(copy.deepcopy(scope)))
    except RecursionError:
        return dict(value, reason='scope_representation_unavailable')
    if cancellation_check:
        cancellation_check()
    if len(text) > MAX_CHARACTERS:
        return dict(value, reason='scope_character_limit')
    if len(text) > remaining_characters:
        return dict(value, reason='scan_context_limit')
    return dict(value, status='captured', redacted_ast=text,
        redacted_ast_sha256=hashlib.sha256(text.encode()).hexdigest())
