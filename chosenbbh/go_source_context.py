"""Bounded redacted lexical Go context; no execution or semantic resolution."""
import hashlib
import re

VERSION = 'go-redacted-lexical-context-v1'
MAX_NODES = 2000
MAX_CHARACTERS = 8000
MAX_SCAN_CHARACTERS = 64000
LITERALS = frozenset({'interpreted_string_literal', 'raw_string_literal',
    'rune_literal', 'int_literal', 'float_literal', 'imaginary_literal'})
SYMBOLS = frozenset({'identifier', 'type_identifier', 'field_identifier',
    'package_identifier'})


def capture(statement, content, source_sha256, *, remaining_characters,
            cancellation_check=None):
    scope = statement
    parent = statement.parent
    depth = 0
    while parent is not None:
        depth += 1
        if depth > 128:
            raise ValueError('Go context depth allowance exceeded')
        if cancellation_check:
            cancellation_check()
        if parent.type in ('function_declaration', 'method_declaration', 'func_literal'):
            scope = parent
            break
        parent = parent.parent
    value = {'version': VERSION, 'status': 'unavailable', 'reason': None,
        'source_sha256': source_sha256, 'scope_kind': scope.type,
        'start_line': scope.start_point.row + 1, 'end_line': scope.end_point.row + 1,
        'statement_line': statement.start_point.row + 1,
        'redacted_syntax': None, 'redacted_syntax_sha256': None,
        'literal_values_removed': True, 'runtime_validation_performed': False,
        'data_flow_analysis_performed': False, 'callers_resolved': False,
        'coverage': 'innermost_lexical_function_or_literal_not_execution_context'}
    if remaining_characters <= 0:
        return dict(value, reason='scan_context_limit')
    stack = [scope]
    parts = []
    size = 0
    count = 0
    while stack:
        node = stack.pop()
        count += 1
        if count % 128 == 0 and cancellation_check:
            cancellation_check()
        if count > MAX_NODES:
            return dict(value, reason='scope_node_limit')
        if node.type == 'comment':
            continue
        if node.type in LITERALS:
            token = '<redacted_' + node.type + '>'
        elif node.children:
            stack.extend(reversed(node.children))
            continue
        elif node.type in SYMBOLS:
            raw = content[node.start_byte:node.end_byte]
            token = raw.decode('ascii') if len(raw) <= 200 and re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*', raw) else '<unavailable_identifier>'
        else:
            # Grammar token kinds, never bytes from unknown leaf nodes.
            token = node.type
        size += len(token) + int(bool(parts))
        if size > MAX_CHARACTERS:
            return dict(value, reason='scope_character_limit')
        if size > remaining_characters:
            return dict(value, reason='scan_context_limit')
        parts.append(token)
    if cancellation_check:
        cancellation_check()
    text = ' '.join(parts)
    return dict(value, status='captured', redacted_syntax=text,
        redacted_syntax_sha256=hashlib.sha256(text.encode()).hexdigest())
