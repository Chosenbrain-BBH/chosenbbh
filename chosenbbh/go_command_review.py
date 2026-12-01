"""Bounded os/exec source observations; no taint, type or execution verdict.

It accepts parser nodes from captured source, never executes Go code.
"""
import hashlib
import json

from .go_security_review import TLSReview, unwrap_parentheses
from .go_source_context import capture

PROFILE = 'go-command-construction-review-v1'
RULE = 'GO-EXEC-CONTROL'
REFERENCE = 'https://pkg.go.dev/os/exec'
LITERALS = {'interpreted_string_literal', 'raw_string_literal', 'rune_literal',
    'int_literal', 'float_literal', 'imaginary_literal', 'true', 'false', 'nil'}
PREDECLARED = {'true', 'false', 'nil'}
# Recognize only exact documented-style invocations. No escaping, substitutions
# or platform semantics are inferred from arbitrary string contents.
SHELLS = {'sh', '/bin/sh', 'bash', '/bin/bash'}
FLAGS = {'-c'}


class CommandReview(TLSReview):
    def visit(self, node):
        self.declaration(node)
        if node.type == 'import_spec':
            path = node.child_by_field_name('path'); alias = node.child_by_field_name('name')
            raw = self.content[path.start_byte:path.end_byte] if path else b''
            target = raw in (b'"os/exec"', b'`os/exec`')
            name = self.symbol(alias) if alias else ('exec' if target else None)
            if name:
                if len(self.imports) >= 1000:
                    raise ValueError('Go command import allowance exceeded')
                self.imports[name] = target if name not in self.imports else False
            return
        if node.type != 'call_expression': return
        function = unwrap_parentheses(node.child_by_field_name('function'),self.cancellation_check)
        if function is None or function.type != 'selector_expression': return
        alias = self.symbol(function.child_by_field_name('operand'))
        member = self.symbol(function.child_by_field_name('field'))
        if alias is None or member not in ('Command', 'CommandContext'): return
        arguments = node.child_by_field_name('arguments')
        args = [unwrap_parentheses(child,self.cancellation_check) for child in arguments.named_children if child.type != 'comment'] if arguments else []
        # Context is not an executable argument. Variadic expansions remain
        # unresolved syntax; their contents are neither read nor evaluated.
        args = args[1:] if member == 'CommandContext' else args
        # Predeclared identifiers may be shadowed by declarations discovered
        # later in this file or another captured file in the same package.
        if not args or all(arg.type in LITERALS-PREDECLARED for arg in args): return
        if len(self.candidates) >= 1000:
            raise ValueError('Go command review allowance exceeded')
        self.candidates.append((node, alias, member, args))

    def fixed_token(self, node, allowed):
        if node.type not in ('interpreted_string_literal', 'raw_string_literal'): return False
        raw = self.content[node.start_byte:node.end_byte]
        return any(raw in (('"' + item + '"').encode(), ('`' + item + '`').encode()) for item in allowed)

    def identity(self, statement):
        stack=[statement];tokens=[];count=0
        while stack:
            node=unwrap_parentheses(stack.pop(),self.cancellation_check);count+=1
            if count%128==0 and self.cancellation_check:self.cancellation_check()
            if count>2000:raise ValueError('Go command identity allowance exceeded')
            if node.type=='comment':continue
            if node.type in LITERALS:tokens.append([node.type]);continue
            if node.children:stack.extend(reversed(node.children));continue
            tokens.append([node.type,self.symbol(node)])
        scopes=[];parent=statement.parent;depth=0
        while parent is not None:
            depth+=1
            if depth>128:raise ValueError('Go command scope allowance exceeded')
            if parent.type in ('function_declaration','method_declaration','var_spec'):
                scopes.append([parent.type,self.symbol(parent.child_by_field_name('name'))])
                receiver=parent.child_by_field_name('receiver')
                if receiver is not None:
                    pending=[receiver];types=[];visited=0
                    while pending:
                        item=pending.pop();visited+=1
                        if visited>64:raise ValueError('Go command receiver allowance exceeded')
                        if item.type=='type_identifier':types.append(self.symbol(item))
                        pending.extend(reversed(item.named_children))
                    scopes.append(['receiver_type_symbols',types])
            parent=parent.parent
        return [scopes,tokens]

    def findings(self, cancellation_check=None, package_bindings=None, remaining_context_characters=64000):
        rows = []; consumed = 0
        package_bindings = self.package_bindings if package_bindings is None else package_bindings
        for node, alias, member, args in self.candidates:
            if cancellation_check: cancellation_check()
            if self.imports.get(alias) is not True or self.shadowed(alias, node, self.package_bindings): continue
            literal = [arg.type in LITERALS and (arg.type not in PREDECLARED
                or not self.shadowed(arg.type,arg,package_bindings)) for arg in args]
            if all(literal):continue
            context = capture(node, self.content, self.digest,
                remaining_characters=remaining_context_characters-consumed,
                cancellation_check=cancellation_check)
            consumed += len(context['redacted_syntax'] or '')
            kinds = [arg.type for arg in args[:20]]
            explicit_shell = len(args) >= 3 and self.fixed_token(args[0], SHELLS) and self.fixed_token(args[1], FLAGS)
            evidence = {'version': PROFILE, 'import_path': 'os/exec', 'constructor': member,
                'argument_count': len(args), 'argument_kinds': kinds,
                'argument_kinds_truncated': len(args)>20,
                'executable_expression_nonliteral': not literal[0],
                'nonliteral_argument_indexes': [i for i,known_literal in enumerate(literal[:20]) if not known_literal],
                'explicit_shell_token_pattern': explicit_shell,
                'implicit_shell_execution_inferred': False,
                'lexical_declaration_shadow_check_performed': True,
                'type_resolution_performed': False, 'untrusted_input_flow_verified': False,
                'command_started_verified': False, 'argument_values_retained': False}
            # Context has redacted literal values and keeps enclosing symbols.
            # This identity groups structural leads; it never proves duplication.
            anchor = [RULE, member, evidence['executable_expression_nonliteral'],
                explicit_shell, self.identity(node)]
            rows.append({'component':self.path, 'line':node.start_point.row+1,
                'rule_id':RULE, 'category':{'name':'External command input review'},
                'severity':'not_established', 'confidence':'structural_observation_only',
                'observation':'Imported os/exec command construction contains nonliteral input; input control and actual execution require review',
                'status':'suspected', 'source_sha256':self.digest,
                'root_cause_sha256':hashlib.sha256(json.dumps(anchor,separators=(',',':')).encode()).hexdigest(),
                'command_evidence':evidence, 'reference':REFERENCE, 'source_context':context,
                'runtime_validation_performed':False, 'report_eligible':False})
        return rows
