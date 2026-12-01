"""Bounded straight-line parameter reference paths; no runtime flow claims."""
import ast

VERSION = 'static-parameter-reference-paths-v5'
MAX_PATHS = 16
MAX_STEPS = 8
MAX_CHARACTERS = 8000
MAX_SCAN_CHARACTERS = 64000

LIMIT_REASONS = frozenset({'assignment_prefix_limit', 'parameter_limit', 'expression_node_limit',
    'reference_name_limit', 'reference_count_limit', 'path_count_limit', 'path_step_limit',
    'argument_name_limit', 'unresolved_reference_limit', 'reference_storage_limit'})
OMISSION_REASONS = LIMIT_REASONS | frozenset({'no_enclosing_function',
    'statement_outside_straight_line_body', 'no_direct_call_statement',
    'argument_or_assignment_value_unresolved', 'prefix_control_or_binding_unresolved',
    'assignment_target_unresolved', 'expanded_or_excessive_arguments_unresolved'})


class _Unavailable(Exception):
    pass


def review(value, source_sha256, root_cause_sha256, finding_line):
    """Minimized plan input; invalid source facts never become review proof."""
    summary = {'version': 'static-parameter-reference-review-v2', 'status': 'unavailable', 'omission_reason': None,
        'path_count': None, 'parameter_count': None, 'unresolved_argument_reference_count': None,
        'runtime_data_flow_verified': False, 'input_trust_verified': False,
        'in_place_alias_effects_verified': False, 'training_truth': False}
    if (not isinstance(value, dict) or value.get('version') != VERSION or value.get('status') not in ('captured','unavailable')
            or not isinstance(source_sha256, str) or len(source_sha256) != 64
            or any(char not in '0123456789abcdef' for char in source_sha256)
            or value.get('source_sha256') != source_sha256
            or not isinstance(root_cause_sha256, str) or len(root_cause_sha256) != 64
            or any(char not in '0123456789abcdef' for char in root_cause_sha256)
            or value.get('root_cause_sha256') != root_cause_sha256
            or value.get('coverage') != 'direct_call_arguments_and_straight_line_local_assignment_references'
            or any(value.get(field) is not False for field in ('project_code_executed',
                'runtime_data_flow_verified', 'input_trust_verified', 'sanitizer_effectiveness_verified',
                'expression_value_semantics_verified', 'in_place_alias_effects_verified', 'training_truth'))
            or not isinstance(value.get('paths'), list) or len(value['paths']) > MAX_PATHS
            or not isinstance(value.get('unresolved_argument_references'), list)
            or len(value['unresolved_argument_references']) > 64):
        return summary
    start, end = value.get('statement_line'), value.get('statement_end_line')
    if (type(start) is not int or type(end) is not int or type(finding_line) is not int
            or not 1 <= start <= finding_line <= end <= 2000000):
        return summary
    if value['status'] == 'unavailable':
        reason = value.get('reason')
        stored = value.get('stored_identifier_characters', 0)
        if (not isinstance(reason, str) or reason not in OMISSION_REASONS
                or value['paths'] or value['unresolved_argument_references']
                or type(stored) is not int or stored != 0):
            return summary
        return dict(summary, omission_reason=reason)
    if value.get('reason') is not None:
        return summary
    def name_valid(name):
        return isinstance(name, str) and 1 <= len(name) <= 200 and name.isidentifier()
    def argument_valid(name):
        return name_valid(name) or (isinstance(name, str) and name.isascii() and name.isdecimal()
            and len(name) <= 2 and str(int(name)) == name and 0 <= int(name) < 64)
    characters, parameters = 0, set()
    for row in value['paths']:
        if (not isinstance(row, dict) or not argument_valid(row.get('argument'))
                or not name_valid(row.get('parameter')) or not isinstance(row.get('steps'), list)
                or not 2 <= len(row['steps']) <= MAX_STEPS):
            return summary
        steps = row['steps']
        for index, step in enumerate(steps):
            expected = {'parameter'} if index == 0 else {'argument_reference'} if index == len(steps)-1 else {'assignment','augmented_assignment'}
            if (not isinstance(step, dict) or not isinstance(step.get('kind'), str) or step.get('kind') not in expected
                    or not name_valid(step.get('name')) or type(step.get('line')) is not int
                    or not 1 <= step['line'] <= 2000000):
                return summary
            characters += len(step['name'])
        if (steps[0]['name'] != row['parameter']
                or not start <= steps[-1]['line'] <= end
                or any(left['line'] > right['line'] for left, right in zip(steps, steps[1:]))):
            return summary
        parameters.add(row['parameter'])
        characters += len(row['argument'])
    for row in value['unresolved_argument_references']:
        if not isinstance(row, dict) or not argument_valid(row.get('argument')) or not name_valid(row.get('name')):
            return summary
        characters += len(row['argument']) + len(row['name'])
    if (type(value.get('stored_identifier_characters')) is not int
            or value['stored_identifier_characters'] != characters or characters > MAX_CHARACTERS):
        return summary
    return dict(summary, status='captured', path_count=len(value['paths']), parameter_count=len(parameters),
        unresolved_argument_reference_count=len(value['unresolved_argument_references']))


def capture(nodes, statement, source_sha256, *, root_cause_sha256, remaining_characters, cancellation_check=None):
    value = {'version': VERSION, 'status': 'unavailable', 'reason': None,
        'source_sha256': source_sha256, 'root_cause_sha256': root_cause_sha256,
        'statement_line': statement.lineno, 'statement_end_line': statement.end_lineno,
        'paths': [], 'unresolved_argument_references': [],
        'coverage': 'direct_call_arguments_and_straight_line_local_assignment_references',
        'project_code_executed': False, 'runtime_data_flow_verified': False,
        'input_trust_verified': False, 'sanitizer_effectiveness_verified': False,
        'expression_value_semantics_verified': False, 'in_place_alias_effects_verified': False,
        'training_truth': False}
    scopes = [node for node in nodes if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= statement.lineno <= node.end_lineno]
    if not scopes:
        return dict(value, reason='no_enclosing_function')
    scope = min(scopes, key=lambda node: (node.end_lineno-node.lineno, -node.col_offset))
    if statement not in scope.body:
        return dict(value, reason='statement_outside_straight_line_body')
    call = statement.value if isinstance(statement, (ast.Expr, ast.Return, ast.Assign, ast.AnnAssign)) else None
    if not isinstance(call, ast.Call):
        return dict(value, reason='no_direct_call_statement')
    prefix = scope.body[:scope.body.index(statement)]
    if len(prefix) > 64:
        return dict(value, reason='assignment_prefix_limit')
    parameters = list(scope.args.posonlyargs) + list(scope.args.args) + list(scope.args.kwonlyargs)
    parameters += [node for node in (scope.args.vararg, scope.args.kwarg) if node is not None]
    if len(parameters) > 64 or any(len(node.arg) > 200 for node in parameters):
        return dict(value, reason='parameter_limit')
    env = {node.arg: [[{'kind': 'parameter', 'name': node.arg, 'line': node.lineno}]] for node in parameters}
    unresolved_names = set()
    visited = 0

    def references(expression):
        nonlocal visited
        names = set()
        for node in ast.walk(expression):
            visited += 1
            if visited % 128 == 0 and cancellation_check:
                cancellation_check()
            if visited > 2000:
                raise _Unavailable('expression_node_limit')
            # Calls, attributes/subscripts and comprehensions can transform or
            # resolve values dynamically; do not invent paths through them.
            if isinstance(node, (ast.Call, ast.Attribute, ast.Subscript, ast.Lambda,
                    ast.NamedExpr, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
                    ast.Await, ast.Yield, ast.YieldFrom)):
                raise _Unavailable('argument_or_assignment_value_unresolved')
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if len(node.id) > 200:
                    raise _Unavailable('reference_name_limit')
                names.add(node.id)
                if len(names) > 64:
                    raise _Unavailable('reference_count_limit')
        return sorted(names)

    try:
        if cancellation_check:
            cancellation_check()
        for item in prefix:
            if isinstance(item, ast.Pass) or (isinstance(item, ast.Expr)
                    and isinstance(item.value, ast.Constant) and isinstance(item.value.value, str)):
                continue
            augmented = isinstance(item, ast.AugAssign)
            if isinstance(item, ast.Assign):
                targets, expression = item.targets, item.value
            elif augmented:
                targets, expression = [item.target], item.value
            elif isinstance(item, ast.AnnAssign) and item.value is not None:
                targets, expression = [item.target], item.value
            else:
                raise _Unavailable('prefix_control_or_binding_unresolved')
            if not 1 <= len(targets) <= 16:
                raise _Unavailable('assignment_target_unresolved')
            # Match only literal sequence syntax, never arbitrary iterables.
            # Resolve every RHS against the pre-assignment environment, then
            # apply targets left-to-right (including swaps/repeated names).
            bindings, pending = [], [(target, expression, 0) for target in reversed(targets)]
            while pending:
                target, rhs, depth = pending.pop()
                if isinstance(target, ast.Name) and len(target.id) <= 200:
                    bindings.append((target, rhs))
                    if len(bindings) > 16:
                        raise _Unavailable('assignment_target_unresolved')
                elif (not augmented and depth < 8 and isinstance(target, (ast.Tuple, ast.List))
                        and isinstance(rhs, (ast.Tuple, ast.List))
                        and 1 <= len(target.elts) == len(rhs.elts) <= 16
                        and not any(isinstance(node, ast.Starred) for node in rhs.elts)):
                    pending.extend((left, right, depth+1) for left, right in reversed(list(zip(target.elts, rhs.elts))))
                else:
                    raise _Unavailable('assignment_target_unresolved')
            resolved = []
            for target, rhs in bindings:
                names = references(rhs)
                if augmented:
                    # In-place behavior and earlier alias effects are unverified.
                    names = sorted(set(names) | {target.id})
                    if len(names) > 64:
                        raise _Unavailable('reference_count_limit')
                unresolved_value = any(name not in env or name in unresolved_names for name in names)
                paths = [path for name in names for path in env.get(name, [])]
                if len(paths) > MAX_PATHS:
                    raise _Unavailable('path_count_limit')
                resolved.append((target, paths, unresolved_value))
            for target, paths, unresolved_value in resolved:
                if unresolved_value:
                    unresolved_names.add(target.id)
                else:
                    unresolved_names.discard(target.id)
                env[target.id] = [path + [
                    {'kind': 'augmented_assignment' if augmented else 'assignment', 'name': target.id, 'line': item.lineno}] for path in paths]
                if env[target.id] and any(len(path) >= MAX_STEPS for path in env[target.id]):
                    raise _Unavailable('path_step_limit')
        arguments = [(str(index), expression) for index, expression in enumerate(call.args)] + [
            (keyword.arg, keyword.value) for keyword in call.keywords]
        if len(arguments) > 64 or any(name is None or isinstance(expression, ast.Starred)
                for name, expression in arguments):
            raise _Unavailable('expanded_or_excessive_arguments_unresolved')
        paths, unresolved, characters = [], [], 0
        for argument, expression in arguments:
            if len(argument) > 200:
                raise _Unavailable('argument_name_limit')
            for name in references(expression):
                if name not in env or name in unresolved_names:
                    unresolved.append({'argument': argument, 'name': name})
                    if len(unresolved) > 64:
                        raise _Unavailable('unresolved_reference_limit')
                    characters += len(argument) + len(name)
                if name in env:
                    for path in env[name]:
                        if len(paths) >= MAX_PATHS:
                            raise _Unavailable('path_count_limit')
                        steps = path + [{'kind': 'argument_reference', 'name': name, 'line': call.lineno}]
                        characters += sum(len(step['name']) for step in steps) + len(argument)
                        paths.append({'argument': argument, 'parameter': path[0]['name'], 'steps': steps})
                if characters > min(MAX_CHARACTERS, remaining_characters):
                    raise _Unavailable('reference_storage_limit')
        if cancellation_check:
            cancellation_check()
        return dict(value, status='captured', reason=None, paths=paths,
            unresolved_argument_references=unresolved, stored_identifier_characters=characters)
    except _Unavailable as exc:
        # Only fixed reasons from this analyzer are retained; no source values.
        return dict(value, reason=str(exc))
