"""Conservative lexical name evidence, not callable identity or reachability."""
import ast

VERSION = 'bounded-lexical-name-bindings-v2'

SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda,
    ast.ClassDef, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def build(nodes, *, cancellation_check=None):
    parents, bindings, hazards = {}, {}, {}
    for number, node in enumerate(nodes):
        if number >= 50000:
            raise ValueError('Lexical binding index limit exceeded')
        if cancellation_check and number % 128 == 0:
            cancellation_check()
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    def scope(node):
        for _ in range(128):
            node = parents.get(node)
            if node is None or isinstance(node, SCOPES):
                return node
        return None

    def bind(owner, name, kind, definition=None):
        if owner is not None:
            bindings.setdefault(owner, {}).setdefault(name, []).append((kind, definition))

    for number, node in enumerate(nodes):
        if cancellation_check and number % 128 == 0:
            cancellation_check()
        owner = scope(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bind(owner, node.name, 'definition', node)
        elif isinstance(node, ast.ClassDef):
            bind(owner, node.name, 'other')
        elif isinstance(node, ast.arg):
            bind(owner, node.arg, 'parameter')
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bind(owner, node.id, 'other')
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == '*':
                    hazards.setdefault(owner, set()).add('*')
                else:
                    bind(owner, alias.asname or (alias.name.split('.')[0]
                        if isinstance(node, ast.Import) else alias.name), 'other')
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            hazards.setdefault(owner, set()).update(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bind(owner, node.name, 'other')
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'exec':
            hazards.setdefault(owner, set()).add('*')
        # Assignment expressions in comprehensions bind outside the implicit
        # scope; pattern captures add bindings not represented by Name(Store).
        if (isinstance(node, ast.NamedExpr) or type(node).__name__ in
                {'Match', 'TypeVar', 'ParamSpec', 'TypeVarTuple'}):
            cursor = owner
            for _ in range(128):
                hazards.setdefault(cursor, set()).add('*')
                if cursor is None or type(node).__name__ == 'Match':
                    break
                cursor = scope(cursor)
    return parents, bindings, hazards


def assess(index, call, target):
    parents, bindings, hazards = index
    value = {'version': VERSION, 'status': 'unavailable',
        'reason': None, 'runtime_callable_identity_verified': False,
        'execution_order_resolved': False, 'dynamic_rebinding_resolved': False}
    cursor, child, owner = call, call, None
    for _ in range(128):
        cursor = parents.get(cursor)
        if cursor is None:
            break
        if isinstance(cursor, COMPREHENSIONS):
            return dict(value, reason='comprehension_scope_not_resolved')
        if isinstance(cursor, ast.AnnAssign) and child is cursor.annotation:
            return dict(value, reason='annotation_scope_not_resolved')
        if type(cursor).__name__ in {'TypeAlias', 'TypeVar', 'ParamSpec', 'TypeVarTuple'}:
            return dict(value, reason='annotation_scope_not_resolved')
        if isinstance(cursor, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and child not in cursor.body:
            return dict(value, reason='definition_header_not_resolved')
        if isinstance(cursor, ast.Lambda) and child is not cursor.body:
            return dict(value, reason='definition_header_not_resolved')
        if owner is None and isinstance(cursor, SCOPES):
            owner = cursor
        child = cursor
    else:
        return dict(value, reason='scope_depth_limit')
    for _ in range(128):
        if owner is None:
            return dict(value, reason='no_lexical_binding_captured')
        uncertain = hazards.get(owner, set())
        if '*' in uncertain or target.name in uncertain:
            return dict(value, status='ambiguous', reason='scope_binding_controls_not_resolved')
        entries = bindings.get(owner, {}).get(target.name, [])
        if entries:
            if isinstance(owner, ast.ClassDef):
                return dict(value, status='ambiguous', reason='class_namespace_execution_order_not_resolved')
            if len(entries) == 1 and entries[0] == ('definition', target):
                return dict(value, status='candidate', reason='matching_lexical_definition')
            if any(kind == 'definition' and definition is target for kind, definition in entries):
                return dict(value, status='ambiguous', reason='multiple_lexical_bindings')
            return dict(value, status='shadowed', reason='parameter_binding' if
                all(kind == 'parameter' for kind, _ in entries) else 'different_lexical_binding')
        cursor = parents.get(owner)
        for _ in range(128):
            if cursor is None or isinstance(cursor, SCOPES):
                break
            cursor = parents.get(cursor)
        # Class namespaces are not enclosing lexical scopes of their methods
        # or nested classes. Only a directly executing class body is searched.
        while isinstance(cursor, ast.ClassDef):
            cursor = parents.get(cursor)
            for _ in range(128):
                if cursor is None or isinstance(cursor, SCOPES):
                    break
                cursor = parents.get(cursor)
        owner = cursor
    return dict(value, reason='scope_depth_limit')
