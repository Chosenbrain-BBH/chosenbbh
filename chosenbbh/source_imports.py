"""Bounded import syntax inventory from already approved Python snapshot bytes."""
import ast
import hashlib
import json

VERSION = 'observed-python-imports-v1'
MAX_IMPORTS = 2000
MAX_NODES_PER_FILE = 50000


def inventory(sources, *, cancellation_check=None):
    files, roots = [], {}
    stored, omitted, dynamic = 0, 0, 0
    complete = True
    manifest = {name: hashlib.sha256(content).hexdigest() for name, content in sources.items()}
    for component in sorted(sources):
        if cancellation_check:
            cancellation_check()
        imports = []
        status = 'parsed'
        try:
            tree = ast.parse(sources[component])
        except (SyntaxError, RecursionError, ValueError):
            tree = None
            status = 'parse_unavailable'
            complete = False
        if tree is not None:
            for index, node in enumerate(ast.walk(tree)):
                if index >= MAX_NODES_PER_FILE:
                    status = 'syntax_limit'
                    complete = False
                    break
                if cancellation_check and index % 256 == 0:
                    cancellation_check()
                entries = []
                if isinstance(node, ast.Import):
                    entries = [(alias.name, 0, 'import') for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    entries = [(node.module or '', node.level, 'from_import')]
                elif isinstance(node, ast.Call) and (
                        isinstance(node.func, ast.Name) and node.func.id == '__import__'
                        or isinstance(node.func, ast.Attribute) and node.func.attr == 'import_module'):
                    # Count named call syntax only; never retain/resolve its literal arguments.
                    dynamic += 1
                for entry_index, (module, level, kind) in enumerate(entries):
                    if cancellation_check and entry_index % 256 == 0:
                        cancellation_check()
                    if stored >= MAX_IMPORTS or len(module) > 2000:
                        omitted += 1
                        complete = False
                        continue
                    imports.append({'module': module, 'relative_level': level,
                        'kind': kind, 'line': node.lineno})
                    stored += 1
                    if level == 0 and module:
                        root = module.split('.')[0]
                        roots[root] = roots.get(root, 0) + 1
        files.append({'component': component, 'source_sha256': manifest[component],
            'parse_status': status, 'imports': sorted(imports,
                key=lambda item: (item['line'], item['module'], item['relative_level'], item['kind']))})
    modules = [{'import_root': root, 'observed_occurrences': count,
        'local_source_candidates': sorted(name for name in sources
            if name == root + '.py' or name.startswith(root + '/')),
        'resolution_status': 'not_resolved', 'installed_version': None}
        for root, count in sorted(roots.items())]
    if cancellation_check:
        cancellation_check()
    return {'version': VERSION, 'method': 'approved_python_snapshot_import_syntax',
        'source_manifest_sha256': hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest(),
        'files': files, 'modules': modules, 'stored_imports': stored,
        'omitted_imports': omitted, 'syntax_inventory_complete': complete,
        'named_dynamic_import_calls': dynamic, 'dynamic_import_resolution': 'not_performed',
        'coverage': 'python_import_statements_only_not_runtime_dependencies',
        'package_versions': None, 'advisory_matches': None, 'vulnerability_status': 'not_assessed',
        'project_code_executed': False, 'network_requests': 0}
