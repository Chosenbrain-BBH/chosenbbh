"""Bounded Go syntax facts from captured bytes; never execute research code."""
import hashlib
from importlib.metadata import version
from pathlib import PurePosixPath
import re

PROFILE = 'go-redacted-syntax-inventory-v1'
PACKAGES = {'tree-sitter':'0.25.2', 'tree-sitter-go':'0.25.0'}


def inventory_repository(grant, owner_id, program_id, *, cancellation_check=None, security_review=False):
    """Apply the existing authorization/capture boundary to explicit Go grants."""
    from .research import capture_repository
    from .policy import PolicyDenied
    grant.require(owner_id, program_id)
    if grant.source_language != 'go' or grant.dependency_manifests:
        raise PolicyDenied('Go syntax inventory requires an explicit Go source-only grant')
    sources, _ = capture_repository(grant, owner_id, program_id, cancellation_check=cancellation_check)
    result = inventory(sources, cancellation_check=cancellation_check, security_review=security_review)
    grant.require(owner_id, program_id)
    return dict(result, owner_id=owner_id, program_id=program_id, source_language='go',
        policy_reference=grant.policy_reference, asset_kind='local_repository',
        asset_id=hashlib.sha256(str(grant.root).encode()).hexdigest())


def inventory(sources, *, cancellation_check=None, security_review=False):
    """Facts are lexical observations, not compiler/type/reachability evidence.

    Input capture/ownership is the caller's existing responsibility. This adapter
    takes only immutable bytes: no repository installation, configuration, Go
    toolchain, imports, network access or project code execution is involved.
    """
    if type(security_review) is not bool:raise ValueError('Explicit Go review mode required')
    if type(sources) is not dict or not 1 <= len(sources) <= 200:
        raise ValueError('Bounded captured Go source mapping required')
    sources = dict(sources); total = 0
    for name, content in sources.items():
        if (type(name) is not str or not re.fullmatch(r'[A-Za-z0-9_.\-/]{1,500}', name)
                or not name.endswith('.go') or str(PurePosixPath(name)) != name
                or PurePosixPath(name).is_absolute() or any(p in ('.', '..', '.git') for p in PurePosixPath(name).parts)
                or type(content) is not bytes or len(content) > 1000000):
            raise ValueError('Canonical captured Go source required')
        total += len(content)
    if total > 2000000:
        raise ValueError('Captured Go byte allowance exceeded')
    if cancellation_check: cancellation_check()
    if any(version(name) != expected for name, expected in PACKAGES.items()):
        raise RuntimeError('Reviewed Go parser versions required')
    from tree_sitter import Language, Parser
    import tree_sitter_go
    language = Language(tree_sitter_go.language())
    parser = Parser(language)
    result = {'version':PROFILE, 'parser_versions':dict(PACKAGES), 'source_manifest':{},
        'analyzed_files':len(sources), 'source_bytes':total, 'files':[],
        'source_code_executed':False, 'compiler_checks_performed':False,
        'type_resolution_performed':False, 'runtime_validation_performed':False,
        'security_assessment_performed':False, 'literal_values_included':False,
        'finding_eligibility_verified':False, 'coverage':'Go syntax inventory only'}
    result['identifier_rendering'] = 'bounded_ascii_symbols_or_unavailable'
    if security_review:
        result.update(findings=[],security_review_profile='go-source-security-review-v1',
            security_review_profiles=['go-tls-configuration-review-v1','go-command-construction-review-v1'],
            tool='go-source-security-review',tool_version='go-source-security-review-v1',scan_outcome='scanned',
            security_review_complete=False,security_review_file_count=0,literal_values_included=True,
            literal_value_policy='fixed_boolean_and_nil_tokens_only_no_strings_or_numbers',
            security_review_limitations=['direct_imported_Config_literals_only','no_type_alias_or_assignment_flow_resolution',
                'lexical_shadow_checks_not_compiler_identifier_resolution',
                'no_configuration_usage_or_custom_callback_correctness_proof',
                'direct_os_exec_constructor_calls_only_no_alias_or_taint_flow',
                'command_construction_does_not_prove_process_start_or_shell_injection'],
            coverage='Go syntax plus bounded lexical TLS and command construction review')
    total_nodes = 0
    reviews=[];package_bindings={}
    for name, content in sorted(sources.items()):
        if cancellation_check: cancellation_check()
        fingerprint = hashlib.sha256(content).hexdigest()
        result['source_manifest'][name] = fingerprint
        row = {'path':name, 'source_sha256':fingerprint, 'test_file_name':name.endswith('_test.go'),
            'status':'encoding_unavailable', 'functions':[], 'calls':[], 'imports':0,
            'call_count':0, 'function_count':0, 'details_truncated':False}
        result['files'].append(row)
        try: content.decode('utf-8')
        except UnicodeError: continue
        tree = parser.parse(content); root = tree.root_node
        row['status'] = 'syntax_errors' if root.has_error else 'syntax_tree_parsed'
        from .go_security_review import TLSReview
        from .go_command_review import CommandReview
        review=TLSReview(content,name,fingerprint,cancellation_check) if security_review and not root.has_error else None
        command_review=CommandReview(content,name,fingerprint,cancellation_check) if review is not None else None
        line_bound = content.count(b'\n') + 1
        stack = [root]; nodes = 0
        def identifier(node):
            if node is None or node.end_byte-node.start_byte > 200: return None
            value = content[node.start_byte:node.end_byte].decode('utf-8')
            return value if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,3}', value) else None
        while stack:
            node = stack.pop(); nodes += 1; total_nodes += 1
            if nodes % 128 == 0 and cancellation_check: cancellation_check()
            if nodes > 100000 or total_nodes > 1000000:
                raise ValueError('Go syntax node allowance exceeded')
            start_line, end_line = node.start_point.row+1, node.end_point.row+1
            if not 1 <= start_line <= end_line <= line_bound:
                raise ValueError('Go parser positions differ from captured source')
            if review is not None:review.visit(node)
            if command_review is not None:command_review.visit(node)
            if node.type in ('function_declaration', 'method_declaration'):
                row['function_count'] += 1
                if len(row['functions']) < 100:
                    row['functions'].append({'name':identifier(node.child_by_field_name('name')),
                        'start_line':start_line, 'end_line':end_line})
                else: row['details_truncated'] = True
            elif node.type == 'call_expression':
                row['call_count'] += 1
                if len(row['calls']) < 100:
                    arguments = node.child_by_field_name('arguments')
                    children = arguments.named_children if arguments else []
                    row['calls'].append({'lexical_target':identifier(node.child_by_field_name('function')),
                        'line':start_line, 'argument_count':len(children),
                        'argument_kinds':[child.type for child in children[:10]],
                        'argument_kinds_truncated':len(children)>10,
                        'callee_resolution_performed':False})
                else: row['details_truncated'] = True
            elif node.type == 'import_spec': row['imports'] += 1
            stack.extend(reversed(node.named_children))
        if review is not None:
            result['security_review_file_count']+=1
            clause=next((n for n in root.named_children if n.type=='package_clause'),None)
            package=review.symbol(clause.named_children[0]) if clause and clause.named_children else None
            key=(str(PurePosixPath(name).parent),package)
            package_bindings.setdefault(key,set()).update(review.package_bindings & {'true','false','nil'})
            reviews.append((key,review))
            reviews.append((key,command_review))
    from .go_source_context import MAX_SCAN_CHARACTERS
    context_characters=0
    for key,review in reviews:
        observations=review.findings(cancellation_check,package_bindings[key],
            remaining_context_characters=MAX_SCAN_CHARACTERS-context_characters)
        context_characters+=sum(len(o['source_context']['redacted_syntax'] or '') for o in observations)
        if len(result['findings'])+len(observations)>1000:raise ValueError('Go observation allowance exceeded')
        result['findings'].extend(observations)
    if cancellation_check: cancellation_check()
    result['all_files_parsed_without_syntax_errors'] = all(row['status']=='syntax_tree_parsed' for row in result['files'])
    if security_review:
        result['security_review_complete']=result['all_files_parsed_without_syntax_errors']
        result['security_assessment_performed']=result['security_review_file_count']>0
    return result
