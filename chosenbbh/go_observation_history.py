"""Complete retained Go lexical-review occurrences; no compiler/runtime claims."""
from collections import Counter
import re
from pathlib import PurePosixPath
from .go_inventory import PROFILE, PACKAGES
from .go_reasoning import build_request


def occurrences(result):
    if (result.get('version') != PROFILE or result.get('parser_versions') != PACKAGES
            or result.get('source_language') != 'go'
            or result.get('tool') != 'go-source-security-review'
            or result.get('tool_version') != 'go-source-security-review-v1'
            or result.get('security_review_profile') != 'go-source-security-review-v1'
            or result.get('security_review_profiles') != ['go-tls-configuration-review-v1', 'go-command-construction-review-v1']
            or result.get('scan_outcome') != 'scanned'
            or result.get('security_review_complete') is not True
            or result.get('all_files_parsed_without_syntax_errors') is not True
            or result.get('security_assessment_performed') is not True
            or result.get('literal_values_included') is not True
            or result.get('literal_value_policy') != 'fixed_boolean_and_nil_tokens_only_no_strings_or_numbers'
            or any(result.get(flag) is not False for flag in ('source_code_executed',
                'compiler_checks_performed', 'type_resolution_performed', 'runtime_validation_performed',
                'finding_eligibility_verified'))):
        raise ValueError('Complete fixed Go lexical review required')
    manifest, files, findings = (result.get(key) for key in ('source_manifest', 'files', 'findings'))
    if (not isinstance(manifest, dict) or not 1 <= len(manifest) <= 200
            or not isinstance(files, list) or len(files) != len(manifest)
            or type(result.get('analyzed_files')) is not int or result['analyzed_files'] != len(files)
            or type(result.get('security_review_file_count')) is not int
            or result['security_review_file_count'] != len(files)
            or not isinstance(findings, list) or len(findings) > 1000):
        raise ValueError('Bounded complete Go review coverage required')
    seen = set()
    for file in files:
        name = file.get('path') if isinstance(file, dict) else None
        sha = manifest.get(name) if isinstance(name, str) else None
        if (not isinstance(name, str) or name in seen or not name.endswith('.go')
                or re.fullmatch(r'[A-Za-z0-9_.\-/]{1,500}', name) is None
                or PurePosixPath(name).is_absolute() or str(PurePosixPath(name)) != name
                or any(part in ('.', '..', '.git') for part in PurePosixPath(name).parts)
                or not isinstance(sha, str) or re.fullmatch(r'[0-9a-f]{64}', sha) is None
                or file.get('source_sha256') != sha or file.get('status') != 'syntax_tree_parsed'):
            raise ValueError('Go review file commitment differs')
        seen.add(name)
    counts = Counter()
    for finding in findings:
        # Reuse the fixed source/context/redaction/validation checks, without
        # dispatching the constructed advisory request to any provider.
        build_request(result, finding)
        anchor = finding.get('root_cause_sha256')
        if not isinstance(anchor, str) or re.fullmatch(r'[0-9a-f]{64}', anchor) is None:
            raise ValueError('Go structural occurrence identity unavailable')
        counts[(finding['component'], finding['rule_id'], anchor)] += 1
    return counts


def comparable(source, latest):
    fields = ('owner_id', 'program_id', 'asset_id', 'asset_kind', 'policy_reference',
        'source_language', 'version', 'parser_versions', 'tool', 'tool_version', 'security_review_profile',
        'security_review_profiles')
    if any(source.get(field) != latest.get(field) for field in fields):
        raise ValueError('Go review boundary differs')
    if any(not isinstance(source.get(field), str) or not source[field].strip()
            for field in ('owner_id', 'program_id', 'asset_id', 'asset_kind', 'policy_reference')):
        raise ValueError('Go review authority provenance unavailable')
    return occurrences(source), occurrences(latest)
