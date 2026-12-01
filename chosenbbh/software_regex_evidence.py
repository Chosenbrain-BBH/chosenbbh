"""Strict minimized isolated-checker receipts; no pattern literals or messages."""
import re


def validate(value, *, compiled):
    if not compiled:
        if value is not None: raise ValueError('Regex evidence requires compiled source')
        return
    if (not isinstance(value, dict) or set(value) != {'version','checked_patterns',
            'invalid_patterns','omitted_calls','analysis_limited','runtime_resolution_verified',
            'matching_performed','candidate_code_executed'}
            or value['version'] != 'literal-stdlib-regex-syntax-v1'
            or type(value['checked_patterns']) is not int or not 0 <= value['checked_patterns'] <= 100
            or type(value['omitted_calls']) is not int or not 0 <= value['omitted_calls'] <= 50000
            or type(value['analysis_limited']) is not bool
            or value['omitted_calls'] > 0 and not value['analysis_limited']
            or any(value[key] is not False for key in ('runtime_resolution_verified',
                'matching_performed','candidate_code_executed'))
            or not isinstance(value['invalid_patterns'], list)
            or len(value['invalid_patterns']) > min(20, value['checked_patterns'])):
        raise ValueError('Bounded literal-regex evidence required')
    for row in value['invalid_patterns']:
        if (not isinstance(row, dict) or set(row) != {'line','column','pattern_sha256','pattern_type','error'}
                or any(type(row[key]) is not int or not 0 <= row[key] <= 2097153 for key in ('line','column'))
                or row['line'] < 1 or type(row['pattern_type']) is not str
                or row['pattern_type'] not in {'str','bytes'}
                or row['error'] != 'invalid_under_stdlib_re_default_flags'
                or type(row['pattern_sha256']) is not str or re.fullmatch(r'[0-9a-f]{64}',row['pattern_sha256']) is None):
            raise ValueError('Minimized literal-regex observation required')
