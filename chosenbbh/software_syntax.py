"""Bounded interpreter-specific compile evidence; no imports or execution of source."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from .software_regex_evidence import validate as validate_regex

VERSION = 'isolated-python-compilation-v3'
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_BATCH_BYTES = MAX_FILE_BYTES


def check(files, checkpoint):
    if not 1 <= len(files) <= 200 or sum(len(v['content']) for v in files.values()) > MAX_BATCH_BYTES:
        raise ValueError('Bounded Python snapshot required')
    outcomes = []
    for name, item in sorted(files.items()):
        checkpoint()
        if len(item['content']) > MAX_FILE_BYTES:
            raise ValueError('Python source exceeds compile bound')
        process = subprocess.run([sys.executable, '-I', '-S',
            str(Path(__file__).with_name('software_syntax_process.py').resolve())],
            input=item['content'], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={'PATH': '/usr/bin:/bin'}, timeout=5, check=False)
        checkpoint()
        if process.returncode or len(process.stdout) > 16384 or process.stderr:
            raise ValueError('Isolated Python compilation unavailable')
        result = json.loads(process.stdout)
        if (set(result) != {'status', 'error_type', 'line', 'offset', 'literal_regex'}
                or result['status'] not in {'compiled', 'compile_error'}
                or result['error_type'] not in {None, 'SyntaxError', 'IndentationError', 'TabError', 'ValueError', 'OverflowError'}
                or any(value is not None and (type(value) is not int or not 0 <= value <= MAX_FILE_BYTES + 1)
                    for value in (result['line'], result['offset']))):
            raise ValueError('Isolated compiler result differs')
        validate_regex(result['literal_regex'], compiled=result['status'] == 'compiled')
        outcomes.append(dict(result, component=name,
            source_sha256=hashlib.sha256(item['content']).hexdigest()))
    return {'version': VERSION, 'implementation': sys.implementation.name,
        'python_version': '.'.join(map(str, sys.version_info[:3])),
        'memory_limit': 'not_enforced_on_macos' if sys.platform == 'darwin' else '512_mib_address_space',
        'cpu_seconds_per_file': 2, 'timeout_seconds_per_file': 5,
        'max_source_bytes_per_file': MAX_FILE_BYTES, 'max_batch_bytes': MAX_BATCH_BYTES,
        'checked_files': len(outcomes), 'all_compiled': all(o['status'] == 'compiled' for o in outcomes),
        'outcomes': outcomes, 'candidate_code_executed': False,
        'runtime_behavior_verified': False, 'release_gate_satisfied': False}
