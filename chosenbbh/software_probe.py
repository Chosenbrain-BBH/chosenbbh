"""Trusted-controller loopback collection primitive, not candidate dispatch.

The operator must separately establish ownership of the fixture listener and
exact collection permission. No HTTP endpoint, queue or legacy test approval
invokes this primitive. Candidate containers are not published by this module.
"""
import base64
import json
from pathlib import Path
import re
import subprocess  # nosec B404 -- fixed isolated interpreter argv; no shell
import sys
import time
from .software_contracts import MAX_BODY


def reviewed_requests(requests):
    """Validate and freeze the exact same request grammar before review/dispatch."""
    if not isinstance(requests, list) or not 1 <= len(requests) <= 16:
        raise ValueError('Bounded operator-reviewed local requests required')
    frozen = []
    seen = set()
    for row in requests:
        if (not isinstance(row, dict) or set(row) != {'id', 'path'}
                or not isinstance(row['id'], str)
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', row['id'])
                or row['id'] in seen or not isinstance(row['path'], str)
                or not re.fullmatch(r'/[A-Za-z0-9_./-]{0,255}', row['path'])
                or '//' in row['path']
                or any(part in {'.', '..'} for part in row['path'].split('/'))):
            raise ValueError('Unique fixed local GET paths required')
        seen.add(row['id'])
        frozen.append(dict(row))
    return frozen


def collect(port, requests, *, checkpoint, timeout_seconds=10):
    if (type(port) is not int or not 1024 <= port <= 65535
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 30
            or not callable(checkpoint)):
        raise ValueError('Bounded operator-reviewed local collection required')
    frozen = reviewed_requests(requests)
    script = str(Path(__file__).with_name('software_probe_process.py').resolve())
    return _collect(port, frozen, checkpoint=checkpoint, timeout_seconds=timeout_seconds,
        command=[sys.executable, '-I', '-S', script])


def _collect(port, frozen, *, checkpoint, timeout_seconds, command, after_case=None):
    """Internal trusted transport adapter; never accepts command bytes from HTTP."""
    deadline = time.monotonic() + timeout_seconds
    observations = []
    for row in frozen:
        checkpoint()
        if time.monotonic() >= deadline:
            observations.append(dict(id=row['id'], status=None, body=None, error='timeout'))
            continue
        process = subprocess.Popen(command,
            cwd='/', env={'PATH': '/usr/bin:/bin'}, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # nosec B603 -- fixed isolated helper
        request = json.dumps({'port': port, 'path': row['path']}).encode()
        case_deadline = min(deadline, time.monotonic() + 2)
        timed_out = False
        try:
            while True:
                checkpoint()
                remaining = case_deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    process.kill()
                    stdout, stderr = process.communicate()
                    break
                try:
                    stdout, stderr = process.communicate(request, timeout=min(.1, remaining))
                    break
                except subprocess.TimeoutExpired:
                    request = None
            checkpoint()
            if timed_out:
                result = {'status': None, 'body': None, 'error': 'timeout'}
            else:
                if process.returncode or stderr or len(stdout) > 90000:
                    raise ValueError('Isolated local probe unavailable')
                result = json.loads(stdout)
                if (not isinstance(result, dict) or set(result) != {'status', 'body', 'error'}
                        or (result['error'] is not None and not isinstance(result['error'], str))
                        or result['error'] not in {None, 'timeout', 'transport_error', 'response_limit'}):
                    raise ValueError('Isolated probe result differs')
                if result['error'] is None:
                    if (type(result['status']) is not int or not 100 <= result['status'] <= 599
                            or not isinstance(result['body'], str)):
                        raise ValueError('Isolated probe response differs')
                    result['body'] = base64.b64decode(result['body'], validate=True)
                    if len(result['body']) > MAX_BODY:
                        raise ValueError('Isolated probe response exceeds limit')
                elif result['status'] is not None or result['body'] is not None:
                    raise ValueError('Failed probe cannot claim a response')
            observations.append(dict(result, id=row['id']))
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate()
            if after_case is not None:
                after_case()
    return observations
