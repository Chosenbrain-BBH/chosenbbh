"""Legacy fixed-host JWT adapter; current researcher entitlement is unverified.

Public API PATs are manager-role credentials, not replacements for this token.
Apps OAuth hunter-report reads use the separate yeswehack_apps_transport module.
"""
import hashlib
import hmac
import json
import re
import time
from .yeswehack_discovery import DiscoveryRequest, decode_page
from .intigriti_discovery import _pairs
from .hackerone_transport import HackerOneReader, DiscoveryTransportFailed
from .openai_provider import read_private_file

HOST = 'api.yeswehack.com'


def _credential(path, expected_sha256=None):
    try:
        raw = read_private_file(path, 16384)
        digest = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and not hmac.compare_digest(digest, expected_sha256):
            raise ValueError()
        value = json.loads(raw, object_pairs_hook=_pairs)
        if (type(value) is not dict or set(value) != {'version', 'platform', 'token'}
                or type(value['version']) is not int or value['version'] != 1
                or value['platform'] != 'yeswehack' or type(value['token']) is not str
                or not 1 <= len(value['token']) <= 8192
                or not re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', value['token'])):
            raise ValueError()
        return value['token'], digest
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise DiscoveryTransportFailed('Private YesWeHack credential unavailable or changed') from None


def credential_metadata(path):
    token, digest = _credential(path)
    return {'credential_sha256': digest,
        'credential_identifier_sha256': hashlib.sha256(b'yeswehack-session-token\x00'+token.encode('ascii')).hexdigest()}


class YesWeHackReader(HackerOneReader):
    def _transport_host(self):
        return HOST

    def _credential_header(self):
        token, _ = _credential(self._path, self._sha256)
        return 'Bearer '+token

    def _read_page(self, request):
        if type(request) is not DiscoveryRequest:
            raise ValueError('Exact YesWeHack discovery request required')
        request = DiscoveryRequest(request.resource, request.program_id, request.page)
        with self._lock:
            if self._failed or self._used >= self._limit:
                raise DiscoveryTransportFailed('YesWeHack reader is terminal or exhausted')
            try:
                body = self._fetch(request)
                result = decode_page(request, body)
                self._check()
                result.update(source_authenticity_verified=True, retrieved_at=int(time.time()))
                return body, result
            except Exception:
                self._failed = True
                raise

    def read(self, request):
        return self._read_page(request)[0]

    def get(self, request):
        return self._read_page(request)[1]
