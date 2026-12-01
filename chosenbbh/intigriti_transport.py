"""Explicit Intigriti-only reader; durable tenant approval wiring is in discovery_access."""
import hashlib
import hmac
import json
import time
from .intigriti_discovery import DiscoveryRequest, decode_page, _pairs
from .hackerone_transport import HackerOneReader, DiscoveryTransportFailed
from .openai_provider import read_private_file

HOST = 'api.intigriti.com'


def _credential(path, expected_sha256=None):
    try:
        raw = read_private_file(path, 8192)
        digest = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and not hmac.compare_digest(digest, expected_sha256):
            raise ValueError()
        value = json.loads(raw, object_pairs_hook=_pairs)
        if (not isinstance(value, dict) or set(value) != {'version', 'token'}
                or type(value['version']) is not int or value['version'] != 1
                or not isinstance(value['token'], str) or not 1 <= len(value['token']) <= 2048
                or any(ord(c) <= 32 or ord(c) >= 127 for c in value['token'])):
            raise ValueError()
        return value['token'], digest
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise DiscoveryTransportFailed('Private Intigriti credential unavailable or changed') from None


def credential_metadata(path):
    token, digest = _credential(path)
    return {'credential_sha256': digest,
        'credential_identifier_sha256': hashlib.sha256(b'intigriti-token\x00' + token.encode('ascii')).hexdigest()}


class IntigritiReader(HackerOneReader):
    def _transport_host(self):
        return HOST

    def _credential_header(self):
        token, _ = _credential(self._path, self._sha256)
        return 'Bearer ' + token

    def _read_page(self, request):
        if type(request) is not DiscoveryRequest:
            raise ValueError('Exact Intigriti discovery request required')
        request = DiscoveryRequest(request.resource, request.program_id, request.version_id,
            request.offset, request.limit)
        with self._lock:
            if self._failed or self._used >= self._limit:
                raise DiscoveryTransportFailed('Intigriti reader is terminal or exhausted')
            try:
                body = self._fetch(request)
                result = decode_page(request, body)
                self._check()
                result['source_authenticity_verified'] = True
                result['retrieved_at'] = int(time.time())
                return body, result
            except Exception:
                self._failed = True
                raise

    def read(self, request):
        """Validated bytes for the bounded collector; same gates as get."""
        return self._read_page(request)[0]

    def get(self, request):
        return self._read_page(request)[1]
