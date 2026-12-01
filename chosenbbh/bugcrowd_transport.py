"""Explicit Bugcrowd-only pinned HTTPS reader; no durable activation yet."""
import hashlib
import hmac
import ipaddress
import json
import time
from .bugcrowd_discovery import DiscoveryRequest, decode_page, _pairs
from .hackerone_transport import HackerOneReader, DiscoveryTransportFailed
from .openai_provider import read_private_file

HOST = 'api.bugcrowd.com'


def _credential(path, expected_sha256=None):
    try:
        raw = read_private_file(path, 8192)
        digest = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and not hmac.compare_digest(digest, expected_sha256):
            raise ValueError()
        value = json.loads(raw, object_pairs_hook=_pairs)
        if (type(value) is not dict or set(value) != {'version', 'platform', 'identifier', 'token'}
                or type(value['version']) is not int or value['version'] != 1 or value['platform'] != 'bugcrowd'):
            raise ValueError()
        for key in ('identifier', 'token'):
            if (type(value[key]) is not str or not 1 <= len(value[key]) <= 2048
                    or ':' in value[key] or any(ord(c) <= 32 or ord(c) >= 127 for c in value[key])):
                raise ValueError()
        return value, digest
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise DiscoveryTransportFailed('Private Bugcrowd credential unavailable or changed') from None


def credential_metadata(path):
    value, digest = _credential(path)
    return {'credential_sha256': digest,
        'credential_identifier_sha256': hashlib.sha256(b'bugcrowd-token\x00'+value['token'].encode('ascii')).hexdigest()}


class BugcrowdReader(HackerOneReader):
    def _transport_host(self):
        return HOST

    def _credential_header(self):
        value, _ = _credential(self._path, self._sha256)
        return 'Token '+value['identifier']+':'+value['token']

    def _request_headers(self, host, header):
        return dict(super()._request_headers(host, header), Accept='application/vnd.bugcrowd+json')

    def _response_types(self):
        return {'application/vnd.bugcrowd+json', 'application/vnd.bugcrowd.v4+json'}

    def _select_address(self, addresses):
        for address in addresses:
            parsed = ipaddress.ip_address(address)
            if parsed.version == 4:
                return parsed
        raise DiscoveryTransportFailed('Bugcrowd API requires a public IPv4 address')

    def _read_page(self, request):
        if type(request) is not DiscoveryRequest:
            raise ValueError('Exact Bugcrowd catalog request required')
        request = DiscoveryRequest(request.offset, request.limit)
        with self._lock:
            if self._failed or self._used >= self._limit:
                raise DiscoveryTransportFailed('Bugcrowd reader is terminal or exhausted')
            try:
                body = self._fetch(request)
                result = decode_page(request, body)
                self._check()
                result.update(source_authenticity_verified=True, retrieved_at=int(time.time()))
                return body, result
            except Exception:
                self._failed = True
                raise

    def get(self, request):
        return self._read_page(request)[1]

    def read(self, request):
        return self._read_page(request)[0]
