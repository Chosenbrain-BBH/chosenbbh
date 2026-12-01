"""Explicitly constructed read-only Hacker API transport; no default activation.

The caller must bind checkpoint/reservation callbacks to current tenant approval,
pause/stop controls and a durable account-wide rate gate. Local spacing is only
an additional bound, never a substitute for cross-process throttling.
"""
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
from pathlib import Path
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from .hackerone_discovery import DiscoveryRequest, MAX_BYTES, decode_page, _pairs
from .hackerone_reports import ReportRequest, decode_report
from .openai_provider import read_private_file
from .policy import require_public_addresses
from .resolution import resolve_public_addresses, ResolutionFailed

HOST = 'api.hackerone.com'
READ_CHUNK_BYTES = 65536


class DiscoveryTransportFailed(RuntimeError):
    CODES=frozenset({'uncertain','http_status','framing','truncated','byte_limit','credential','tls','protocol','resolution'} |
        {prefix+phase for prefix in ('timeout_','network_') for phase in ('resolution','connect','tls','send','response','body')})
    def __init__(self,message,*,code='uncertain',status=None):
        if code not in self.CODES or (status is not None and
                (code!='http_status' or type(status) is not int or not 100<=status<=599)):
            raise ValueError('Fixed transport failure classification required')
        super().__init__(message)
        self.code,self.status=code,status


def _credential(path, expected_sha256=None):
    """Exact private JSON format; changed credentials require reviewed restart."""
    try:
        raw = read_private_file(path, 8192)
        digest = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and not hmac.compare_digest(digest, expected_sha256):
            raise ValueError()
        value = json.loads(raw, object_pairs_hook=_pairs)
        if (not isinstance(value, dict) or set(value) != {'version', 'identifier', 'token'}
                or type(value['version']) is not int or value['version'] != 1):
            raise ValueError()
        for name in ('identifier', 'token'):
            if (not isinstance(value[name], str) or not 1 <= len(value[name]) <= 2048
                    or any(ord(c) <= 32 or ord(c) >= 127 for c in value[name])):
                raise ValueError()
        if ':' in value['identifier']:
            raise ValueError()
        return value, digest
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise DiscoveryTransportFailed('Private discovery credential unavailable or changed',code='credential') from None


def credential_metadata(path):
    value, digest = _credential(path)
    return {'credential_sha256': digest,
        'credential_identifier_sha256': hashlib.sha256(value['identifier'].encode('ascii')).hexdigest()}


def credential_header(path, expected_sha256):
    value, _ = _credential(path, expected_sha256)
    return 'Basic ' + base64.b64encode((value['identifier'] + ':' + value['token']).encode('ascii')).decode('ascii')


class HackerOneReader:
    def __init__(self, *, credential_path, credential_sha256, checkpoint, before_request,
                 timeout=5, request_limit=100, request_timeout=None):
        if (not isinstance(credential_sha256, str) or not re.fullmatch('[0-9a-f]{64}', credential_sha256)
                or not callable(checkpoint) or not callable(before_request)
                or type(timeout) not in {int, float} or not math.isfinite(timeout) or not 0 < timeout <= 15
                or type(request_limit) is not int or not 1 <= request_limit <= 100):
            raise ValueError('Bounded discovery transport and live reservation gates required')
        if request_timeout is not None and (type(request_timeout) not in {int, float}
                or not math.isfinite(request_timeout) or not timeout <= request_timeout <= 30):
            raise ValueError('Finite request deadline must preserve bounded network I/O')
        self._path = Path(credential_path)
        self._sha256 = credential_sha256
        self._check = checkpoint
        self._reserve = before_request
        self._timeout = timeout
        self._request_timeout = timeout if request_timeout is None else request_timeout
        self._limit = request_limit
        self._used = 0
        self._last_start = None
        self._failed = False
        self._lock = threading.Lock()

    def get(self, request):
        if type(request) not in {DiscoveryRequest, ReportRequest}:
            raise ValueError('Fixed discovery request required')
        # Reconstruct to reject tampered dataclass fields and disallow subclass
        # URL/path overrides before opening files, resolving DNS or reserving.
        request = (ReportRequest(request.report_id) if type(request) is ReportRequest
            else DiscoveryRequest(request.resource, request.handle, request.page, request.size))
        with self._lock:
            if self._failed or self._used >= self._limit:
                raise DiscoveryTransportFailed('Discovery reader is terminal or exhausted')
            try:
                body = self._fetch(request)
                result = decode_report(body, request) if type(request) is ReportRequest else decode_page(body, request)
                self._check()
                result['source_authenticity_verified'] = True
                result['retrieved_at'] = int(time.time())
                return result
            except Exception:
                # Permission/rate/network/schema uncertainty ends this reader;
                # no automatic replay, token fallback or continuation on error.
                self._failed = True
                raise

    def _transport_host(self):
        return HOST

    def _credential_header(self):
        return credential_header(self._path, self._sha256)

    def _request_headers(self, host, header):
        return {'Host': host, 'Authorization': header, 'Accept': 'application/json',
            'Accept-Encoding': 'identity', 'Connection': 'close'}

    def _response_types(self):
        return {'application/json', 'application/vnd.api+json'}

    def _select_address(self, addresses):
        return ipaddress.ip_address(addresses[0])

    def _fetch(self, request):
        """Shared bounded HTTPS machinery; callers validate their request type first."""
        self._check()
        header = self._credential_header()
        # 1.25 seconds bounds a single reader below 50 requests/minute.
        # Durable callback additionally arbitrates all account readers.
        while self._last_start is not None and time.monotonic() - self._last_start < 1.25:
            self._check()
            time.sleep(.05)
        self._check()
        self._reserve(request)
        self._used += 1
        self._last_start = time.monotonic()
        return self._read(request, header)

    def _resolve_addresses(self, host, live):
        return require_public_addresses(list(resolve_public_addresses(host, 443,
            timeout=min(5, live()), cancellation_check=live)))

    def _read(self, request, header):
        return self._exchange(request, header)

    def _exchange(self, request, header, *, method='GET', body=None, statuses=(200,)):
        """Shared framing/TLS bounds; each public operation fixes its own method."""
        host = self._transport_host()
        deadline = time.monotonic() + self._request_timeout
        raw = connection = response = timer = None
        phase='resolution'

        def live():
            self._check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DiscoveryTransportFailed('Discovery HTTPS deadline exceeded',code='timeout_'+phase)
            return remaining

        def io_timeout():
            # A catalog's cumulative allowance includes every uncached live DB
            # checkpoint. It does not enlarge a single blocking network read.
            return min(self._timeout, live())

        try:
            addresses = self._resolve_addresses(host, live)
            address = self._select_address(addresses)
            raw = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(io_timeout())
            phase='connect'
            raw.connect((str(address), 443, 0, 0) if address.version == 6 else (str(address), 443))
            if ipaddress.ip_address(raw.getpeername()[0]) != address:
                raise DiscoveryTransportFailed('Discovery HTTPS peer changed')
            context = ssl.create_default_context()
            context.keylog_filename = None
            context.set_alpn_protocols(['http/1.1'])
            raw.settimeout(io_timeout())
            phase='tls'
            raw = context.wrap_socket(raw, server_hostname=host)
            connection = http.client.HTTPConnection(host, 443, timeout=io_timeout())
            connection.sock = raw
            secured = raw

            def abort():
                try:
                    secured.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                secured.close()

            timer = threading.Timer(live(), abort)
            timer.daemon = True
            timer.start()
            live()
            # DNS/TLS or local throttling may have taken time. Re-read the
            # pinned private file immediately before sending authentication.
            header = self._credential_header()
            live()
            parts = urlsplit(request.url)
            outgoing_headers = self._request_headers(host, header)
            if body is not None:
                outgoing_headers['Content-Type'] = 'application/json'
            phase='send'
            connection.request(method, parts.path + ('?' + parts.query if parts.query else ''),
                body=body, headers=outgoing_headers)
            phase='response'
            response = connection.getresponse()
            if response.status not in statuses:
                raise DiscoveryTransportFailed('Discovery HTTPS status rejected',code='http_status',status=response.status)
            headers = response.getheaders()
            def values(name):
                return [value for key, value in headers if key.lower() == name]
            encoding, lengths, transfer, content_type = (values(name) for name in
                ('content-encoding', 'content-length', 'transfer-encoding', 'content-type'))
            if (len(encoding) > 1 or encoding and encoding[0].lower() != 'identity'
                    or len(content_type) != 1 or content_type[0].split(';')[0].strip().lower()
                    not in self._response_types()
                    or len(lengths) > 1 or len(transfer) > 1
                    or transfer and (transfer[0].lower() != 'chunked' or lengths)
                    or lengths and (not re.fullmatch('[0-9]{1,10}', lengths[0]) or int(lengths[0]) > MAX_BYTES)):
                raise DiscoveryTransportFailed('Discovery HTTPS framing rejected',code='framing')
            phase='body'
            body = bytearray()
            while True:
                raw.settimeout(io_timeout())
                chunk = response.read1(min(READ_CHUNK_BYTES, MAX_BYTES + 1 - len(body)))
                if not chunk:
                    if response.length not in {None, 0}:
                        raise DiscoveryTransportFailed('Discovery HTTPS response truncated',code='truncated')
                    break
                body.extend(chunk)
                if len(body) > MAX_BYTES:
                    raise DiscoveryTransportFailed('Discovery HTTPS byte limit exceeded',code='byte_limit')
                if response.length == 0:
                    break
            live()
            return bytes(body)
        except ssl.SSLError:
            raise DiscoveryTransportFailed('Discovery HTTPS TLS failed',code='tls') from None
        except (TimeoutError, socket.timeout):
            raise DiscoveryTransportFailed('Discovery HTTPS timeout',code='timeout_'+phase) from None
        except ResolutionFailed:
            raise DiscoveryTransportFailed('Discovery HTTPS resolution failed',code='resolution') from None
        except http.client.HTTPException:
            raise DiscoveryTransportFailed('Discovery HTTPS protocol failed',code='protocol') from None
        except OSError:
            code=('timeout_' if time.monotonic()>=deadline else 'network_')+phase
            raise DiscoveryTransportFailed('Discovery HTTPS request failed',code=code) from None
        finally:
            if timer is not None:
                timer.cancel()
                timer.join()
            if response is not None:
                response.close()
            if connection is not None:
                connection.close()
            if raw is not None:
                raw.close()
