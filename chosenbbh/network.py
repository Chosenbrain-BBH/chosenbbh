"""Bounded, directly pinned HTTPS reads for explicitly authorized research methods."""
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import socket
import ssl
import time
import threading
from urllib.parse import urlsplit

from .policy import PolicyDenied, canonical_origin, require_public_addresses
from .resolution import resolve_public_addresses, ResolutionFailed


CONTROLLED_READ_METHOD = 'controlled_cross_account_read'


class TransportFailed(RuntimeError):
    pass


@dataclass(frozen=True)
class ReadResult:
    status: int
    body: bytes
    sha256: str
    peer_address: str
    # Only a small, non-sensitive allowlist is exposed to scanner adapters.
    # Cookies, authorization challenges and arbitrary response headers stay
    # inside the transport.
    selected_headers: tuple[tuple[str, str], ...] = ()


class AuthorizedReader:
    """No redirects, proxies, cookies, retries or arbitrary request headers.

    Operation instances are private to one investigation. Credentials and response
    bodies stay in memory; callers must retain only minimized evidence.
    """
    def __init__(self, authorization, owner_id, program_id, *, exact_urls,
                 method, cancellation_check, request_limit=4, timeout=5,
                 max_bytes=65536, minimum_interval=1, before_request=None):
        if (before_request is not None and not callable(before_request)
                or method != CONTROLLED_READ_METHOD or not callable(cancellation_check) or not 1 <= request_limit <= 4
                or not 0 < timeout <= 5 or not 1 <= max_bytes <= 65536
                or not 1 <= minimum_interval <= 60):
            raise PolicyDenied('Invalid research transport limits')
        self.authorization = authorization
        self.owner_id = owner_id
        self.program_id = program_id
        self.method = method
        self.exact_urls = frozenset(exact_urls)
        if not 1 <= len(self.exact_urls) <= 2:
            raise PolicyDenied('One or two exact research URLs are required')
        for url in self.exact_urls:
            self._authorize(url)
        self.check = cancellation_check
        self.before_request = before_request
        self.request_limit = request_limit
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.interval = minimum_interval
        self.used = 0
        self.last_start = None
        self._lock = threading.Lock()

    def _authorize(self, url):
        if url not in self.exact_urls or len(url) > 2048:
            raise PolicyDenied('Request URL is not explicitly approved')
        origin = self.authorization.require(owner_id=self.owner_id,
            program_id=self.program_id, url=url, method=self.method)
        parts = urlsplit(url)
        # Keep paths unambiguous. Query credentials, encoded separators and alternate
        # URL parser normalization are not supported by this initial read method.
        if (parts.scheme != 'https' or parts.query or '%' in url or '\\' in url
                or any(ord(c) <= 32 or ord(c) >= 127 for c in url)
                or not parts.path.startswith('/') or parts.path.startswith('//')
                or any(segment in {'.', '..'} for segment in parts.path.split('/'))):
            raise PolicyDenied('An unambiguous HTTPS path without a query is required')
        return urlsplit(origin), parts.path

    def _checkpoint(self, url):
        self.check()  # Revalidate persisted stop/revocation/lease state in the caller.
        return self._authorize(url)

    def get(self, url, *, bearer_token=None):
        with self._lock:
            return self._get(url, bearer_token=bearer_token)

    def _get(self, url, *, bearer_token=None):
        origin, path = self._checkpoint(url)
        if bearer_token is not None and (not isinstance(bearer_token, str)
                or not 1 <= len(bearer_token) <= 4096
                or any(ord(c) <= 32 or ord(c) >= 127 for c in bearer_token)):
            raise PolicyDenied('Invalid test-account credential')
        if self.used >= self.request_limit:
            raise PolicyDenied('Research request budget exhausted')
        if self.last_start is not None:
            while time.monotonic() - self.last_start < self.interval:
                self._checkpoint(url)
                time.sleep(max(0, min(.1, self.interval - (time.monotonic() - self.last_start))))
        if self.before_request is not None:
            self.before_request()
            self._checkpoint(url)
        self.used += 1  # Failed attempts consume the allowance too; no automatic retry.
        self.last_start = time.monotonic()
        connection = None
        raw = None
        response = None
        timer = None
        try:
            addresses = require_public_addresses(list(resolve_public_addresses(origin.hostname, origin.port,
                timeout=self.timeout, cancellation_check=lambda: self._checkpoint(url))))
            self._checkpoint(url)
            # Numeric sockaddr connect avoids a second hostname lookup/rebinding.
            address = addresses[0]
            parsed = ipaddress.ip_address(address)
            family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
            raw = socket.socket(family, socket.SOCK_STREAM)
            raw.settimeout(self.timeout)
            destination = (address, origin.port, 0, 0) if parsed.version == 6 else (address, origin.port)
            raw.connect(destination)
            if ipaddress.ip_address(raw.getpeername()[0]) != parsed:
                raise PolicyDenied('Connected peer differs from approved address')
            context = ssl.create_default_context()
            context.keylog_filename = None  # Never export credential-bearing TLS session keys.
            context.set_alpn_protocols(['http/1.1'])
            secured = context.wrap_socket(raw, server_hostname=origin.hostname)
            raw = secured
            self._checkpoint(url)
            connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=self.timeout)
            connection.sock = secured
            authority = canonical_origin(url).split('://', 1)[1]
            headers = {'Host': authority, 'User-Agent': 'chosenbbh-controlled-read/1',
                'Accept': 'application/json', 'Accept-Encoding': 'identity', 'Connection': 'close'}
            if bearer_token is not None:
                headers['Authorization'] = 'Bearer ' + bearer_token
            deadline = time.monotonic() + self.timeout
            def abort_response():
                try:
                    secured.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                secured.close()
            timer = threading.Timer(self.timeout, abort_response)
            timer.daemon = True
            timer.start()
            connection.request('GET', path, headers=headers)
            response = connection.getresponse()
            self._checkpoint(url)
            if 300 <= response.status < 400:
                raise PolicyDenied('Research redirects are forbidden')
            selected = {}
            for name, value in response.getheaders():
                key = name.lower()
                if key not in {'content-type', 'content-security-policy',
                        'strict-transport-security', 'x-content-type-options',
                        'x-frame-options', 'referrer-policy',
                        'permissions-policy'}:
                    continue
                if (key in selected or len(value) > 2048
                        or any(ord(char) < 32 and char != '\t' or
                               ord(char) == 127 for char in value)):
                    raise TransportFailed('Ambiguous selected response header')
                selected[key] = value.strip()
            if sum(len(name) + len(value) for name, value in selected.items()) > 8192:
                raise TransportFailed('Selected response headers exceed bound')
            if response.getheader('Content-Encoding', 'identity').lower() != 'identity':
                raise TransportFailed('Encoded research responses are unsupported')
            lengths = [value for name, value in response.getheaders() if name.lower() == 'content-length']
            transfer = response.getheader('Transfer-Encoding')
            if (len(lengths) > 1 or transfer is not None and (transfer.lower() != 'chunked' or lengths)
                    or lengths and (not lengths[0].isdigit() or int(lengths[0]) > self.max_bytes)):
                raise TransportFailed('Invalid or oversized research response framing')
            body = bytearray()
            while True:
                self._checkpoint(url)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TransportFailed('Research response deadline exceeded')
                secured.settimeout(min(self.timeout, remaining))
                chunk = response.read1(min(4096, self.max_bytes + 1 - len(body)))
                if not chunk:
                    if response.length not in {None, 0}:
                        raise TransportFailed('Research response is truncated')
                    break
                body.extend(chunk)
                if len(body) > self.max_bytes:
                    raise TransportFailed('Research response exceeds byte allowance')
                # HTTPResponse closes its file when the declared body completes.
                # A Connection: close socket may then have no live descriptor;
                # do not set a timeout or attempt another read on that socket.
                if response.isclosed():
                    if response.length not in {None, 0}:
                        raise TransportFailed('Research response is truncated')
                    break
            self._checkpoint(url)
            if time.monotonic() >= deadline:
                raise TransportFailed('Research response deadline exceeded')
            data = bytes(body)
            return ReadResult(response.status, data,
                hashlib.sha256(data).hexdigest(), address,
                tuple(sorted(selected.items())))
        except (OSError, http.client.HTTPException, ResolutionFailed):
            raise TransportFailed('Authorized HTTPS read failed') from None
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
