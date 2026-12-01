"""Once-only fixed Hacker API POST transport with explicit external gates.

No automatic retry, GET fallback, program selection or submission authorization.
The caller must provide durable checkpoint/reservation callbacks and persist the
validated acknowledgement before changing a local report's delivery status.
"""
import time
from .hackerone_transport import HackerOneReader, DiscoveryTransportFailed
from .hackerone_submission import canonical_request, decode_acknowledgement
from .hackerone_discovery import _handle


class HackerOneWriter(HackerOneReader):
    def __init__(self, *, expected_reporter, **options):
        self._reporter = _handle(expected_reporter)
        if 'request_limit' in options:
            raise ValueError('Writer permits exactly one delivery attempt')
        super().__init__(request_limit=1, **options)

    def get(self, request):
        raise ValueError('Submission writer has no read operation')

    def post(self, request):
        if type(self) is not HackerOneWriter:
            raise ValueError('Exact fixed-host submission writer required')
        request = canonical_request(request)
        with self._lock:
            if self._failed or self._used:
                raise DiscoveryTransportFailed('Submission writer is terminal or consumed')
            try:
                body = self._fetch(request)
                result = decode_acknowledgement(body, request, expected_reporter=self._reporter)
                self._check()
                result['source_authenticity_verified'] = True
                result['retrieved_at'] = int(time.time())
                return result
            except Exception:
                self._failed = True
                raise

    def _read(self, request, header):
        request = canonical_request(request)
        return self._exchange(request, header, method='POST', body=request.body, statuses=(200, 201))
