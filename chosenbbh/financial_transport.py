"""Explicit financial-only transport using the shared pinned HTTPS machinery."""
from .hackerone_financial import FinancialRequest, decode_page
from .hackerone_transport import DiscoveryTransportFailed
from .managed_hackerone_transport import ManagedHackerOneReader


class FinancialReader(ManagedHackerOneReader):
    def get(self, request):
        raise ValueError('Financial reader returns bytes through read, not discovery receipts')

    def read(self, request):
        if type(request) is not FinancialRequest:
            raise ValueError('Exact financial request required')
        request = FinancialRequest(request.resource, request.page, request.size)
        with self._lock:
            if self._failed or self._used >= self._limit:
                raise DiscoveryTransportFailed('Financial reader is terminal or exhausted')
            try:
                self._expected_peer = None
                body = self._fetch(request)
                decode_page(body, request)
                self._check()
                return body
            except Exception:
                self._failed = True
                raise
