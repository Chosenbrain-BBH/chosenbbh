"""Explicit policy-only pinned reader; catalog consent cannot activate it."""
import time
from .bugcrowd_policy import PolicyRequest, decode_page
from .bugcrowd_transport import BugcrowdReader
from .hackerone_transport import DiscoveryTransportFailed


class BugcrowdPolicyReader(BugcrowdReader):
    def _read_page(self, request):
        if type(request) is not PolicyRequest:
            raise ValueError('Exact Bugcrowd policy request required')
        request = PolicyRequest(request.resource,request.identity)
        with self._lock:
            if self._failed or self._used >= self._limit:
                raise DiscoveryTransportFailed('Bugcrowd policy reader is terminal or exhausted')
            try:
                body = self._fetch(request)
                result = decode_page(request,body)
                self._check()
                result.update(source_authenticity_verified=True,retrieved_at=int(time.time()))
                return body,result
            except Exception:
                self._failed = True
                raise
