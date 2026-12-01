"""Fixed failure tags only; never exception messages, SQL, headers or bodies."""
from sqlalchemy.exc import DBAPIError
from .accounts import AccessDenied
from .hackerone_transport import DiscoveryTransportFailed

CATEGORIES=frozenset({'authorization','validation','database_permission','database_unavailable','unclassified'} |
    {'transport_'+code for code in DiscoveryTransportFailed.CODES} |
    {'http_status_'+str(status) for status in range(100,600)})


def classify(error):
    if type(error) is DiscoveryTransportFailed:
        code=getattr(error,'code',None);status=getattr(error,'status',None)
        if code=='http_status' and type(status) is int and 100<=status<=599:
            return 'http_status_'+str(status)
        if type(code) is str and code in DiscoveryTransportFailed.CODES:return 'transport_'+code
    if isinstance(error,AccessDenied):return 'authorization'
    if isinstance(error,DBAPIError):
        return 'database_permission' if getattr(error.orig,'sqlstate',None)=='42501' else 'database_unavailable'
    if isinstance(error,ValueError):return 'validation'
    return 'unclassified'
