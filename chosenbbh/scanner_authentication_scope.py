"""Read-only store authentication boundary; writes must remain outside it."""
from contextlib import nullcontext
from functools import wraps


def current_source_scope(method):
    @wraps(method)
    def authenticated(self, *args, **kwargs):
        factory = getattr(self, '_authentication_scope', None)
        with nullcontext() if factory is None else factory():
            return method(self, *args, **kwargs)
    return authenticated


def outside_current_source_scope(method):
    """Prevent callers wrapping persistence in an unfinished read snapshot."""
    @wraps(method)
    def write(self, *args, **kwargs):
        factory = getattr(self, '_authentication_scope', None)
        owner = getattr(factory, '__self__', None)
        boundary = getattr(owner, 'require_write_boundary', None)
        if boundary is not None:
            boundary()
        return method(self, *args, **kwargs)
    return write


def current_source_deadline(store, expiry):
    """Register the authenticated result's lifetime with its final fence."""
    factory = getattr(store, '_authentication_scope', None)
    owner = getattr(factory, '__self__', None)
    check = getattr(owner, 'require_current_deadline', None)
    if check is not None:
        check(expiry)
