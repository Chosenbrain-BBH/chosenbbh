"""Shared stdlib-only schema for operator-managed financial peer profiles."""
import ipaddress
import time
from .policy import require_public_addresses


def validate_peer_profile(value, *, require_current=True):
    if (not isinstance(value, dict) or set(value) != {'version','host','addresses','expires_at'}
            or type(value['version']) is not int or value['version'] != 1
            or value['host'] != 'api.hackerone.com'
            or type(value['expires_at']) is not int or value['expires_at'] <= 0
            or type(value['addresses']) is not list or not 1 <= len(value['addresses']) <= 8):
        raise ValueError('Invalid financial peer profile')
    if require_current and not time.time() < value['expires_at'] <= time.time()+3600:
        raise ValueError('Financial peer profile expired or exceeds its lifetime')
    addresses=value['addresses']
    if (any(type(address) is not str or str(ipaddress.IPv4Address(address)) != address
            for address in addresses) or len(set(addresses)) != len(addresses)):
        raise ValueError('Invalid financial peer addresses')
    return require_public_addresses(addresses)
