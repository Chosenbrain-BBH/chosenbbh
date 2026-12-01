"""Explicit protected push configuration; validation performs no dispatch."""
import json
from pathlib import Path

from .apns import APNs, private_file
from .notifications import Notifications

FIELDS = {'version', 'environment', 'team_id', 'key_id', 'signing_key_file',
    'token_encryption_keys_file', 'generic_apple_egress_approved'}


def load(engine, path, *, transport=False, scanner_review_service=None,
         scanner_owner_id=None):
    try:
        if (scanner_review_service is None) != (scanner_owner_id is None):
            raise ValueError()
        source = Path(path)
        value = json.loads(private_file(source))
        if (type(value) is not dict or set(value) != FIELDS or value['version'] != 'chosenbbh-push-v1'
                or value['generic_apple_egress_approved'] is not True
                or type(value['signing_key_file']) is not str or type(value['token_encryption_keys_file']) is not str):
            raise ValueError()
        keys = json.loads(private_file(source.parent / value['token_encryption_keys_file']))
        service = Notifications(engine, keys=keys, environment=value['environment'])
        if scanner_review_service is not None:
            from .scanner_review_notifications import ScannerReviewNotifications
            service.scanner_review_alerts = ScannerReviewNotifications(
                service, scanner_review_service, scanner_owner_id)
        if not transport:
            return service
        provider = APNs(key=private_file(source.parent / value['signing_key_file']),
            key_id=value['key_id'], team_id=value['team_id'], environment=value['environment'])
        return service, provider
    except (OSError, ValueError, TypeError, KeyError):
        raise ValueError('Protected Apple push configuration unavailable') from None
