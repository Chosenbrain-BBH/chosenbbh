"""Fixed Apple provider transport. No research payload or caller-selected destination."""
import base64
import json
import logging
import os
import re
import ssl
import stat
import time
import uuid
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

TOPIC = 'com.chosenbrain.chosenbbh'
PAYLOAD = b'{"aps":{"alert":{"title":"chosenbbh","body":"Open the app to review Action Required."},"sound":"default"}}'
SCANNER_REVIEW_PAYLOAD = b'{"aps":{"alert":{"title":"chosenbbh","body":"A verified report is ready. Open the app to review submission."},"sound":"default"},"chosenbbh_kind":"scanner_report_review"}'
TOKEN_PATTERN = re.compile(r'[0-9a-f]{64,512}')


def private_file(path, maximum=16384):
    """Read an owner-only regular file without following a final symlink."""
    descriptor = os.open(Path(path), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > maximum:
            raise ValueError('Private push configuration unavailable')
        with os.fdopen(descriptor, 'rb', closefd=False) as source:
            data = source.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError('Private push configuration unavailable')
        return data
    finally:
        os.close(descriptor)


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=')


class APNs:
    """ES256 auth, reused HTTP/2 connection, bounded response, sanitized result."""
    def __init__(self, *, key, key_id, team_id, environment):
        if (type(key_id) is not str or not re.fullmatch(r'[A-Z0-9]{10}', key_id)
                or type(team_id) is not str or not re.fullmatch(r'[A-Z0-9]{10}', team_id)
                or environment not in ('sandbox', 'production')):
            raise ValueError('Invalid Apple push configuration')
        try:
            signer = serialization.load_pem_private_key(key, password=None)
        except (ValueError, TypeError):
            raise ValueError('Invalid Apple push signing key') from None
        if not isinstance(signer, ec.EllipticCurvePrivateKey) or not isinstance(signer.curve, ec.SECP256R1):
            raise ValueError('Apple push signing key must use P-256')
        self.signer, self.key_id, self.team_id = signer, key_id, team_id
        self.environment = environment
        self.origin = 'https://api.' + ('sandbox.' if environment == 'sandbox' else '') + 'push.apple.com'
        self._jwt, self._issued = None, None
        context = ssl.create_default_context()
        context.keylog_filename = None
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        # HTTPX's informational request logs contain the device token in the URL.
        logging.getLogger('httpx').setLevel(logging.WARNING)
        logging.getLogger('httpcore').setLevel(logging.WARNING)
        self.client = httpx.Client(http2=True, verify=context, trust_env=False,
            follow_redirects=False, timeout=httpx.Timeout(10),
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=1))

    def close(self):
        self.client.close()

    def _authorization(self):
        now = int(time.time())
        if self._issued is None or now < self._issued or now - self._issued >= 3000:
            header = _b64(json.dumps({'alg': 'ES256', 'kid': self.key_id}, separators=(',', ':')).encode())
            claims = _b64(json.dumps({'iss': self.team_id, 'iat': now}, separators=(',', ':')).encode())
            message = header + b'.' + claims
            r, s = decode_dss_signature(self.signer.sign(message, ec.ECDSA(hashes.SHA256())))
            signature = _b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))
            self._jwt, self._issued = (message + b'.' + signature).decode(), now
        return 'bearer ' + self._jwt

    def send(self, *, device_token, notification_id, kind='policy_action'):
        if type(device_token) is not str or not TOKEN_PATTERN.fullmatch(device_token) or len(device_token) % 2:
            raise ValueError('Invalid Apple device token')
        if kind not in ('policy_action', 'scanner_report_review'):
            raise ValueError('Invalid notification kind')
        try:
            if str(uuid.UUID(notification_id)) != notification_id:
                raise ValueError()
        except (ValueError, AttributeError, TypeError):
            raise ValueError('Invalid notification identity') from None
        headers = {'authorization': self._authorization(), 'apns-topic': TOPIC,
            'apns-push-type': 'alert', 'apns-priority': '10', 'apns-expiration': '0',
            'apns-id': notification_id,
            'content-type': 'application/json'}
        if kind == 'policy_action':
            headers['apns-collapse-id'] = 'chosenbbh-action-required'
        try:
            started = time.monotonic()
            with self.client.stream('POST', self.origin + '/3/device/' + device_token,
                    headers=headers, content=(SCANNER_REVIEW_PAYLOAD
                        if kind == 'scanner_report_review' else PAYLOAD)) as response:
                if response.http_version != 'HTTP/2' or response.headers.get('content-encoding'):
                    return 'unknown'
                data = bytearray()
                for part in response.iter_raw():
                    data.extend(part)
                    if len(data) > 4096 or time.monotonic() - started > 20:
                        return 'unknown'
                if response.status_code == 200:
                    return 'accepted' if response.headers.get('apns-id') == notification_id and not data else 'unknown'
                try:
                    reason = json.loads(data).get('reason')
                except (ValueError, AttributeError):
                    return 'unknown'
                if response.status_code in (400, 410) and reason in ('BadDeviceToken', 'DeviceTokenNotForTopic', 'Unregistered', 'ExpiredToken'):
                    return 'invalid_device'
                if response.status_code == 429 and reason == 'TooManyRequests':
                    return 'retry'
                if response.status_code in (500, 503):
                    return 'retry'
                return 'rejected'
        except (httpx.HTTPError, httpx.StreamError):
            # Never persist URLs, device tokens, bearer values or server bodies.
            return 'unknown'
