"""Authenticated encrypted backup bytes with bounded, immutable expiry.

AES-GCM protects contents and header integrity. Callers must protect the key,
derive expiry from source permissions and delete all copies by that deadline.
This codec neither creates backups nor establishes offsite recovery.
"""
import base64
import hashlib
import json
import os
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC=b'CHOSENBBH-BACKUP\x00\x01'
MAX_BYTES=128*1024*1024
MAX_HEADER=1024
FIELDS={'version','created_at','expires_at','plaintext_bytes','plaintext_sha256','nonce'}


def _clock(now):
    value=int(time.time()) if now is None else now
    if type(value) is not int or not 0<=value<=2**53:raise ValueError('Bounded backup clock required')
    return value


def _key(key):
    if type(key) is not bytes or len(key)!=32:raise ValueError('Private AES256 backup key required')


def seal(data,key,*,expires_at,now=None):
    _key(key);now=_clock(now)
    if type(data) is not bytes or not 1<=len(data)<=MAX_BYTES:
        raise ValueError('Bounded nonempty backup bytes required')
    if type(expires_at) is not int or not now<expires_at<=now+86400:
        raise ValueError('Backup expiry must be within24 hours')
    nonce=os.urandom(12)
    header=json.dumps(dict(version=1,created_at=now,expires_at=expires_at,
        plaintext_bytes=len(data),plaintext_sha256=hashlib.sha256(data).hexdigest(),
        nonce=base64.b64encode(nonce).decode()),sort_keys=True,separators=(',',':')).encode()
    prefix=MAGIC+len(header).to_bytes(4,'big')+header
    return prefix+AESGCM(key).encrypt(nonce,data,prefix)


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('Duplicate backup header field')
        result[key]=value
    return result


def unseal(envelope,key,*,now=None):
    _key(key);now=_clock(now)
    try:
        if (type(envelope) is not bytes or not envelope.startswith(MAGIC)
                or not len(MAGIC)+4+16<len(envelope)<=MAX_BYTES+MAX_HEADER+len(MAGIC)+20):
            raise ValueError()
        offset=len(MAGIC);size=int.from_bytes(envelope[offset:offset+4],'big')
        if not 1<=size<=MAX_HEADER:raise ValueError()
        end=offset+4+size
        header=json.loads(envelope[offset+4:end],object_pairs_hook=_unique)
        if type(header) is not dict or set(header)!=FIELDS or type(header['version']) is not int or header['version']!=1:
            raise ValueError()
        created=header['created_at'];expires=header['expires_at'];count=header['plaintext_bytes']
        if (type(created) is not int or type(expires) is not int or not 0<=created<=now<expires<=created+86400
                or type(count) is not int or not 1<=count<=MAX_BYTES or len(envelope)-end!=count+16):
            raise ValueError()
        nonce=base64.b64decode(header['nonce'],validate=True)
        if len(nonce)!=12 or base64.b64encode(nonce).decode()!=header['nonce']:raise ValueError()
        data=AESGCM(key).decrypt(nonce,envelope[end:],envelope[:end])
        if hashlib.sha256(data).hexdigest()!=header['plaintext_sha256']:raise ValueError()
        return data
    except (ValueError,TypeError,KeyError,UnicodeError,InvalidTag,OverflowError):
        raise ValueError('Backup unavailable, expired or authentication failed') from None


def authenticated_expiry(envelope, key):
    """Authenticate an expired envelope for deletion; never return its contents."""
    if type(envelope) is not bytes or not envelope.startswith(MAGIC):
        raise ValueError('Authenticated backup required')
    offset = len(MAGIC)
    size = int.from_bytes(envelope[offset:offset+4], 'big')
    if not 1 <= size <= MAX_HEADER:
        raise ValueError('Bounded backup header required')
    try:
        header = json.loads(envelope[offset+4:offset+4+size], object_pairs_hook=_unique)
        # Authenticate at creation time only to inspect the immutable deadline.
        # Regular decryption still enforces the current clock in unseal().
        unseal(envelope, key, now=header['created_at'])
        return header['expires_at']
    except (ValueError, TypeError, KeyError, UnicodeError):
        raise ValueError('Authenticated backup required') from None
