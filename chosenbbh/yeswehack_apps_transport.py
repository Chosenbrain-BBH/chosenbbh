"""Separate fixed-host Apps OAuth reader; no legacy JWT or manager PAT fallback."""
import hashlib,hmac,json,re,time
from .hackerone_discovery import _pairs
from .hackerone_transport import HackerOneReader,DiscoveryTransportFailed
from .openai_provider import read_private_file
from .yeswehack_apps_reports import ReportListRequest,decode_page
HOST='apps.yeswehack.com'


def _credential(path,expected_sha256=None):
    try:
        raw=read_private_file(path,16384);digest=hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and not hmac.compare_digest(digest,expected_sha256):raise ValueError()
        data=json.loads(raw,object_pairs_hook=_pairs)
        if (type(data) is not dict or set(data)!={'version','platform','interface','access_token','expires_at'}
                or type(data['version']) is not int or data['version']!=1 or data['platform']!='yeswehack'
                or data['interface']!='apps_oauth' or type(data['expires_at']) is not int
                or data['expires_at']<=int(time.time()) or type(data['access_token']) is not str
                or not 16<=len(data['access_token'])<=8192
                or not re.fullmatch(r'[A-Za-z0-9._~+/=-]+',data['access_token'])):raise ValueError()
        return data,digest
    except (ValueError,TypeError,UnicodeError,RecursionError):
        raise DiscoveryTransportFailed('Private Apps OAuth credential unavailable, expired or changed') from None


def credential_metadata(path):
    data,digest=_credential(path)
    return {'credential_sha256':digest,'interface':'apps_oauth',
        'credential_identifier_sha256':hashlib.sha256(
            b'yeswehack-apps-oauth\x00'+data['access_token'].encode()).hexdigest(),
        'expires_at':data['expires_at']}


class YesWeHackAppsReportsReader(HackerOneReader):
    def _transport_host(self):return HOST
    def _credential_header(self):
        data,_=_credential(self._path,self._sha256)
        return 'Bearer '+data['access_token']
    def get(self,request):
        if type(request) is not ReportListRequest:raise ValueError('Exact Apps hunter report request required')
        request=ReportListRequest(request.page,request.size)
        with self._lock:
            if self._failed or self._used>=self._limit:raise DiscoveryTransportFailed('Apps reader is terminal or exhausted')
            try:
                body=self._fetch(request);result=decode_page(body,request);self._check()
                result.update(source_authenticity_verified=True,retrieved_at=int(time.time()))
                return result
            except Exception:
                self._failed=True
                raise
