"""Credential-free public GitLab source updates, explicitly gated by the caller.

No implicit discovery, credentials, job creation, retention or target testing.
The shared reader enforces verified TLS, public peer pinning, a 1MiB response cap,
request deadlines, no redirects/retries and terminal failure. Durable rate limits
and current repository-specific authorization remain the caller's responsibility.
"""
from dataclasses import dataclass
import hashlib
import json
import re
import time
from urllib.parse import quote
from .hackerone_transport import HackerOneReader, DiscoveryTransportFailed
from .reasoning import _no_duplicate_keys
from .source_snapshot import decode_go_archive
from .accounts import AccessDenied
from .policy import PolicyDenied

HOST = 'gitlab.com'


def _project(value):
    if (type(value) is not str or not 3 <= len(value) <= 200
            or not 2 <= len(value.split('/')) <= 5
            or any(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', p) is None
                   or p.endswith('.git') for p in value.split('/'))):
        raise ValueError('Exact public GitLab project path required')
    return value


def _revision(value, *, commit=False):
    if (type(value) is not str or (commit and re.fullmatch('[0-9a-f]{40}', value) is None)
            or (not commit and (re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./-]{0,99}', value) is None
                or any(p in {'', '.', '..'} for p in value.split('/'))))):
        raise ValueError('Explicit bounded source revision required')
    return value


@dataclass(frozen=True)
class SourceRequest:
    project: str
    resource: str
    revision: str

    def __post_init__(self):
        _project(self.project)
        if self.resource not in {'branch', 'archive'}:
            raise ValueError('Fixed public source resource required')
        _revision(self.revision, commit=self.resource == 'archive')

    @property
    def url(self):
        base = 'https://' + HOST + '/api/v4/projects/' + quote(self.project, safe='') + '/repository/'
        if self.resource == 'branch':
            return base + 'branches/' + quote(self.revision, safe='')
        return base + 'archive.tar.gz?sha=' + self.revision + '&include_lfs_blobs=false'


class GitLabSourceReader(HackerOneReader):
    def __init__(self, *, project, branch, checkpoint, before_request, timeout=10, request_limit=2,
                 on_revision=None):
        if type(request_limit) is not int or request_limit not in {1, 2}:
            raise ValueError('One bounded source refresh permits at most two requests')
        if on_revision is not None and not callable(on_revision):
            raise ValueError('Optional trusted revision-binding callback required')
        self._on_revision = on_revision
        self.project, self.branch = _project(project), _revision(branch)
        super().__init__(credential_path='.', credential_sha256='0'*64,
            checkpoint=checkpoint, before_request=before_request,
            timeout=timeout, request_limit=request_limit)
        self._source_resource = None

    def _transport_host(self):
        return HOST

    def _credential_header(self):
        return None

    def _request_headers(self, host, header):
        return {'Host': HOST, 'Accept': 'application/json' if self._source_resource == 'branch'
            else 'application/octet-stream', 'Accept-Encoding': 'identity', 'Connection': 'close'}

    def _response_types(self):
        return {'application/json'} if self._source_resource == 'branch' else {
            'application/octet-stream', 'application/gzip', 'application/x-gzip'}

    def refresh(self, *, previous_commit=None):
        """One branch GET; one exact-commit archive GET only if its revision changed.

        Metadata is minimized; author identities/messages are not retained. Same
        revision means no new artifact was retrieved, not that prior evidence or
        authorization has been revalidated. No error is retried automatically.
        """
        if previous_commit is not None:
            _revision(previous_commit, commit=True)
        with self._lock:
            if self._failed or self._used >= self._limit:
                raise DiscoveryTransportFailed('Public source reader is terminal or exhausted')
            try:
                request = SourceRequest(self.project, 'branch', self.branch)
                self._source_resource = 'branch'
                body = self._fetch(request)
                if len(body) > 65536:
                    raise ValueError('Branch metadata limit exceeded')
                document = json.loads(body.decode('utf-8'), object_pairs_hook=_no_duplicate_keys)
                if type(document) is not dict or document.get('name') != self.branch:
                    raise ValueError('Branch response identity differs')
                commit = _revision(document['commit']['id'], commit=True)
                self._check()
                branch_hash = hashlib.sha256(body).hexdigest()
                if self._on_revision is not None:
                    self._on_revision(commit, branch_hash)
                receipt = {'project': self.project, 'branch': self.branch, 'commit': commit,
                    'branch_response_sha256': branch_hash,
                    'retrieved_at': int(time.time()), 'https_origin_verified': True,
                    'commit_signature_verified': False, 'credentials_sent': False,
                    'changed': commit != previous_commit, 'network_requests': 1}
                if commit == previous_commit:
                    return {'batches': [], 'receipt': dict(receipt, archive_retrieved=False)}
                if self._used >= self._limit:
                    raise DiscoveryTransportFailed('Public source request allowance exhausted')
                self._source_resource = 'archive'
                archive = self._fetch(SourceRequest(self.project, 'archive', commit))
                digest = hashlib.sha256(archive).hexdigest()
                # GitLab archive wrappers can contain both the requested ref and
                # resolved commit. Bind both forms to this exact immutable SHA;
                # intake rejects mixed roots and every other wrapper identity.
                root = self.project.rsplit('/', 1)[1] + '-' + commit
                result = decode_go_archive(archive,
                    root_name=(root, root + '-' + commit),
                    commit=commit, archive_sha256=digest, checkpoint=self._check)
                result['receipt'].update(receipt, network_requests=2, archive_retrieved=True)
                self._check()
                return result
            except (PolicyDenied, AccessDenied):
                self._failed = True
                raise
            except (ValueError, KeyError, TypeError, UnicodeError, RecursionError):
                self._failed = True
                raise DiscoveryTransportFailed('Public source response incompatible') from None
            except BaseException:
                self._failed = True
                raise
