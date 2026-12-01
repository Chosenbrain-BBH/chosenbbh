"""Explicit public-ID OSV reader; no package queries or default activation.

Callers must supply current authorization and durable rate/reservation gates.
This transport alone does not grant retention or autonomous collection.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from .advisory_metadata import ID, MAX_BYTES, normalize
from .hackerone_transport import HackerOneReader, DiscoveryTransportFailed
from .reasoning import _no_duplicate_keys
from .policy import PolicyDenied
from .accounts import AccessDenied

HOST = 'api.osv.dev'


@dataclass(frozen=True)
class _Request:
    identifier: str

    @property
    def url(self):
        return 'https://' + HOST + '/v1/vulns/' + self.identifier


class AdvisoryReader(HackerOneReader):
    def __init__(self, *, checkpoint, before_request, timeout=5, request_limit=10, include_npm=False):
        if type(include_npm) is not bool:
            raise ValueError('Explicit npm metadata choice required')
        self._include_npm=include_npm
        # Parent initialization sets the reviewed bounded transport machinery.
        # Credential access is overridden and no credential file is read.
        super().__init__(credential_path='.', credential_sha256='0' * 64,
            checkpoint=checkpoint, before_request=before_request,
            timeout=timeout, request_limit=request_limit)

    def _transport_host(self):
        return HOST

    def _credential_header(self):
        return None

    def _request_headers(self, host, header):
        return {'Host': HOST, 'Accept': 'application/json',
            'Accept-Encoding': 'identity', 'Connection': 'close'}

    def get(self, identifier):
        if not isinstance(identifier, str) or re.fullmatch(ID, identifier) is None:
            raise ValueError('Supported exact public advisory ID required')
        request = _Request(identifier)
        with self._lock:
            if self._failed or self._used >= self._limit:
                raise DiscoveryTransportFailed('Advisory reader is terminal or exhausted')
            try:
                stage = 'transport'
                body = self._fetch(request)
                stage = 'document'
                if len(body) > MAX_BYTES:
                    raise ValueError('Selected advisory metadata bound exceeded')
                record = json.loads(body.decode('utf-8'), object_pairs_hook=_no_duplicate_keys)
                if not isinstance(record, dict) or record.get('id') != identifier:
                    raise ValueError('Advisory response identity differs')
                stage = 'metadata'
                payload = normalize([record], include_npm=self._include_npm)
                self._check()
                return {'payload': payload, 'receipt': {
                    'version': 'osv-public-id-retrieval-v1', 'advisory_id': identifier,
                    'request_reference': request.url, 'response_sha256': hashlib.sha256(body).hexdigest(),
                    'retrieved_at': datetime.now(timezone.utc).isoformat(),
                    'https_origin_verified': True, 'record_signature_verified': False,
                    'private_package_query_performed': False, 'network_requests': 1}}
            except (PolicyDenied, AccessDenied):
                self._failed = True
                raise
            except (ValueError, UnicodeError, RecursionError) as failure:
                self._failed = True
                error = DiscoveryTransportFailed('Advisory response incompatible')
                # Fixed labels only. Never expose input values or failed bodies.
                error.rejection_stage = stage
                error.rejection_reason = {
                    'Future advisory timestamp unavailable': 'future_timestamp',
                    'UTC advisory timestamp required': 'timestamp_syntax',
                    'Supported ecosystem package name required': 'package_name',
                    'Bounded advisory version data required': 'version_data_bound',
                    'Bounded affected package array required': 'affected_package_bound',
                    'Advisory package bound exceeded': 'package_count',
                    'Affected package object required': 'package_shape',
                    'Advisory range object required': 'range_shape',
                    'Bounded advisory events required': 'range_event_bound',
                    'Single supported range event required': 'range_event_shape',
                    'Bounded package version required': 'pypi_version_bound',
                    'Unsupported package version': 'pypi_version_syntax',
                    'Unsupported advisory schema version': 'schema_version',
                    'Strict SemVer required': 'npm_version_syntax',
                    'Numeric prerelease cannot have leading zeros': 'npm_version_syntax',
                    'Bounded SemVer required': 'npm_version_bound',
                    'Unsupported advisory event combination': 'range_events',
                    'Advisory publication follows modification': 'timestamp_order',
                    'Advisory input bound exceeded': 'metadata_size',
                    'Minimized advisory snapshot bound exceeded': 'metadata_size',
                }.get(str(failure), 'unsupported_metadata' if stage == 'metadata' else 'invalid_document')
                raise error from None
            except BaseException:
                self._failed = True
                raise
